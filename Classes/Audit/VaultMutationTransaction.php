<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Audit;

use Doctrine\DBAL\Platforms\AbstractMySQLPlatform;
use Doctrine\DBAL\Platforms\PostgreSQLPlatform;
use Doctrine\DBAL\Platforms\SQLitePlatform;
use Netresearch\NrVault\Exception\AuditWriteException;
use Psr\Log\LoggerInterface;
use Throwable;
use TYPO3\CMS\Core\Database\Connection;
use TYPO3\CMS\Core\Database\ConnectionPool;

/**
 * Owns the stock local mutation's transaction, chain lock and commit boundary.
 *
 * Custom adapters/repositories and DataHandler writes outside VaultService do
 * not participate. Caller-owned transactions are refused: DBAL has no hook
 * through which their final commit could safely release our lock and effects.
 */
final class VaultMutationTransaction
{
    use AuditChainLockTrait;

    private bool $active = false;

    /** @var (callable():void)|null */
    private $lastStep;

    /** @var list<callable():void> */
    private array $committedActions = [];

    /** @var list<callable():void> */
    private array $rolledBackActions = [];

    public function __construct(
        private readonly ConnectionPool $connectionPool,
        private readonly ?LoggerInterface $logger = null,
    ) {}

    public function isActive(): bool
    {
        return $this->active;
    }

    /**
     * Is a transaction open on the connection that holds the secrets, whoever
     * started it? What is written there now is lost with its rollback.
     */
    public function isConnectionInTransaction(): bool
    {
        return $this->connectionPool->getConnectionForTable('tx_nrvault_secret')->isTransactionActive();
    }

    /**
     * @param callable():void $action
     */
    public function afterCommit(callable $action): void
    {
        if ($this->active) {
            $this->committedActions[] = $action;

            return;
        }

        $action();
    }

    /**
     * @param callable():void $action
     */
    public function afterRollback(callable $action): void
    {
        if ($this->active) {
            $this->rolledBackActions[] = $action;
        }
    }

    /**
     * Run $change with $step as the last part of the transaction that its first
     * mutation opens: the step sees what the mutation wrote, and a step that
     * throws rolls the mutation back. A change that never opens one (a custom
     * adapter) does not run the step.
     *
     * @template T
     *
     * @param callable():void $step
     * @param callable():T    $change
     *
     * @return T
     */
    public function withLastStep(callable $step, callable $change): mixed
    {
        $this->lastStep = $step;

        try {
            return $change();
        } finally {
            $this->lastStep = null;
        }
    }

    /**
     * @param callable():void $mutation
     */
    public function run(callable $mutation): void
    {
        if ($this->active) {
            throw new AuditWriteException(
                'Nested vault mutations are not supported.',
                1793180001,
            );
        }

        $connection = $this->sharedConnection();
        if ($connection->isTransactionActive()) {
            throw new AuditWriteException(
                'A local vault mutation must own its database transaction; an outer transaction is already active.',
                1793180002,
            );
        }

        $platform = $connection->getDatabasePlatform();
        $isSQLite = $platform instanceof SQLitePlatform;
        if (!$isSQLite && !$platform instanceof AbstractMySQLPlatform && !$platform instanceof PostgreSQLPlatform) {
            throw new AuditWriteException(
                'Atomic local vault mutations require SQLite, MySQL, MariaDB or PostgreSQL.',
                1793180003,
            );
        }

        // Doctrine-managed SQLite transactions allow log() to use savepoints.
        // On MySQL/PostgreSQL the session lock remains held through the
        // OUTERMOST commit.
        $this->acquireAuditLock($connection, $isSQLite, true);
        $this->active   = true;
        $failure        = null;
        $lastStep       = $this->lastStep;
        $this->lastStep = null;

        try {
            $mutation();
            if ($lastStep !== null) {
                $lastStep();
            }

            $this->commitAuditLock($connection, $isSQLite);
        } catch (Throwable $e) {
            $failure = $e;

            $this->rollbackPendingTransaction($connection, $isSQLite);
        }

        $committedActions        = $this->committedActions;
        $rolledBackActions       = $this->rolledBackActions;
        $this->committedActions  = [];
        $this->rolledBackActions = [];
        $this->active            = false;

        try {
            $this->releaseAuditLock($connection, $isSQLite);
        } catch (Throwable $releaseFailure) {
            // Closing prevents a leaked session lock from blocking later work.
            $connection->close();
            $this->reportCleanupFailure($releaseFailure);
        }

        if ($failure instanceof Throwable) {
            $this->replayAfterRollback($rolledBackActions);

            throw $failure;
        }

        $this->runAfterCommit($committedActions);
    }

    public function sharedConnection(): Connection
    {
        $connection = $this->connectionPool->getConnectionForTable(
            AuditLogService::TABLE_NAME,
        );
        foreach ([
            'tx_nrvault_secret',
            'tx_nrvault_secret_begroups_mm',
            'tx_nrvault_secret_writegroups_mm',
            'sys_registry',
        ] as $table) {
            if ($this->connectionPool->getConnectionForTable($table) !== $connection) {
                throw new AuditWriteException(
                    'Atomic local vault mutations require secret, ACL, audit and anchor tables on the same database connection.',
                    1793180004,
                );
            }
        }

        return $connection;
    }

    /**
     * Run every effect of the committed mutation, in order. One that throws, for
     * example a listener, does not keep the later ones from running: an audit
     * sink must hear of every entry the audit table has. The first exception is
     * thrown at the end, later ones are logged; none can roll back the
     * committed transaction.
     *
     * @param list<callable():void> $actions
     */
    private function runAfterCommit(array $actions): void
    {
        $failure = null;
        foreach ($actions as $action) {
            try {
                $action();
            } catch (Throwable $e) {
                if ($failure instanceof Throwable) {
                    $this->reportCleanupFailure($e, 'A further action after a committed vault change failed.');
                }

                $failure ??= $e;
            }
        }

        if ($failure instanceof Throwable) {
            throw $failure;
        }
    }

    /**
     * Replay every queued denial; never a success entry, which was rolled
     * back with the mutation. A denial that could not be audited must stay
     * visible to the caller, as it was when the denial was written inline.
     *
     * @param list<callable():void> $actions
     *
     * @throws AuditWriteException For the first denial that could not be written
     */
    private function replayAfterRollback(array $actions): void
    {
        $unrecordedDenial = null;
        foreach ($actions as $action) {
            try {
                $action();
            } catch (Throwable $replayFailure) {
                $this->reportCleanupFailure($replayFailure);
                $unrecordedDenial ??= $replayFailure;
            }
        }

        if ($unrecordedDenial instanceof AuditWriteException) {
            throw $unrecordedDenial;
        }

        if ($unrecordedDenial instanceof Throwable) {
            throw AuditWriteException::writeFailed($unrecordedDenial);
        }
    }

    private function reportCleanupFailure(Throwable $failure, string $message = 'Local vault transaction cleanup or denied-audit replay failed.'): void
    {
        try {
            $this->logger?->error(
                $message,
                ['exception' => $failure::class],
            );
        } catch (Throwable) {
            // Cleanup must preserve the original operation outcome.
        }
    }

    private function rollbackPendingTransaction(
        Connection $connection,
        bool $isSQLite,
    ): void {
        try {
            if ($connection->isTransactionActive()) {
                $this->rollbackAuditLock($connection, $isSQLite);
            }
        } catch (Throwable $rollbackFailure) {
            $connection->close();
            $this->reportCleanupFailure($rollbackFailure);
        }
    }
}
