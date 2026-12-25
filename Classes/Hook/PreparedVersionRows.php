<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Hook;

use Netresearch\NrVault\Domain\Model\Secret;
use Netresearch\NrVault\Domain\Repository\SecretRepositoryInterface;
use Netresearch\NrVault\Utility\PreparedValuesInterface;
use Psr\Log\LoggerInterface;
use Psr\Log\LogLevel;
use Throwable;
use TYPO3\CMS\Core\Database\ConnectionPool;
use TYPO3\CMS\Core\DataHandling\DataHandler;
use WeakReference;

use function in_array;

/**
 * The version rows both vault hooks set to the live identifiers for a publish,
 * and what they held before (#677).
 *
 * Core calls no hook when a command throws. A row that was prepared for such a
 * publish is put back at the start of a later command map, before the same
 * version is published again, discarded or deleted, or when PHP ends. A process that is killed
 * leaves the row as prepared.
 *
 * A row is put back only while it is still that version of that workspace and
 * its column holds exactly what was written for the publish: a later write
 * wins, and a row core swapped with the live record is not touched. A secret
 * that was deleted meanwhile is not named again: the row stays as prepared.
 */
final class PreparedVersionRows implements PreparedValuesInterface
{
    /** @var array<string, array{dataHandler: WeakReference<DataHandler>, table: string, uid: int, live: int, workspace: int, column: string, held: string, secrets: list<string>, written: string}> */
    private array $rows = [];

    private bool $restoresAtShutdown = false;

    public function __construct(
        private readonly ConnectionPool $connectionPool,
        private readonly LoggerInterface $logger,
        private readonly SecretRepositoryInterface $secretRepository,
    ) {}

    /**
     * Set the column of a version for its publish. $held is what it holds now,
     * $replaced the identifiers in it that $written does not name.
     *
     * $stored is what was read from the column, if that is not $held
     * ({@see heldBy()}). A write that came since wins then: false, and the
     * column is as that write left it.
     *
     * @param list<string> $replaced
     */
    public function write(DataHandler $dataHandler, string $table, int $uid, int $liveUid, int $workspace, string $column, string $held, array $replaced, string $written, ?string $stored = null): bool
    {
        $secrets = array_values(array_filter($replaced, $this->isStored(...)));
        $this->restoreAtShutdown();
        // Noted before the write: taking back a write that did not happen
        // matches no row.
        $this->rows[$this->key($table, $uid, $column)] = [
            'dataHandler' => WeakReference::create($dataHandler),
            'table'       => $table,
            'uid'         => $uid,
            'live'        => $liveUid,
            'workspace'   => $workspace,
            'column'      => $column,
            'held'        => $held,
            'secrets'     => $secrets,
            'written'     => $written,
        ];
        $stored ??= $held;
        if ($stored === $written) {
            return true;
        }

        $connection = $this->connectionPool->getConnectionForTable($table);
        if ($stored === $held) {
            $connection->update($table, [$column => $written], ['uid' => $uid]);
        } elseif ($connection->update($table, [$column => $written], ['uid' => $uid, $column => $stored]) === 0) {
            unset($this->rows[$this->key($table, $uid, $column)]);

            return false;
        }

        return true;
    }

    /**
     * The publish ended and core left the version in place: it gets back what
     * it held. A failing write throws, and the row stays noted. False when the
     * column was written since, or may not get back what it held.
     */
    public function takeBack(string $table, int $uid, string $column): bool
    {
        $key = $this->key($table, $uid, $column);
        $row = $this->rows[$key] ?? null;
        if ($row === null) {
            return false;
        }

        foreach ($row['secrets'] as $identifier) {
            if (!$this->isStored($identifier)) {
                unset($this->rows[$key]);
                $this->log(LogLevel::WARNING, 'The publish of a workspace version failed, and the secret it held was deleted meanwhile; its vault field names the live secret', ['table' => $table, 'uid' => $uid, 'column' => $column]);

                return false;
            }
        }

        $affected = $this->connectionPool->getConnectionForTable($table)->update(
            $table,
            [$column => $row['held']],
            ['uid' => $uid, 't3ver_wsid' => $row['workspace'], $column => $row['written']],
        );
        unset($this->rows[$key]);

        return $affected > 0;
    }

    /**
     * The publish ended and core removed the version.
     */
    public function forget(string $table, int $uid, string $column): void
    {
        unset($this->rows[$this->key($table, $uid, $column)]);
    }

    /**
     * What the version holds apart from a preparation. Where an earlier publish
     * failed and its row could not be put back, $current is the prepared value,
     * and the version still holds what is noted here. A later write wins.
     */
    public function heldBy(string $table, int $uid, string $column, string $current): string
    {
        $row = $this->rows[$this->key($table, $uid, $column)] ?? null;

        return $row !== null && $row['written'] === $current ? $row['held'] : $current;
    }

    /**
     * Whether a prepared row held this identifier in this column and may get it
     * back. The table does not show it, so whoever deletes a secret that no row
     * holds asks here too.
     *
     * @param list<int> $excluding uids that do not count
     */
    public function holds(string $table, string $column, string $identifier, array $excluding = []): bool
    {
        foreach ($this->rows as $row) {
            if ($row['table'] === $table && $row['column'] === $column && in_array($identifier, $row['secrets'], true) && !in_array($row['uid'], $excluding, true)) {
                return true;
            }
        }

        return false;
    }

    /**
     * A command map of $dataHandler starts. A command that prepared a row for
     * this DataHandler, or for one that PHP has freed, threw: core never nests
     * a DataHandler in itself. The command of any other one may still run,
     * around this one.
     */
    public function restoreLeftOver(DataHandler $dataHandler): void
    {
        $this->restore(static fn (array $row): bool => in_array($row['dataHandler']->get(), [null, $dataHandler], true));
    }

    /**
     * A command that publishes, discards or deletes this version, or a version
     * of this live record, is about to run: an earlier publish of it is over.
     */
    public function restoreVersion(string $table, int $uid): void
    {
        $this->restore(static fn (array $row): bool => $row['table'] === $table && in_array($uid, [$row['uid'], $row['live']], true));
    }

    /**
     * An exception nobody catches, a time or memory limit and exit() all run
     * the shutdown functions, and no command runs any more by then. The
     * reference is weak, so a service that is gone is not kept alive for them.
     */
    private function restoreAtShutdown(): void
    {
        if ($this->restoresAtShutdown) {
            return;
        }

        $this->restoresAtShutdown = true;
        $self                     = WeakReference::create($this);
        register_shutdown_function(static function () use ($self): void {
            $self->get()?->restore(static fn (): bool => true);
        });
    }

    /**
     * @param callable(array{dataHandler: WeakReference<DataHandler>, table: string, uid: int, live: int, workspace: int, column: string, held: string, secrets: list<string>, written: string}): bool $isLeftOver
     */
    private function restore(callable $isLeftOver): void
    {
        foreach ($this->rows as $row) {
            if (!$isLeftOver($row)) {
                continue;
            }

            try {
                $this->takeBack($row['table'], $row['uid'], $row['column']);
            } catch (Throwable $e) {
                $this->log(LogLevel::ERROR, 'A workspace version could not be put back after its publish failed; its vault field names the live secret', [
                    'table'          => $row['table'],
                    'uid'            => $row['uid'],
                    'column'         => $row['column'],
                    'exceptionClass' => $e::class,
                ]);
            }
        }
    }

    /**
     * A disabled secret counts: it can be enabled again.
     */
    private function isStored(string $identifier): bool
    {
        return $identifier !== '' && $this->secretRepository->findByIdentifierIncludingDisabled($identifier) instanceof Secret;
    }

    /**
     * A logger that throws must not keep the other rows from being put back.
     *
     * @param array<string, int|string> $context
     */
    private function log(string $level, string $message, array $context): void
    {
        try {
            $this->logger->log($level, $message, $context);
        } catch (Throwable) {
            // Nothing else can report it.
        }
    }

    private function key(string $table, int $uid, string $column): string
    {
        return $table . ':' . $uid . ':' . $column;
    }
}
