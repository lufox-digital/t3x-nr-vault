<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Utility;

use Doctrine\DBAL\Connection;
use Doctrine\DBAL\Exception as DbalException;
use Doctrine\DBAL\Exception\DriverException;
use Doctrine\DBAL\Platforms\AbstractMySQLPlatform;
use Throwable;

use function in_array;

/**
 * Recognises a transaction that the database refuses to continue, because
 * another one has changed a row since its snapshot.
 *
 * - PostgreSQL reports this with SQLSTATE 40001. A deadlock is repeated the
 *   same way: MySQL and MariaDB report it with the same state, PostgreSQL with
 *   40P01.
 * - MariaDB reports it with error 1020 (ER_CHECKREAD, SQLSTATE HY000) while
 *   innodb_snapshot_isolation is on, the default since MariaDB 11.6.2. Any
 *   change of the row counts.
 *
 * @internal
 */
final class OvertakenTransaction
{
    private const ERROR_ROW_CHANGED = 1020;

    private const STATES = ['40001', '40P01'];

    /**
     * Whether $failure, or an exception it wraps, reports an overtaken
     * transaction. On MySQL and MariaDB the open transaction of $connection is
     * replaced then.
     */
    public static function isReportedBy(Throwable $failure, Connection $connection): bool
    {
        for ($cause = $failure; $cause instanceof Throwable; $cause = $cause->getPrevious()) {
            if (!$cause instanceof DriverException) {
                continue;
            }

            $isMySql = $connection->getDatabasePlatform() instanceof AbstractMySQLPlatform;
            if (!in_array($cause->getSQLState(), self::STATES, true) && (!$isMySql || $cause->getCode() !== self::ERROR_ROW_CHANGED)) {
                return false;
            }

            if ($isMySql) {
                self::replace($connection);
            }

            return true;
        }

        return false;
    }

    /**
     * MySQL and MariaDB end the whole transaction with these errors, savepoints
     * included, while DBAL still counts it as open: each later write would be
     * committed on its own, and the rollback to a savepoint would fail and hide
     * the exception. An empty transaction with the same savepoints takes its
     * place. Its owner can only roll it back, because what the owner wrote
     * before is gone.
     */
    private static function replace(Connection $connection): void
    {
        if (!$connection->isTransactionActive()) {
            return;
        }

        $connection->setRollbackOnly();

        try {
            $connection->executeStatement('ROLLBACK');
            $connection->executeStatement('START TRANSACTION');
            for ($level = 2; $level <= $connection->getTransactionNestingLevel(); ++$level) {
                // The name DBAL gives the savepoint of this level.
                $connection->createSavepoint('DOCTRINE_' . $level);
            }
        } catch (DbalException) {
            // The connection is gone. The overtaken transaction is what the
            // caller has to know; the rollback of the owner reports the rest.
        }
    }
}
