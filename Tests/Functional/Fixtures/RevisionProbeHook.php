<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Functional\Fixtures;

use TYPO3\CMS\Core\Database\ConnectionPool;

/**
 * A DataHandler hook registered after SecretTcaHook. It records what the
 * database looks like at the moment DataHandler is about to write the record:
 * the transaction nesting level and the stored revision.
 *
 * DataHandler instantiates a hook with makeInstance(); a test hands it this
 * instance through GeneralUtility::addInstance().
 */
final class RevisionProbeHook
{
    /** @var list<array{level: int, revision: int}> */
    public static array $seen = [];

    public function __construct(private readonly ConnectionPool $connectionPool) {}

    public function processDatamap_postProcessFieldArray(string $status, string $table, string|int $id): void // NOSONAR: TYPO3 DataHandler hook method name
    {
        if ($table !== 'tx_nrvault_secret' || $status !== 'update') {
            return;
        }

        $connection = $this->connectionPool->getConnectionForTable($table);
        $revision   = $connection->executeQuery('SELECT revision FROM tx_nrvault_secret WHERE uid = ?', [(int) $id])->fetchOne();

        self::$seen[] = ['level' => $connection->getTransactionNestingLevel(), 'revision' => (int) $revision];
    }
}
