<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Functional\Fixtures;

use TYPO3\CMS\Core\Database\ConnectionPool;

/**
 * A DataHandler hook registered after SecretTcaHook. It stands in for another
 * process that writes a secret's row after SecretTcaHook has read its revision
 * and before DataHandler writes the edit: it advances the revision and changes
 * the description of the uids listed in $competeOn, once each.
 *
 * DataHandler instantiates a hook with makeInstance(); a test hands it this
 * instance through GeneralUtility::addInstance().
 */
final class ConcurrentWriterHook
{
    /** @var list<int> */
    public static array $competeOn = [];

    public function __construct(private readonly ConnectionPool $connectionPool) {}

    public function processDatamap_postProcessFieldArray(string $status, string $table, string|int $id): void // NOSONAR: TYPO3 DataHandler hook method name
    {
        $uid = (int) $id;
        if ($table !== 'tx_nrvault_secret' || $status !== 'update' || !in_array($uid, self::$competeOn, true)) {
            return;
        }

        self::$competeOn = array_values(array_diff(self::$competeOn, [$uid]));

        $this->connectionPool->getConnectionForTable($table)->executeStatement(
            'UPDATE tx_nrvault_secret SET revision = revision + 1, description = ? WHERE uid = ?',
            ['written by another process', $uid],
        );
    }
}
