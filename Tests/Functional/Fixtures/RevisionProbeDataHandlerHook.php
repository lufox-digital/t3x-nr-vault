<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Functional\Fixtures;

use TYPO3\CMS\Core\Database\ConnectionPool;

/**
 * Reads the revision of a secret row right before DataHandler writes it, so a
 * test can tell whether the form edit moved the revision before its own write.
 */
final class RevisionProbeDataHandlerHook
{
    public static ?int $revisionAtWrite = null;

    public function __construct(private readonly ConnectionPool $connectionPool) {}

    public function processDatamap_postProcessFieldArray(// NOSONAR: TYPO3 DataHandler hook method name (fixed API contract)
        string $status,
        string $table,
        string|int $id,
    ): void {
        if ($table !== 'tx_nrvault_secret' || $status !== 'update') {
            return;
        }

        $revision = $this->connectionPool
            ->getConnectionForTable($table)
            ->select(['revision'], $table, ['uid' => $id])
            ->fetchOne();

        self::$revisionAtWrite = is_numeric($revision) ? (int) $revision : null;
    }
}
