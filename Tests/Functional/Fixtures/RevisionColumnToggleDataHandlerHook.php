<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Functional\Fixtures;

use TYPO3\CMS\Core\Database\ConnectionPool;
use TYPO3\CMS\Core\DataHandling\DataHandler;

/**
 * Makes the revision advance of the form edit fail once: the column is renamed
 * before the revision hook of the extension runs and renamed back right after
 * it, so the advance before the write fails and the one after the write works.
 * Registered after the extension's hook, so its post-process method runs second.
 */
final readonly class RevisionColumnToggleDataHandlerHook
{
    public function __construct(private ConnectionPool $connectionPool) {}

    /**
     * @param array<string, mixed> $incomingFieldArray
     */
    public function processDatamap_preProcessFieldArray(// NOSONAR: TYPO3 DataHandler hook method name (fixed API contract)
        array &$incomingFieldArray, // NOSONAR: part of the fixed DataHandler hook signature, unused here
        string $table,
        string|int $id,
        DataHandler $dataHandler, // NOSONAR: part of the fixed DataHandler hook signature, unused here
    ): void {
        if ($table === 'tx_nrvault_secret' && is_numeric($id)) {
            $this->rename('revision', 'revision_off');
        }
    }

    public function processDatamap_postProcessFieldArray(// NOSONAR: TYPO3 DataHandler hook method name (fixed API contract)
        string $status,
        string $table,
    ): void {
        if ($table === 'tx_nrvault_secret' && $status === 'update') {
            $this->rename('revision_off', 'revision');
        }
    }

    private function rename(string $from, string $to): void
    {
        $this->connectionPool
            ->getConnectionForTable('tx_nrvault_secret')
            ->executeStatement('ALTER TABLE tx_nrvault_secret RENAME COLUMN ' . $from . ' TO ' . $to);
    }
}
