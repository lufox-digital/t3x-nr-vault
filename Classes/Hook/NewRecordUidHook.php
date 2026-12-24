<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Hook;

use Netresearch\NrVault\Utility\RecordId;
use TYPO3\CMS\Core\DataHandling\DataHandler;
use TYPO3\CMS\Core\Schema\TcaSchemaFactory;

/**
 * Makes sure that the uid core reports for a new record is the one it has
 * created, in every table that can hold a vault secret. The vault hooks store
 * the secret for that uid, and put it back or remove it when that fails.
 *
 * - On PostgreSQL core reports a submitted "uid", also when it did not use it.
 *   It uses one only for an administrator who forces it, as an import does. In
 *   every other case the value is taken out, which core ignores anyway.
 * - A DataHandler that runs a second data map still knows the ids of the first
 *   one. When the insert of a record with the same id fails, core would report
 *   the earlier record, so the earlier id is forgotten before the insert.
 */
final readonly class NewRecordUidHook
{
    public function __construct(
        private TcaSchemaFactory $tcaSchemaFactory,
    ) {}

    /**
     * @param array<string, mixed>|null $fieldArray null when another hook has refused the record
     */
    public function processDatamap_preProcessFieldArray(?array &$fieldArray, string $table, string|int $id, DataHandler $dataHandler): void // NOSONAR: TYPO3 DataHandler hook method name (fixed API contract)
    {
        if (!isset($fieldArray['uid']) || !RecordId::isNew($id) || !$this->canHoldSecrets($table)) {
            return;
        }

        $uid = is_scalar($fieldArray['uid']) ? (int) $fieldArray['uid'] : 0;
        /** @phpstan-ignore property.internal */
        if ($uid === 0 || !$dataHandler->BE_USER->isAdmin() || !(bool) ($dataHandler->suggestedInsertUids[$table . ':' . $uid] ?? false)) {
            unset($fieldArray['uid']);
        }
    }

    /**
     * @param array<string, mixed> $fieldArray
     */
    public function processDatamap_postProcessFieldArray(string $status, string $table, string|int $id, array $fieldArray, DataHandler $dataHandler): void // NOSONAR: TYPO3 DataHandler hook method name (fixed API contract)
    {
        if ($status === 'new' && $this->canHoldSecrets($table)) {
            /** @phpstan-ignore property.internal, property.internal */
            unset($dataHandler->substNEWwithIDs[$id], $dataHandler->substNEWwithIDs_table[$id]);
        }
    }

    private function canHoldSecrets(string $table): bool
    {
        if ($table === 'tx_nrvault_secret') {
            return true;
        }

        if (!$this->tcaSchemaFactory->has($table)) {
            return false;
        }

        foreach ($this->tcaSchemaFactory->get($table)->getFields() as $field) {
            $configuration = $field->getConfiguration();
            if (($configuration['renderType'] ?? '') === 'vaultSecret' || ($configuration['type'] ?? '') === 'flex') {
                return true;
            }
        }

        return false;
    }
}
