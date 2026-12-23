<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Hook;

use Netresearch\NrVault\Domain\Model\Secret;
use Netresearch\NrVault\Domain\Repository\SecretRepositoryInterface;
use Netresearch\NrVault\Utility\IdentifierValidator;
use Throwable;
use TYPO3\CMS\Backend\Utility\BackendUtility;
use TYPO3\CMS\Core\Authentication\BackendUserAuthentication;
use TYPO3\CMS\Core\DataHandling\DataHandler;
use TYPO3\CMS\Core\Information\Typo3Version;
use TYPO3\CMS\Core\Schema\TcaSchemaFactory;
use TYPO3\CMS\Core\Type\Bitmask\Permission;

use function in_array;
use function is_array;
use function is_string;

/**
 * Refuses a new language parent that would bring a secret the user has no
 * right to (#674).
 *
 * A translation shares the vault columns of its language parent: core copies
 * the parent's value into it in the same save that changes the pointer. The
 * record then names the parent's secret, and who may edit the record may change
 * that secret. So the user needs the right to edit the new parent when such a
 * column of it holds a secret. The same holds for the translation source, which
 * a synchronised column can follow instead.
 *
 * The check runs before core copies anything. A refused pointer is taken out of
 * the submitted data, so the record keeps the parent it has, and the other
 * changes are saved.
 *
 * Only changes of existing records are checked. Imports of the import tool are
 * left alone: it writes the pointers of records it has created itself.
 */
final readonly class LanguageParentHook
{
    public function __construct(
        private TcaSchemaFactory $tcaSchemaFactory,
        private SecretRepositoryInterface $secretRepository,
        private VaultFailureReporter $failureReporter,
    ) {}

    public function processDatamap_beforeStart(DataHandler $dataHandler): void // NOSONAR: TYPO3 DataHandler hook method name (fixed API contract)
    {
        /** @phpstan-ignore property.internal, property.internal */
        if ($dataHandler->isImporting || $dataHandler->bypassAccessCheckForRecords || $dataHandler->BE_USER->isAdmin()) {
            return;
        }

        /** @phpstan-ignore property.internal */
        foreach ($dataHandler->datamap as $table => $records) {
            $table = (string) $table;
            foreach (is_array($records) ? $this->pointersOf($table) : [] as $pointer => $columns) {
                foreach ($records as $id => $values) {
                    if (is_numeric($id) && is_array($values) && isset($values[$pointer]) && $this->isRefused($table, (int) $id, $pointer, $values[$pointer], $columns, $dataHandler)) {
                        /** @phpstan-ignore property.internal */
                        unset($dataHandler->datamap[$table][$id][$pointer]);
                    }
                }
            }
        }
    }

    /**
     * The pointer fields of a table, and the columns that can hold vault
     * identifiers and take their value from the record the pointer names. A
     * column whose translations may follow the parent counts whatever this
     * record follows now: that is a setting of the record itself.
     *
     * @return array<string, non-empty-list<string>>
     */
    private function pointersOf(string $table): array
    {
        if (!$this->tcaSchemaFactory->has($table)) {
            return [];
        }

        $excluded     = [];
        $synchronised = [];
        foreach ($this->tcaSchemaFactory->get($table)->getFields() as $field) {
            $configuration = $field->getConfiguration();
            if (($configuration['renderType'] ?? '') !== 'vaultSecret' && ($configuration['type'] ?? '') !== 'flex') {
                continue;
            }

            $behaviour = $configuration['behaviour'] ?? null;
            if (($configuration['l10n_mode'] ?? '') === 'exclude') {
                $excluded[] = $field->getName();
            } elseif (is_array($behaviour) && (bool) ($behaviour['allowLanguageSynchronization'] ?? false)) {
                $synchronised[] = $field->getName();
            }
        }

        /** @var array<string, array{ctrl?: array{transOrigPointerField?: string, translationSource?: string}}> $tca */
        $tca      = $GLOBALS['TCA'] ?? [];
        $pointers = [];
        foreach ([
            [$tca[$table]['ctrl']['transOrigPointerField'] ?? '', [...$excluded, ...$synchronised]],
            [$tca[$table]['ctrl']['translationSource'] ?? '', $synchronised],
        ] as [$pointer, $columns]) {
            if ($pointer !== '' && $columns !== []) {
                $pointers[$pointer] = $columns;
            }
        }

        return $pointers;
    }

    /**
     * @param non-empty-list<string> $columns
     */
    private function isRefused(string $table, int $uid, string $pointer, mixed $submitted, array $columns, DataHandler $dataHandler): bool
    {
        $newParents = $this->uidsOf($submitted);
        if ($newParents === []) {
            return false;
        }

        try {
            $stored = $this->rowsOf($table, $uid)[0][$pointer] ?? 0;
            $stored = is_numeric($stored) ? $this->liveUidOf($table, (int) $stored) : 0;
            foreach ($newParents as $newParent) {
                if ($this->liveUidOf($table, $newParent) === $stored) {
                    continue;
                }

                $rows = $this->rowsOf($table, $newParent);
                if ($this->holdSecret($rows, $columns) && !$this->mayEdit($table, $rows[0], $dataHandler->BE_USER)) {
                    $this->logError($dataHandler, $table, $uid, 'The record was not assigned to another record as its translation: you may not edit that record, and it shares a vault secret with its translations. The other changes are saved.');

                    return true;
                }
            }
        } catch (Throwable $e) {
            // A check that fails proves nothing: the record keeps its parent.
            $this->logError($dataHandler, $table, $uid, 'The record was not assigned to another record as its translation, because the vault could not check it. The other changes are saved. ' . $this->failureReporter->report($e, ['table' => $table, 'uid' => $uid, 'field' => $pointer, 'operation' => 'language_parent']));

            return true;
        }

        return false;
    }

    /**
     * The uids a submitted pointer names. It comes as a uid, as "pages_5" or as
     * a list; an empty one detaches the record. A record that is created in the
     * same run ("NEW…") belongs to the user.
     *
     * @return list<int>
     */
    private function uidsOf(mixed $submitted): array
    {
        $uids = [];
        foreach (is_array($submitted) ? $submitted : explode(',', is_scalar($submitted) ? (string) $submitted : '') as $item) {
            $item = is_scalar($item) ? trim((string) $item) : '';
            if ($item === '' || str_starts_with($item, 'NEW')) {
                continue;
            }

            $separator = strrpos($item, '_');
            $uid       = (int) ($separator === false ? $item : substr($item, $separator + 1));
            if ($uid > 0) {
                $uids[] = $uid;
            }
        }

        return $uids;
    }

    /**
     * What core reads for the uid: the version of the current workspace, where
     * there is one, then the row itself.
     *
     * @return list<array<string, mixed>>
     */
    private function rowsOf(string $table, int $uid): array
    {
        /** @phpstan-ignore method.internalClass */
        $versions = [BackendUtility::getRecordWSOL($table, $uid), BackendUtility::getRecord($table, $uid)];
        $rows     = [];
        foreach ($versions as $row) {
            if (is_array($row) && !in_array($row, $rows, true)) {
                /** @var array<string, mixed> $row */
                $rows[] = $row;
            }
        }

        return $rows;
    }

    private function liveUidOf(string $table, int $uid): int
    {
        /** @phpstan-ignore method.internalClass */
        $liveUid = $uid > 0 ? (BackendUtility::getRecord($table, $uid)['t3ver_oid'] ?? 0) : 0;

        return is_numeric($liveUid) && (int) $liveUid > 0 ? (int) $liveUid : $uid;
    }

    /**
     * Whether a column of these rows names an existing secret, as its whole
     * value or, in a FlexForm, inside it.
     *
     * @param list<array<string, mixed>> $rows
     * @param list<string>               $columns
     */
    private function holdSecret(array $rows, array $columns): bool
    {
        foreach ($rows as $row) {
            foreach ($columns as $column) {
                $value = $row[$column] ?? null;
                if (!is_string($value) || $value === '') {
                    continue;
                }

                foreach (IdentifierValidator::looksLikeVaultIdentifier($value) ? [$value] : $this->identifiersIn($value) as $identifier) {
                    if ($this->secretRepository->findByIdentifierIncludingDisabled($identifier) instanceof Secret) {
                        return true;
                    }
                }
            }
        }

        return false;
    }

    /**
     * @return list<string>
     */
    private function identifiersIn(string $value): array
    {
        preg_match_all('/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i', $value, $matches);

        return array_values(array_unique($matches[0]));
    }

    /**
     * The rights core asks for before it changes the record.
     *
     * @param array<string, mixed> $row
     */
    private function mayEdit(string $table, array $row, BackendUserAuthentication $backendUser): bool
    {
        if (!$backendUser->check('tables_modify', $table) || !$this->hasRecordAccess($table, $row, $backendUser)) {
            return false;
        }

        $pid = $row['pid'] ?? null;
        if ($table !== 'pages' && is_numeric($pid) && (int) $pid === 0) {
            /** @var array<string, array{ctrl?: array{security?: array{ignoreRootLevelRestriction?: bool}}}> $tca */
            $tca = $GLOBALS['TCA'] ?? [];

            return (bool) ($tca[$table]['ctrl']['security']['ignoreRootLevelRestriction'] ?? false);
        }

        /** @phpstan-ignore method.internalClass */
        $page = $table === 'pages' ? $row : BackendUtility::getRecord('pages', is_numeric($pid) ? (int) $pid : 0);

        return is_array($page)
            && in_array($page['editlock'] ?? 0, [0, '0', false], true)
            && $backendUser->isInWebMount($page) !== null
            && $backendUser->doesUserHaveAccess($page, $table === 'pages' ? Permission::PAGE_EDIT : Permission::CONTENT_EDIT);
    }

    /**
     * Language, edit lock and authentication mode of the record.
     *
     * @param array<string, mixed> $row
     */
    private function hasRecordAccess(string $table, array $row, BackendUserAuthentication $backendUser): bool
    {
        if ((new Typo3Version())->getMajorVersion() < 14) {
            /** @phpstan-ignore method.deprecated, method.internal */
            return $backendUser->recordEditAccessInternals($table, $row);
        }

        /** @phpstan-ignore method.internal, property.internalClass */
        return $backendUser->checkRecordEditAccess($table, $row)->isAllowed;
    }

    private function logError(DataHandler $dataHandler, string $table, int $uid, string $message): void
    {
        /** @phpstan-ignore method.internal */
        $dataHandler->log($table, $uid, 2, null, 1, $message);
    }
}
