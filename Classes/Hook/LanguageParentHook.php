<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Hook;

use Throwable;
use TYPO3\CMS\Backend\Utility\BackendUtility;
use TYPO3\CMS\Core\Authentication\BackendUserAuthentication;
use TYPO3\CMS\Core\Configuration\FlexForm\FlexFormTools;
use TYPO3\CMS\Core\DataHandling\DataHandler;
use TYPO3\CMS\Core\Information\Typo3Version;
use TYPO3\CMS\Core\Schema\TcaSchemaFactory;
use TYPO3\CMS\Core\Type\Bitmask\Permission;
use WeakMap;

use function count;
use function in_array;
use function is_array;
use function sprintf;

/**
 * Asks for the right to edit a record before another record takes it as its
 * language parent, when translations share vault fields (#674).
 *
 * A translation shares such a field with its language parent: core copies the
 * parent's value into it, in the save that sets the pointer and whenever the
 * parent is saved later. The translation then names the parent's secret, and who
 * may edit the translation may change that secret. The same holds for the
 * translation source, which a synchronised field can follow instead. It does not
 * matter whether the parent holds a secret now, because one can be entered
 * later.
 *
 * The check runs before core copies anything. A refused pointer is taken out of
 * the submitted data, so an existing record keeps the parent it has, a new one
 * gets none, and the other values are saved.
 *
 * Two things are left alone. The import tool writes the pointers of records it
 * has created itself. And when core copies or localises a record, it sets the
 * pointer, not the user; for that it asks only for the right to see the page of
 * the original.
 */
final class LanguageParentHook
{
    /** Commands in which core itself creates records with a language parent. */
    private const DUPLICATION_COMMANDS = ['copy', 'localize', 'copyToLanguage', 'inlineLocalizeSynchronize'];

    /** @var WeakMap<DataHandler, int> such commands that run */
    private WeakMap $duplicationCommands;

    public function __construct(
        private readonly TcaSchemaFactory $tcaSchemaFactory,
        private readonly FlexFormTools $flexFormTools,
        private readonly VaultFailureReporter $failureReporter,
    ) {
        $this->duplicationCommands = new WeakMap();
    }

    /**
     * No command of this DataHandler runs. One that threw was not ended.
     */
    public function processCmdmap_beforeStart(DataHandler $dataHandler): void // NOSONAR: TYPO3 DataHandler hook method name (fixed API contract)
    {
        unset($this->duplicationCommands[$dataHandler]);
    }

    public function processCmdmap_preProcess(string $command, string $table, string|int $id, mixed $value, DataHandler $dataHandler): void // NOSONAR: TYPO3 DataHandler hook method name (fixed API contract)
    {
        if (in_array($command, self::DUPLICATION_COMMANDS, true)) {
            $this->duplicationCommands[$dataHandler] = ($this->duplicationCommands[$dataHandler] ?? 0) + 1;
        }
    }

    public function processCmdmap_postProcess(string $command, string $table, string|int $id, mixed $value, DataHandler $dataHandler): void // NOSONAR: TYPO3 DataHandler hook method name (fixed API contract)
    {
        if (!in_array($command, self::DUPLICATION_COMMANDS, true)) {
            return;
        }

        $remaining = ($this->duplicationCommands[$dataHandler] ?? 0) - 1;
        if ($remaining > 0) {
            $this->duplicationCommands[$dataHandler] = $remaining;

            return;
        }

        unset($this->duplicationCommands[$dataHandler]);
    }

    public function processDatamap_beforeStart(DataHandler $dataHandler): void // NOSONAR: TYPO3 DataHandler hook method name (fixed API contract)
    {
        /** @phpstan-ignore property.internal, property.internal */
        if ($dataHandler->isImporting || $dataHandler->bypassAccessCheckForRecords || $dataHandler->BE_USER->isAdmin()) {
            return;
        }

        $createdByCore = $this->isDuplicationPass($dataHandler);
        /** @phpstan-ignore property.internal */
        foreach ($dataHandler->datamap as $table => $records) {
            $table = (string) $table;
            foreach (is_array($records) ? $this->pointersOf($table) : [] as $pointer => $columns) {
                foreach ($records as $id => $values) {
                    // A duplication creates records; one that exists is checked
                    // in every run.
                    if (!is_array($values) || !isset($values[$pointer]) || ($createdByCore && !is_numeric($id))) {
                        continue;
                    }

                    if ($this->isRefused($table, is_numeric($id) ? (int) $id : 0, $pointer, $values[$pointer], $columns, $dataHandler)) {
                        /** @phpstan-ignore property.internal */
                        unset($dataHandler->datamap[$table][$id][$pointer]);
                    }
                }
            }
        }
    }

    /**
     * Core's own copy instance runs inside another DataHandler and changes no
     * texts. Nothing a user submits sets either, and a user's data map runs
     * before the commands of the same request.
     */
    private function isDuplicationPass(DataHandler $dataHandler): bool
    {
        return count($this->duplicationCommands) > 0
            && $dataHandler->dontProcessTransformations
            && !$dataHandler->isOuterMostInstance();
    }

    /**
     * The pointer fields of a table, and the columns that can hold a vault
     * identifier and take their value from the record the pointer names. A
     * column whose translations may follow the parent counts whatever this
     * record follows now: that is a setting of the record itself.
     *
     * @return array<string, array{vault: bool, flex: list<string>}> vault: a TCA vault field is among them
     */
    private function pointersOf(string $table): array
    {
        if (!$this->tcaSchemaFactory->has($table)) {
            return [];
        }

        $sharedWithParent = ['vault' => false, 'flex' => []];
        $synchronised     = ['vault' => false, 'flex' => []];
        foreach ($this->tcaSchemaFactory->get($table)->getFields() as $field) {
            $configuration = $field->getConfiguration();
            $isVaultField  = ($configuration['renderType'] ?? '') === 'vaultSecret';
            if (!$isVaultField && ($configuration['type'] ?? '') !== 'flex') {
                continue;
            }

            $behaviour  = $configuration['behaviour'] ?? null;
            $isExcluded = ($configuration['l10n_mode'] ?? '') === 'exclude';
            $canFollow  = !$isExcluded && is_array($behaviour) && (bool) ($behaviour['allowLanguageSynchronization'] ?? false);
            if ($isExcluded || $canFollow) {
                $sharedWithParent = $this->withField($sharedWithParent, $field->getName(), $isVaultField);
            }

            if ($canFollow) {
                $synchronised = $this->withField($synchronised, $field->getName(), $isVaultField);
            }
        }

        /** @var array<string, array{ctrl?: array{transOrigPointerField?: string, translationSource?: string}}> $tca */
        $tca      = $GLOBALS['TCA'] ?? [];
        $pointers = [];
        foreach ([
            [$tca[$table]['ctrl']['transOrigPointerField'] ?? '', $sharedWithParent],
            [$tca[$table]['ctrl']['translationSource'] ?? '', $synchronised],
        ] as [$pointer, $columns]) {
            if ($pointer !== '' && ($columns['vault'] || $columns['flex'] !== [])) {
                $pointers[$pointer] = $columns;
            }
        }

        return $pointers;
    }

    /**
     * @param array{vault: bool, flex: list<string>} $columns
     *
     * @return array{vault: bool, flex: list<string>}
     */
    private function withField(array $columns, string $name, bool $isVaultField): array
    {
        return $isVaultField
            ? ['vault' => true, 'flex' => $columns['flex']]
            : ['vault' => $columns['vault'], 'flex' => [...$columns['flex'], $name]];
    }

    /**
     * @param int                                    $uid     0 for a new record
     * @param array{vault: bool, flex: list<string>} $columns
     */
    private function isRefused(string $table, int $uid, string $pointer, mixed $submitted, array $columns, DataHandler $dataHandler): bool
    {
        $newParents = $this->uidsOf($submitted);
        if ($newParents === []) {
            return false;
        }

        $outcome = $uid > 0 ? 'The other changes are saved.' : 'The new record is saved without it.';

        try {
            $stored = $uid > 0 ? $this->rowOf($table, $uid)[$pointer] ?? 0 : 0;
            $stored = is_numeric($stored) ? $this->liveUidOf($table, (int) $stored) : 0;
            foreach ($newParents as $newParent) {
                if ($this->liveUidOf($table, $newParent) === $stored) {
                    continue;
                }

                $row = $this->rowOf($table, $newParent);
                if (($columns['vault'] || $this->haveVaultElements($table, $columns['flex'], $row)) && !$this->mayEdit($table, $row, $dataHandler->BE_USER)) {
                    $this->logError($dataHandler, $table, $uid, sprintf('The field "%s" was not saved: the record shares its vault fields with record %d of the same table then, and you may not edit that one. %s', $pointer, $newParent, $outcome));

                    return true;
                }
            }
        } catch (Throwable $e) {
            // A check that fails proves nothing.
            $this->logError($dataHandler, $table, $uid, sprintf('The field "%s" was not saved, because the vault could not check it. %s %s', $pointer, $outcome, $this->failureReporter->report($e, ['table' => $table, 'uid' => $uid, 'field' => $pointer, 'operation' => 'language_parent'])));

            return true;
        }

        return false;
    }

    /**
     * Whether one of these FlexForm columns has a vault field in the data
     * structure of the row. A structure that cannot be read fails.
     *
     * @param list<string>         $columns
     * @param array<string, mixed> $row
     */
    private function haveVaultElements(string $table, array $columns, array $row): bool
    {
        $schema          = $this->tcaSchemaFactory->get($table);
        $schemaArguments = (new Typo3Version())->getMajorVersion() >= 14 ? [$schema] : [];
        foreach ($columns as $column) {
            $identifier = $this->flexFormTools->getDataStructureIdentifier(['config' => $schema->getField($column)->getConfiguration()], $table, $column, $row, ...$schemaArguments);
            $structure  = $this->flexFormTools->parseDataStructureByIdentifier($identifier, ...$schemaArguments);
            $found      = false;
            array_walk_recursive($structure, static function (mixed $value, string|int $key) use (&$found): void {
                $found = $found || ($key === 'renderType' && $value === 'vaultSecret');
            });
            if ($found) {
                return true;
            }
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
     * there is one, otherwise the row itself. Empty for a deleted record.
     *
     * @return array<string, mixed>
     */
    private function rowOf(string $table, int $uid): array
    {
        /** @phpstan-ignore method.internalClass */
        $row = BackendUtility::getRecordWSOL($table, $uid);

        /** @phpstan-ignore return.type */
        return is_array($row) ? $row : [];
    }

    private function liveUidOf(string $table, int $uid): int
    {
        /** @phpstan-ignore method.internalClass */
        $liveUid = $uid > 0 ? (BackendUtility::getRecord($table, $uid)['t3ver_oid'] ?? 0) : 0;

        return is_numeric($liveUid) && (int) $liveUid > 0 ? (int) $liveUid : $uid;
    }

    /**
     * The rights core asks for before it changes the record.
     *
     * @param array<string, mixed> $row
     */
    private function mayEdit(string $table, array $row, BackendUserAuthentication $backendUser): bool
    {
        if ($row === [] || !$backendUser->check('tables_modify', $table) || !$this->hasRecordAccess($table, $row, $backendUser)) {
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

        /** @phpstan-ignore method.internal, property.internalClass, method.notFound, property.nonObject, return.type */
        return $backendUser->checkRecordEditAccess($table, $row)->isAllowed;
    }

    private function logError(DataHandler $dataHandler, string $table, int $uid, string $message): void
    {
        /** @phpstan-ignore method.internal */
        $dataHandler->log($table, $uid, 2, null, 1, $message);
    }
}
