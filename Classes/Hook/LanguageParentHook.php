<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Hook;

use Netresearch\NrVault\Utility\RecordId;
use Throwable;
use TYPO3\CMS\Backend\Utility\BackendUtility;
use TYPO3\CMS\Core\Authentication\BackendUserAuthentication;
use TYPO3\CMS\Core\Configuration\FlexForm\FlexFormTools;
use TYPO3\CMS\Core\DataHandling\DataHandler;
use TYPO3\CMS\Core\Information\Typo3Version;
use TYPO3\CMS\Core\Schema\TcaSchemaFactory;
use TYPO3\CMS\Core\Type\Bitmask\Permission;
use TYPO3\CMS\Core\Utility\GeneralUtility;
use WeakMap;

use function count;
use function in_array;
use function is_array;
use function is_string;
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
 * An import needs the same rights. A pointer to a record of the same run is
 * accepted.
 *
 * When core copies or localises a record, it sets the pointer, not the user. On
 * the page of the original nothing more is asked for: core has asked for the
 * right to edit the content of that page. On another page the user needs the
 * right to edit the original all the same, because core has asked only for the
 * right to see it. Only its language does not matter then, for a translator who
 * copies his translations.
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
        /** @phpstan-ignore property.internal */
        if ($dataHandler->bypassAccessCheckForRecords || $dataHandler->BE_USER->isAdmin()) {
            return;
        }

        /** @var array<string, array{ctrl?: array{languageField?: string}}> $tca */
        $tca           = $GLOBALS['TCA'] ?? [];
        $createdByCore = $this->isDuplicationPass($dataHandler);
        /** @phpstan-ignore property.internal */
        foreach ($dataHandler->datamap as $table => $records) {
            $table = (string) $table;
            foreach (is_array($records) ? $this->pointersOf($table) : [] as $pointer => $columns) {
                foreach ($records as $id => $values) {
                    if (!is_array($values) || !isset($values[$pointer])) {
                        continue;
                    }

                    // Core takes every id that is no plain integer for a new
                    // record.
                    $uid  = RecordId::uidOf($id);
                    $copy = $createdByCore && $uid === 0
                        ? ['pid' => $this->pageOf($table, $values['pid'] ?? null), 'language' => $values[$tca[$table]['ctrl']['languageField'] ?? ''] ?? null]
                        : null;
                    $checked = $this->checkedPointer($table, $uid, $pointer, $values[$pointer], $columns, $copy, $dataHandler);
                    if ($checked === null) {
                        /** @phpstan-ignore property.internal */
                        unset($dataHandler->datamap[$table][$id][$pointer]);
                    } else {
                        // Core stores exactly what was checked.
                        /** @phpstan-ignore property.internal */
                        $dataHandler->datamap[$table][$id][$pointer] = $checked;
                    }
                }
            }
        }
    }

    /**
     * Whether a user may edit a record that another one shares its secret with.
     */
    public function mayEditRecord(string $table, int $uid, BackendUserAuthentication $backendUser): bool
    {
        return $backendUser->isAdmin() || $this->mayEdit($table, $this->rowOf($table, $uid), null, $backendUser);
    }

    /**
     * Whether a FlexForm column can have a vault field: in a data structure the
     * TCA names, because the type of the record can change, or in the one core
     * builds for the row. A structure of the row that cannot be read fails.
     *
     * @param array<string, mixed> $row
     */
    public function canHoldVaultFields(string $table, string $column, array $row): bool
    {
        /** @var array<string, array{columns?: array<string, array{config?: array{default?: mixed}}>}> $tca */
        $tca = $GLOBALS['TCA'] ?? [];

        // A new record need not submit the field that selects the structure.
        return $this->haveVaultElements($table, [$column], $row + array_map(static fn (array $field): mixed => $field['config']['default'] ?? '', $tca[$table]['columns'] ?? []));
    }

    /**
     * Core's own copy instance runs inside another DataHandler and changes no
     * texts. Nothing a user submits sets either, and a user's data map runs
     * before the commands of the same request.
     */
    public function isDuplicationPass(DataHandler $dataHandler): bool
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
     * The pointer in its plain form, or null when it must not be saved.
     *
     * @param int                                    $uid     0 for a new record
     * @param array{vault: bool, flex: list<string>} $columns
     * @param array{pid: int, language: mixed}|null  $copy    where core creates a copy or a translation, and in which language
     */
    private function checkedPointer(string $table, int $uid, string $pointer, mixed $submitted, array $columns, ?array $copy, DataHandler $dataHandler): int|string|null
    {
        $outcome = $uid > 0 ? 'The other changes are saved.' : 'The new record is saved without it.';
        $parent  = $this->plainPointer($table, $submitted, $dataHandler);
        if ($parent === null) {
            $this->logError($dataHandler, $table, $uid, sprintf('The field "%s" was not saved: it does not name one record. %s', $pointer, $outcome));

            return null;
        }

        if ($parent === 0 || is_string($parent)) {
            return $parent;
        }

        try {
            // A version of another workspace holds what is not published yet.
            $parent = $this->liveUidOf($table, $parent);
            $stored = $uid > 0 ? $this->rowOf($table, $uid)[$pointer] ?? 0 : 0;
            if (is_numeric($stored) && $parent === $this->liveUidOf($table, (int) $stored)) {
                return $parent;
            }

            $row = $this->rowOf($table, $parent);
            // On the page of the original, core has asked for the right to edit
            // the content of that page.
            if ($copy !== null && $copy['pid'] === $this->intOf($row, 'pid', -1)) {
                return $parent;
            }

            // First: a data structure that cannot be read does not matter then.
            if ($this->mayEdit($table, $row, $copy['language'] ?? null, $dataHandler->BE_USER)) {
                return $parent;
            }

            if (!$columns['vault'] && !$this->haveVaultElements($table, $columns['flex'], $row)) {
                return $parent;
            }

            $this->logError($dataHandler, $table, $uid, sprintf('The field "%s" was not saved: the record shares its vault fields with record %d of the same table then, and you may not edit that one. %s', $pointer, $parent, $outcome));
        } catch (Throwable $e) {
            // A check that fails proves nothing.
            $this->logError($dataHandler, $table, $uid, sprintf('The field "%s" was not saved, because the vault could not check it. %s %s', $pointer, $outcome, $this->failureReporter->report($e, ['table' => $table, 'uid' => $uid, 'field' => $pointer, 'operation' => 'language_parent'])));
        }

        return null;
    }

    /**
     * Whether one of these FlexForm columns can have a vault field: in a data
     * structure the TCA names, because the type of the parent can change, or in
     * the one core builds for the row, which an extension can have changed. A
     * structure of the row that cannot be read fails.
     *
     * @param list<string>         $columns
     * @param array<string, mixed> $row
     */
    private function haveVaultElements(string $table, array $columns, array $row): bool
    {
        $schema          = $this->tcaSchemaFactory->get($table);
        $schemaArguments = (new Typo3Version())->getMajorVersion() >= 14 ? [$schema] : [];
        foreach ($columns as $column) {
            if ($this->isVaultFieldConfigured($table, $column)) {
                return true;
            }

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

    private function isVaultFieldConfigured(string $table, string $column): bool
    {
        /** @var array<string, array{columns?: array<string, array<string, mixed>>, types?: array<array-key, array{columnsOverrides?: array<string, array<string, mixed>>}>}> $tca */
        $tca        = $GLOBALS['TCA'] ?? [];
        $structures = [$tca[$table]['columns'][$column]['config'] ?? null];
        foreach ($tca[$table]['types'] ?? [] as $type) {
            $structures[] = $type['columnsOverrides'][$column]['config'] ?? null;
        }

        $files = [];
        $found = false;
        $read  = static function (mixed $value) use (&$read, &$files, &$found): void {
            if (!is_string($value) || $found) {
                return;
            }

            $found = str_contains($value, 'vaultSecret');
            preg_match_all('/FILE:([^<\s]+)/', $value, $matches);
            foreach (array_diff($matches[1], $files) as $file) {
                $files[] = $file;
                $path    = GeneralUtility::getFileAbsFileName($file);
                $read($path !== '' && is_file($path) ? file_get_contents($path) : '');
            }
        };
        array_walk_recursive($structures, $read);

        return $found;
    }

    /**
     * The one record a submitted pointer names: its uid, 0 for none, or the id
     * of a record that is created in this run, which belongs to the user. Null
     * for everything else. Core decodes and splits values in several places, so
     * only plain forms are accepted: 5, "pages_5", "5,".
     */
    private function plainPointer(string $table, mixed $submitted, DataHandler $dataHandler): int|string|null
    {
        /** @var array<string, mixed> $tca */
        $tca     = $GLOBALS['TCA'] ?? [];
        $records = [];
        foreach (is_array($submitted) ? $submitted : explode(',', is_scalar($submitted) ? (string) $submitted : '?') as $item) {
            $item = is_scalar($item) ? trim((string) $item) : '?';
            if ($item === '' || $item === '0') {
                continue;
            }

            if (preg_match('/^(?:(\w+)_)?([1-9]\d*)$/D', $item, $match) === 1 && ($match[1] === '' || isset($tca[$match[1]]))) {
                $records[] = (int) $match[2];
            } elseif (preg_match('/^NEW[A-Za-z0-9.-]+$/D', $item) === 1 && $this->isCreatedByThisRun($table, $item, $dataHandler)) {
                $records[] = $item;
            } else {
                return null;
            }
        }

        return count($records) > 1 ? null : $records[0] ?? 0;
    }

    private function isCreatedByThisRun(string $table, string $id, DataHandler $dataHandler): bool
    {
        // Core replaces the id without looking at the table, so a record of
        // another table must not have it too.
        /** @phpstan-ignore property.internal */
        foreach ($dataHandler->datamap as $otherTable => $records) {
            if ((string) $otherTable !== $table && is_array($records) && isset($records[$id])) {
                return false;
            }
        }

        /** @phpstan-ignore property.internal, property.internal */
        return ($dataHandler->substNEWwithIDs_table[$id] ?? $table) === $table && isset($dataHandler->datamap[$table][$id]);
    }

    /**
     * The page a record is created on: a pid, or the negative uid of the record
     * it is placed after. -2 when it cannot be told, which is no parent's page.
     */
    private function pageOf(string $table, mixed $pid): int
    {
        if (!is_numeric($pid)) {
            return -2;
        }

        return (int) $pid >= 0 ? (int) $pid : $this->intOf($this->rowOf($table, -(int) $pid), 'pid', -2);
    }

    /**
     * @param array<string, mixed> $row
     */
    private function intOf(array $row, string $column, int $default): int
    {
        return is_numeric($row[$column] ?? null) ? (int) $row[$column] : $default;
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
     * @param mixed                $language the language to ask for instead of the record's own: a translator copies translations of records he may not edit for their language
     */
    private function mayEdit(string $table, array $row, mixed $language, BackendUserAuthentication $backendUser): bool
    {
        /** @var array<string, array{ctrl?: array{languageField?: string, security?: array{ignoreRootLevelRestriction?: bool}}}> $tca */
        $tca           = $GLOBALS['TCA'] ?? [];
        $languageField = $tca[$table]['ctrl']['languageField'] ?? '';
        if ($language !== null && isset($row[$languageField])) {
            $row[$languageField] = $language;
        }

        // A record that exists only in a workspace belongs to that workspace.
        if (!in_array($this->intOf($row, 't3ver_wsid', 0), [0, $backendUser->workspace], true)) {
            return false;
        }

        if ($row === [] || !$backendUser->check('tables_modify', $table) || !$this->hasRecordAccess($table, $row, $backendUser)) {
            return false;
        }

        $pid = $row['pid'] ?? null;
        if ($table !== 'pages' && is_numeric($pid) && (int) $pid === 0) {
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
