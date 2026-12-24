<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Hook;

use Netresearch\NrVault\Exception\SecretNotFoundException;
use Netresearch\NrVault\Service\VaultServiceInterface;
use Netresearch\NrVault\Utility\IdentifierValidator;
use Netresearch\NrVault\Utility\RecordId;
use Netresearch\NrVault\Utility\TranslationSharedSecretResolver;
use Netresearch\NrVault\Utility\VaultFieldResolver;
use Throwable;
use TYPO3\CMS\Core\Configuration\FlexForm\FlexFormTools;
use TYPO3\CMS\Core\Database\ConnectionPool;
use TYPO3\CMS\Core\DataHandling\DataHandler;
use TYPO3\CMS\Core\Schema\TcaSchemaFactory;
use TYPO3\CMS\Core\Utility\GeneralUtility;

use function array_diff_key;
use function array_filter;
use function array_intersect_key;
use function array_key_exists;
use function array_unique;
use function array_values;
use function array_walk_recursive;
use function count;
use function in_array;
use function is_array;
use function is_numeric;
use function is_string;
use function sprintf;
use function strtolower;
use function trim;

/**
 * A FlexForm column with vault fields names only secrets that the record holds
 * already, that belong to the record it follows as a translation, or that this
 * save creates.
 *
 * It reads the whole value, whatever its form. {@see FlexFormVaultHook} has
 * replaced what a form submits for a vault field before this hook runs.
 */
final readonly class FlexFormSecretReferenceHook
{
    private const DUPLICATION_COMMANDS = ['copy', 'localize', 'copyToLanguage', 'inlineLocalizeSynchronize'];

    public function __construct(
        private ConnectionPool $connectionPool,
        private FlexFormTools $flexFormTools,
        private TcaSchemaFactory $tcaSchemaFactory,
        private VaultServiceInterface $vaultService,
        private TranslationSharedSecretResolver $translationSharedSecretResolver,
        private VaultFieldResolver $vaultFieldResolver,
        private WorkspaceVersionLookup $workspaceVersionLookup,
        private LanguageParentHook $languageParentHook,
        private FlexFormVaultHook $flexFormVaultHook,
        private VaultFailureReporter $failureReporter,
    ) {}

    /**
     * What is left out here does not appear in the history of the record.
     */
    public function processDatamap_preProcessFieldArray(mixed &$fieldArray, string $table, string|int $id, DataHandler $dataHandler): void // NOSONAR: TYPO3 DataHandler hook method name (fixed API contract)
    {
        $this->leaveOutForeignSecrets($fieldArray, $table, $id, $dataHandler);
    }

    /**
     * Once more for the value core writes: it evaluates what was submitted.
     */
    public function processDatamap_postProcessFieldArray(string $status, string $table, string|int $id, mixed &$fieldArray, DataHandler $dataHandler): void // NOSONAR: TYPO3 DataHandler hook method name (fixed API contract)
    {
        $this->leaveOutForeignSecrets($fieldArray, $table, $id, $dataHandler);
    }

    /**
     * A copy gets clones of the secrets in its vault fields. Where the kind of
     * the record selects the data structure, it keeps no other identifier of
     * the original either, except those of the record it follows. Runs after
     * {@see FlexFormVaultHook}.
     */
    public function processCmdmap_postProcess(string $command, string $table, string|int $id, mixed $value, DataHandler $dataHandler): void // NOSONAR: TYPO3 DataHandler hook method name (fixed API contract)
    {
        if (!in_array($command, self::DUPLICATION_COMMANDS, true)) {
            return;
        }

        /** @phpstan-ignore property.internal */
        foreach ($dataHandler->copyMappingArray as $copiedTable => $copies) {
            $copiedTable = (string) $copiedTable;
            foreach (is_array($copies) && $this->tcaSchemaFactory->has($copiedTable) ? $this->tcaSchemaFactory->get($copiedTable)->getFields() : [] as $field) {
                $column = $field->getName();
                if (($field->getConfiguration()['type'] ?? '') !== 'flex' || !$this->hasSeveralStructures($copiedTable, $column)) {
                    continue;
                }

                foreach ($copies as $original => $copy) {
                    if (is_numeric($copy)) {
                        $this->emptySharedElements($copiedTable, $column, (int) $original, (int) $copy, $dataHandler);
                    }
                }
            }
        }
    }

    private function emptySharedElements(string $table, string $column, int $original, int $copy, DataHandler $dataHandler): void
    {
        try {
            $stored = trim((string) $this->translationSharedSecretResolver->readColumn($table, $copy, $column));
            $shared = $this->identifiersIn($stored) ?? [];
            if ($shared === []) {
                return;
            }

            // In a workspace core copies the version of the original.
            $shared = array_intersect_key($shared, $this->identifiersOf($table, $original, $column, $dataHandler));
            $shared = array_filter($this->withoutThoseOfFollowedRecords($shared, [], $table, $copy, $column, $dataHandler), $this->isSecret(...));
            $value  = $shared === [] ? null : GeneralUtility::xml2arrayProcess($stored);
            if (!is_array($value) || !$this->languageParentHook->canHoldVaultFields($table, $column, $this->flexFormVaultHook->resolveRecordRow($table, $copy, []))) {
                return;
            }

            array_walk_recursive($value, static function (mixed &$leaf) use ($shared): void {
                if (is_string($leaf) && isset($shared[strtolower(trim($leaf))])) {
                    $leaf = '';
                }
            });
            /** @phpstan-ignore method.internal */
            $this->connectionPool->getConnectionForTable($table)->update($table, [$column => $this->flexFormTools->flexArray2Xml($value)], ['uid' => $copy]);
        } catch (Throwable $e) {
            // A check that fails proves nothing.
            $context = ['table' => $table, 'uid' => $copy, 'field' => $column, 'operation' => 'flexform_copy_reference'];
            $message = 'The field "%s" of the copy was emptied, because the vault could not check it. %s';
            $report  = $this->failureReporter->report($e, $context);

            try {
                $this->connectionPool->getConnectionForTable($table)->update($table, [$column => ''], ['uid' => $copy]);
            } catch (Throwable $emptyingFailure) {
                $message = 'The field "%s" of the copy could not be checked and not be emptied. Delete the copy. %s';
                $report  = $this->failureReporter->report($emptyingFailure, $context);
            }

            /** @phpstan-ignore method.internal */
            $dataHandler->log($table, $copy, 1, null, 1, sprintf($message, $column, $report));
        }
    }

    /**
     * Whether the kind of a record selects the data structure of the column.
     */
    private function hasSeveralStructures(string $table, string $column): bool
    {
        /** @var array<string, array{columns?: array<string, array{config?: array{ds?: mixed}}>, types?: array<array-key, array{columnsOverrides?: array<string, array{config?: array{ds?: mixed}}>}>}> $tca */
        $tca        = $GLOBALS['TCA'] ?? [];
        $structures = $tca[$table]['columns'][$column]['config']['ds'] ?? null;
        if (is_array($structures) && count($structures) > 1) {
            return true;
        }

        foreach ($tca[$table]['types'] ?? [] as $type) {
            if (isset($type['columnsOverrides'][$column]['config']['ds'])) {
                return true;
            }
        }

        return false;
    }

    private function leaveOutForeignSecrets(mixed &$fieldArray, string $table, string|int $id, DataHandler $dataHandler): void
    {
        if (!is_array($fieldArray) || !$this->tcaSchemaFactory->has($table)) {
            return;
        }

        // Core reads what it copies or translates from the database, see
        // processCmdmap_postProcess(), and an administrator may import records that name secrets.
        /** @phpstan-ignore property.internal */
        if ((RecordId::isNew($id) && $this->languageParentHook->isDuplicationPass($dataHandler)) || ($dataHandler->isImporting && $dataHandler->BE_USER->isAdmin())) {
            return;
        }

        foreach ($this->tcaSchemaFactory->get($table)->getFields() as $field) {
            $column = $field->getName();
            if (($field->getConfiguration()['type'] ?? '') !== 'flex' || !isset($fieldArray[$column]) || $fieldArray[$column] === '' || $this->isConfiguredDefault($table, $id, $column, $dataHandler)) {
                continue;
            }

            /** @var array<string, mixed> $fieldArray */
            $refusal = $this->refusalOf($fieldArray, $table, $id, $column, $dataHandler);
            if ($refusal !== null) {
                unset($fieldArray[$column]);
                $this->flexFormVaultHook->forgetPendingSecrets($dataHandler, $table, $id, $column);
                /** @phpstan-ignore method.internal */
                $dataHandler->log($table, RecordId::uidOf($id), RecordId::isNew($id) ? 1 : 2, null, 1, sprintf('The field "%s" was not saved: %s', $column, $refusal));
            }
        }
    }

    /**
     * A default the administrator configured was not submitted.
     */
    private function isConfiguredDefault(string $table, string|int $id, string $column, DataHandler $dataHandler): bool
    {
        /** @phpstan-ignore property.internal */
        $submitted = $dataHandler->datamap[$table][$id] ?? null;

        return RecordId::isNew($id) && is_array($submitted) && !array_key_exists($column, $submitted);
    }

    /**
     * Why the column stays out of the write, or null when it can be saved.
     *
     * @param array<string, mixed> $fieldArray
     */
    private function refusalOf(array $fieldArray, string $table, string|int $id, string $column, DataHandler $dataHandler): ?string
    {
        try {
            if (!$this->namesForeignSecret($fieldArray, $table, $id, $column, $dataHandler)) {
                return null;
            }

            $reason = 'it may only name vault secrets that belong to this record. The other changes are saved.';
        } catch (Throwable $e) {
            // A check that fails proves nothing.
            $reason = 'the vault could not check it. The other changes are saved. ' . $this->failureReporter->report($e, ['table' => $table, 'uid' => RecordId::uidOf($id), 'field' => $column, 'operation' => 'flexform_reference']);
        }

        return $this->identifiersIn($fieldArray[$column]) === null ? 'its value is no valid FlexForm. The other changes are saved.' : $reason;
    }

    /**
     * @param array<string, mixed> $fieldArray
     */
    private function namesForeignSecret(array $fieldArray, string $table, string|int $id, string $column, DataHandler $dataHandler): bool
    {
        $uid   = RecordId::uidOf($id);
        $named = $this->identifiersIn($fieldArray[$column]);
        if ($named === [] || ($uid > 0 && $fieldArray[$column] === $this->translationSharedSecretResolver->readColumn($table, $uid, $column))) {
            return false;
        }

        if ($named !== null) {
            $foreign = array_diff_key($named, $this->identifiersOf($table, $uid, $column, $dataHandler));
            $foreign = $this->withoutThoseOfFollowedRecords($foreign, $fieldArray, $table, $id, $column, $dataHandler);
            if (array_filter($foreign, $this->isSecret(...)) === []) {
                return false;
            }
        }

        return $this->languageParentHook->canHoldVaultFields($table, $column, $this->flexFormVaultHook->resolveRecordRow($table, $id, $fieldArray));
    }

    /**
     * The identifiers anywhere in a FlexForm value, by their lower-case form:
     * some databases find a secret by either. Null when it cannot be read.
     *
     * @return array<string, list<string>>|null
     */
    private function identifiersIn(mixed $value): ?array
    {
        if (is_string($value)) {
            // Trimmed, as xml2array() reads it for those who use the value.
            $value = trim($value) === '' ? [] : GeneralUtility::xml2arrayProcess(trim($value));
        }

        if (!is_array($value)) {
            return null;
        }

        $identifiers = [];
        array_walk_recursive($value, static function (mixed $leaf) use (&$identifiers): void {
            $leaf = is_string($leaf) ? trim($leaf) : '';
            if (IdentifierValidator::looksLikeVaultIdentifier($leaf)) {
                $identifiers[strtolower($leaf)][] = $leaf;
            }
        });

        return $identifiers;
    }

    /**
     * The identifiers a record holds in the column: in its own row, in its
     * version of the current workspace and in its live record.
     *
     * @return array<string, list<string>>
     */
    private function identifiersOf(string $table, int $uid, string $column, DataHandler $dataHandler): array
    {
        if ($uid <= 0) {
            return [];
        }

        $values  = [$this->translationSharedSecretResolver->readColumn($table, $uid, $column)];
        $liveUid = $uid;
        if ($this->workspaceVersionLookup->isWorkspaceAware($table)) {
            $original = $this->translationSharedSecretResolver->readColumn($table, $uid, 't3ver_oid');
            if (is_numeric($original) && (int) $original > 0) {
                $liveUid  = (int) $original;
                $values[] = $this->translationSharedSecretResolver->readColumn($table, $liveUid, $column);
            }
        }

        $values[] = $this->workspaceVersionLookup->versionOf($table, $liveUid, $this->workspaceVersionLookup->workspaceOfWrite($table, $dataHandler), true)[$column] ?? null;

        $identifiers = [];
        foreach ($values as $value) {
            $identifiers += $this->identifiersIn($value) ?? [];
        }

        return $identifiers;
    }

    /**
     * @param array<string, list<string>> $identifiers
     * @param array<string, mixed>        $fieldArray
     *
     * @return array<string, list<string>>
     */
    private function withoutThoseOfFollowedRecords(array $identifiers, array $fieldArray, string $table, string|int $id, string $column, DataHandler $dataHandler): array
    {
        foreach ($identifiers === [] ? [] : $this->recordsItSharesWith($fieldArray, $table, $id, $column, $dataHandler) as $followed) {
            $identifiers = array_diff_key($identifiers, $this->identifiersOf($table, $followed, $column, $dataHandler));
        }

        return $identifiers;
    }

    /**
     * The records whose secrets this one may share, because it is their
     * translation. A column that is not translatable always holds the value of
     * the parent, and {@see LanguageParentHook} has checked the right to that
     * parent. With a synchronised column the user needs that right in the save.
     *
     * @param array<string, mixed> $fieldArray
     *
     * @return list<int>
     */
    private function recordsItSharesWith(array $fieldArray, string $table, string|int $id, string $column, DataHandler $dataHandler): array
    {
        if ($this->translationSharedSecretResolver->isSharedColumn($table, $column)) {
            return [$this->translationSharedSecretResolver->resolveParentUid($table, $id, $fieldArray)];
        }

        if (!$this->vaultFieldResolver->isSynchronisedColumn($table, $column)) {
            return [];
        }

        return array_values(array_filter(
            $this->translationSharedSecretResolver->parentAndSource($table, $id, $fieldArray),
            fn (int $followed): bool => $this->languageParentHook->mayEditRecord($table, $followed, $dataHandler->BE_USER),
        ));
    }

    /**
     * Any other text of this form is content. A lookup that fails for another
     * reason than a missing secret throws.
     *
     * @param list<string> $spellings of one identifier
     */
    private function isSecret(array $spellings): bool
    {
        foreach (array_unique($spellings) as $identifier) {
            if ($this->vaultService->exists($identifier)) {
                return true;
            }

            try {
                $this->vaultService->getMetadata($identifier);

                return true;
            } catch (SecretNotFoundException) {
                continue;
            }
        }

        return false;
    }
}
