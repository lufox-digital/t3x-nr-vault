<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Hook;

use Exception;
use Netresearch\NrVault\Domain\Dto\SecretRecordLink;
use Netresearch\NrVault\Exception\SecretNotFoundException;
use Netresearch\NrVault\Hook\Dto\PendingSecret;
use Netresearch\NrVault\Service\VaultFieldPermission;
use Netresearch\NrVault\Service\VaultFieldPermissionService;
use Netresearch\NrVault\Service\VaultServiceInterface;
use Netresearch\NrVault\Task\OrphanCleanupTask;
use Netresearch\NrVault\Utility\IdentifierValidator;
use Netresearch\NrVault\Utility\TranslationSharedSecretResolver;
use Netresearch\NrVault\Utility\VaultFieldResolver;
use Throwable;
use TYPO3\CMS\Core\Authentication\BackendUserAuthentication;
use TYPO3\CMS\Core\Authentication\CommandLineUserAuthentication;
use TYPO3\CMS\Core\Database\Connection;
use TYPO3\CMS\Core\Database\ConnectionPool;
use TYPO3\CMS\Core\DataHandling\DataHandler;
use TYPO3\CMS\Core\Type\ContextualFeedbackSeverity;

use function array_search;
use function implode;
use function in_array;
use function is_array;
use function is_numeric;
use function is_string;
use function spl_object_id;
use function sprintf;

/**
 * DataHandler hook for vault secret TCA fields.
 *
 * Intercepts record save operations to store vault secrets
 * and handles record deletion to clean up secrets.
 *
 * Vault identifiers are UUIDs stored directly in the database field.
 * This allows:
 * - Direct use of field value as vault identifier
 * - Reuse of secrets across multiple records (future)
 * - Portability (identifiers don't depend on table/field/uid)
 */
final class DataHandlerHook
{
    /**
     * The DataHandler commands that duplicate a record.
     *
     * Every one of them writes the new record through a nested
     * `process_datamap()` pass in which the vault field carries the SOURCE
     * record's identifier as a plain string — indistinguishable from a freshly
     * typed secret. {@see processDatamap_preProcessFieldArray()} therefore
     * refuses to interpret such a value while one of these commands is running,
     * and {@see processCmdmap_postProcess()} clones the source secrets
     * afterwards, for every record the command duplicated.
     */
    private const DUPLICATION_COMMANDS = ['copy', 'localize', 'copyToLanguage', 'inlineLocalizeSynchronize'];

    /** The scope notice of a delete cancelled before its first secret was deleted. */
    private const NOTHING_DELETED_NOTICE = 'No secret of this record was deleted.';

    /**
     * Pending secrets to be stored after database operations.
     *
     * @var array<string, array<string|int, array<string, PendingSecret>>>
     */
    private array $pendingSecrets = [];

    /**
     * The identifier a field's clear control emptied before the editor typed a
     * new value: the old secret is deleted after the write, next to the new one.
     *
     * @var array<string, array<string|int, array<string, string>>>
     */
    private array $pendingRetypes = [];

    /**
     * The DataHandler instances that are currently between the
     * `processCmdmap_preProcess()` and `processCmdmap_postProcess()` call of a
     * duplicating command, each with the number of such commands in flight.
     *
     * Counted rather than flagged: a hook of another extension may run a nested
     * command inside one, and the inner command's postProcess must not end the
     * outer one's duplication context.
     *
     * This is the ONLY signal the datamap pass uses. Keying on "the value looks
     * like a vault identifier" instead would let any caller point a new record
     * at an existing secret by submitting its identifier, bypassing that
     * secret's access control.
     *
     * @var array<int, int> spl_object_id() of the DataHandler => commands in flight
     */
    private array $duplicationCommands = [];

    /** @var array<string, list<string>> Per-table cache of vault field names */
    private array $vaultFieldCache = [];

    /** @var array<string, list<string>> Per-table cache of vault fields shared with translations */
    private array $sharedVaultFieldCache = [];

    /**
     * Record deletes (keyed by table) whose vault-secret cleanup failed in
     * processCmdmap_preProcess() and that must therefore be cancelled in
     * processCmdmap(): deleting the record while its secret survives would
     * orphan the secret AND hide the failed (possibly denied) vault delete
     * behind an apparently successful record removal. Entries are consumed
     * when the cancel is applied.
     *
     * @var array<string, array<int, true>>
     */
    private array $deniedDeletions = [];

    /**
     * Vault fields a publish would have changed on the live record: the live
     * record holds a secret, its version something else. The version's field
     * is set to the live identifier in processCmdmap_preProcess(), and what
     * it held is settled in processCmdmap_postProcess() of the same
     * DataHandler.
     *
     * @var array<int, array<string, array<int, array<string, string>>>> spl_object_id() of the DataHandler => table => version uid => field => identifier the version held
     */
    private array $keptLiveSecrets = [];

    public function __construct(
        private readonly ConnectionPool $connectionPool,
        private readonly VaultServiceInterface $vaultService,
        private readonly VaultFieldResolver $vaultFieldResolver,
        private readonly TranslationSharedSecretResolver $translationSharedSecretResolver,
        private readonly PendingSecretExtractor $pendingSecretExtractor,
        private readonly PendingSecretPersister $pendingSecretPersister,
        private readonly VaultFailureReporter $failureReporter,
        private readonly VaultFieldPermissionService $fieldPermissionService,
        private readonly FlexFormVaultHook $flexFormVaultHook,
        private readonly RecordLinkFactoryInterface $recordLinkFactory,
        private readonly WorkspaceVersionLookup $workspaceVersionLookup,
        private readonly WorkspaceDiscardCleanup $workspaceDiscardCleanup,
        private readonly RecordDeleteCleanup $recordDeleteCleanup,
    ) {}

    /**
     * TYPO3 14 recreates scheduler tasks at execution time. Bind cleanup to
     * the authenticated creator on insert, outside the editable TCA fields
     * and JSON parameters. Other hooks may have cancelled the write.
     */
    public function processDatamap_postProcessFieldArray(// NOSONAR: TYPO3 DataHandler hook method name (fixed API contract)
        string $status,
        string $table,
        string|int $id,
        mixed &$fieldArray,
        DataHandler $dataHandler,
    ): void {
        if ($table !== 'tx_scheduler_task' || !is_array($fieldArray)) {
            return;
        }

        unset($fieldArray['nr_vault_creator_uid']);
        if ($status !== 'new' || ($fieldArray['tasktype'] ?? null) !== OrphanCleanupTask::class) {
            return;
        }

        $user = $dataHandler->BE_USER;
        if (!$user instanceof CommandLineUserAuthentication) {
            $fieldArray['nr_vault_creator_uid'] = $user->getUserId() ?? 0;
        }
    }

    /**
     * Called before database operations.
     * Extracts vault field values and generates UUIDs for new secrets.
     *
     * @param array<string, mixed> $fieldArray
     * @param DataHandler|null     $dataHandler Passed by DataHandler::process_datamap();
     *                                          optional so the hook stays callable with
     *                                          the three documented arguments
     */
    public function processDatamap_preProcessFieldArray(// NOSONAR: TYPO3 DataHandler hook method name (fixed API contract)
        array &$fieldArray,
        string $table,
        string|int $id,
        ?DataHandler $dataHandler = null,
    ): void {
        $vaultFieldNames = $this->getVaultFieldNames($table);

        foreach ($vaultFieldNames as $fieldName) {
            // Check if field is in the data being saved
            if (!isset($fieldArray[$fieldName])) {
                continue;
            }

            // The field is not translatable (`l10n_mode = exclude`) and this
            // record is a translation: its secret is the default-language
            // record's secret. Core's DataMapProcessor pushes the default
            // record's value into every translation's data map — as the stored
            // identifier on an ordinary update, and as the whole submitted
            // value when the default record's field is written — and both
            // shapes reach this hook under a translation's uid. The only
            // correct outcome is the identifier the DEFAULT record holds, read
            // from the database and never from the request, so nothing a caller
            // submits can point a translation at a foreign secret.
            $sharedIdentifier = $this->resolveSharedTranslationIdentifier($table, $fieldName, $id, $fieldArray, $dataHandler);
            if ($sharedIdentifier !== null) {
                $fieldArray[$fieldName] = $sharedIdentifier;
                continue;
            }

            // A duplicating command (copy, localize, …) is running and this is
            // the nested pass that writes the new record: the value is the
            // SOURCE record's stored identifier, not a secret anybody typed.
            // Clear it — processCmdmap_postProcess() clones the source secret
            // into the new record afterwards. Keeping the identifier would let
            // the two records share one secret until then; storing it as a
            // value would create a secret whose plaintext is an identifier.
            if ($this->isRecordDuplicationPass($fieldArray[$fieldName], $id, $dataHandler)) {
                $fieldArray[$fieldName] = '';
                continue;
            }

            $pending = $this->pendingSecretExtractor->extract($fieldArray[$fieldName]);

            // Skip if empty and no existing value
            if (!$pending instanceof PendingSecret) {
                unset($fieldArray[$fieldName]);
                continue;
            }

            // A value change was submitted for this field - re-check the TSconfig
            // permission the FormEngine element only enforced in the markup.
            if (!$this->isFieldWritable($table, $fieldName)) {
                unset($fieldArray[$fieldName]);
                $this->logDeniedWrite($table, $id, $fieldName, $dataHandler);
                continue;
            }

            // In a workspace the write goes to a version, and publishing never
            // changes a live secret: a secret the live record holds can only be
            // changed in the live workspace (#589). A new secret, where the
            // live record has none, is stored for the version.
            if ($this->refusesWorkspaceChange($table, $fieldName, $id, $dataHandler)) {
                unset($fieldArray[$fieldName]);
                continue;
            }

            // An update acts on the identifier the record itself stores, never on
            // the one the form submits: a foreign identifier would rotate or
            // delete another record's secret.
            if (!$this->submittedIdentifierBelongsToRecord($table, $fieldName, $pending, $id, $dataHandler)) {
                unset($fieldArray[$fieldName]);
                continue;
            }

            // The clear control blanks only the checksum, so a retyped field
            // arrives as a new secret that still names the old identifier. The
            // old secret is cleared as well, or it would stay in the vault and
            // in the workspace versions.
            $retyped = $pending->isNew ? $this->retypedIdentifier($fieldArray[$fieldName]) : '';
            if ($retyped !== '') {
                if (!$this->submittedIdentifierBelongsToRecord($table, $fieldName, PendingSecret::createUpdate('', $retyped, ''), $id, $dataHandler)) {
                    unset($fieldArray[$fieldName]);
                    continue;
                }

                $this->pendingRetypes[$table][$id][$fieldName] = $retyped;
            }

            // Store pending secret for post-processing
            $this->pendingSecrets[$table][$id][$fieldName] = $pending;

            // Store UUID in the database field (empty string if clearing)
            $fieldArray[$fieldName] = $pending->value !== '' ? $pending->identifier : '';
        }
    }

    /**
     * Called after database operations.
     * Stores vault secrets with the generated UUIDs.
     *
     * @param array<string, mixed> $fieldArray
     */
    public function processDatamap_afterDatabaseOperations(// NOSONAR: TYPO3 DataHandler hook method name (fixed API contract)
        string $status,
        string $table,
        string|int $id,
        array $fieldArray,
        DataHandler $dataHandler,
    ): void {
        // Get actual UID for new records
        $uidRaw = $id;
        if ($status === 'new') {
            $uidRaw = $dataHandler->substNEWwithIDs[$id] ?? $id;
        }

        $uid = is_numeric($uidRaw) ? (int) $uidRaw : 0;

        // Process pending secrets for this record. In a workspace core writes
        // a live uid's data to its version and passes the version uid here,
        // while the pending secret was registered under the live uid (#582).
        $pendingKey       = $this->pendingKeyOf($table, $id, $uid, $status, $dataHandler);
        $pendingForRecord = $this->pendingSecrets[$table][$pendingKey] ?? [];

        // The old secret of a retyped field goes first: the new one is stored
        // only where its clear succeeded.
        $work       = [];
        $retyped    = $this->pendingRetypes[$table][$pendingKey] ?? [];
        $clearFails = [];
        foreach ($retyped as $fieldName => $oldIdentifier) {
            $work[] = [$fieldName, PendingSecret::createUpdate('', $oldIdentifier, ''), true];
        }

        foreach ($pendingForRecord as $fieldName => $pending) {
            $work[] = [$fieldName, $pending, false];
        }

        foreach ($work as [$fieldName, $pending, $isRetypeClear]) {
            if (!$isRetypeClear && isset($clearFails[$fieldName])) {
                continue;
            }

            // A record that shares the old secret (a translation, a synchronized
            // one above all) keeps it: only this record's reference is replaced.
            if ($isRetypeClear && $this->isHeldByAnotherRecord($table, $fieldName, $pending->identifier, $uid)) {
                continue;
            }

            // Roll back the dangling UUID - clear the field so no orphan
            // reference remains. New records always clear (no prior value);
            // updates keep the prior identifier IFF a prior checksum was
            // captured (i.e. the old secret actually existed).
            $rollbackValue = '';
            if ($isRetypeClear || (!$pending->isNew && $pending->originalChecksum !== '')) {
                $rollbackValue = $pending->identifier;
            }

            // Filled by the failure-message factory below when persist() catches.
            // Captured here so the flash message and the DataHandler log detail —
            // which core replays to the same user — carry the SAME correlation
            // reference for one failure, and neither carries the cause.
            $userMessage = '';

            $error = $this->pendingSecretPersister->persist(
                $pending,
                // Built only for a new secret, inside the persister's failure
                // handling: the live-uid lookup is a query that may fail.
                fn (): array => [
                    'metadata' => $this->recordLinkFactory->forField(
                        SecretRecordLink::SOURCE_TCA_FIELD,
                        $table,
                        $fieldName,
                        $uid,
                    ),
                ],
                'TCA field cleared',
                'TCA field updated',
                function (Throwable $e) use ($table, $fieldName, $uid, $pending, &$userMessage): string {
                    $userMessage = $this->failureReporter->report($e, [
                        'table'      => $table,
                        'field'      => $fieldName,
                        'uid'        => $uid,
                        'identifier' => $pending->identifier,
                        'operation'  => 'tca_field',
                    ]);

                    return sprintf(
                        'Vault storage failed for field "%s" on %s:%d: %s The field value has been rolled back.',
                        $fieldName,
                        $table,
                        $uid,
                        $userMessage,
                    );
                },
                function () use ($table, $uid, $fieldName, $rollbackValue): void {
                    $this->rollBackField($table, $uid, $fieldName, $rollbackValue);
                },
            );

            if ($error instanceof Throwable) {
                /** @phpstan-ignore method.internal */
                $dataHandler->log(
                    $table,
                    $uid,
                    $status === 'new' ? 1 : 2,
                    null,
                    1,
                    'Vault error for field "' . $fieldName . '": ' . $userMessage,
                );
                $clearFails[$fieldName] = $isRetypeClear;

                continue;
            }

            if ($pending->value === '' && $pending->identifier !== '') {
                $this->emptyVersionsHolding($table, $fieldName, $pending->identifier, $uid, $dataHandler);
            }
        }

        // Clean up pending secrets
        unset($this->pendingSecrets[$table][$pendingKey], $this->pendingRetypes[$table][$pendingKey]);
    }

    /**
     * Called before every command.
     * Checks the vault secrets of a record to be deleted, and keeps the live
     * secrets of a record whose workspace version is published.
     *
     * @param bool|array<string, mixed> $pasteUpdate TYPO3 core defaults this to `false`
     *                                               but reassigns it to `$value['update']`
     *                                               (an array) on the localize / copy-to-
     *                                               language path, so the type must accept
     *                                               both to avoid a TypeError before the
     *                                               command guard below runs
     */
    public function processCmdmap_preProcess(// NOSONAR: TYPO3 DataHandler hook method name (fixed API contract)
        string $command,
        string $table,
        string|int $id,
        mixed $value,
        DataHandler $dataHandler,
        bool|array $pasteUpdate,
    ): void {
        $this->workspaceDiscardCleanup->beginCommand($dataHandler);
        $this->recordDeleteCleanup->beginCommand($dataHandler);

        if (in_array($command, self::DUPLICATION_COMMANDS, true)) {
            $handlerId                             = spl_object_id($dataHandler);
            $this->duplicationCommands[$handlerId] = ($this->duplicationCommands[$handlerId] ?? 0) + 1;
        }

        if ($command === 'version') {
            $this->keepLiveSecretsOnPublish($table, $id, $value, $dataHandler);

            return;
        }

        if ($command !== 'delete') {
            return;
        }

        $vaultFields = $this->getVaultFieldNames($table);
        if ($vaultFields === []) {
            return;
        }

        // Read the whole row: the vault fields hold the UUIDs, and the FlexForm
        // preflight below resolves its data structure from the record-type
        // columns. The default restrictions skip a record that is already
        // soft-deleted (and also hidden or time-restricted ones), so a delete
        // of a record in the recycler collects nothing, and
        // RecordDeleteCleanup never mistakes it for one this command deleted.
        $connection = $this->connectionPool
            ->getConnectionForTable($table);

        $record = $connection->select(
            ['*'],
            $table,
            ['uid' => (int) $id],
        )->fetchAssociative();

        if ($record === false) {
            return;
        }

        // In a workspace core never deletes a live row of a workspace-aware
        // table: a delete of the live record, or of its modified version,
        // turns that version into a delete placeholder, and the live record
        // keeps its secret until the deletion is published (#590). A live
        // record whose version is already a placeholder has that version
        // discarded instead; its own secrets are checked before core does it.
        if ($this->workspaceVersionLookup->deleteMakesAPlaceholder($table, $record, $dataHandler)) {
            $this->preflightSecretDeletions(
                $table,
                (int) $id,
                $this->workspaceDiscardCleanup->secretsOfDiscardedPlaceholder($table, $record, $vaultFields, $dataHandler),
                $dataHandler,
            );

            return;
        }

        $uid = (int) $id;

        /** @var array<string, string> $identifiers field name => vault identifier */
        $identifiers = [];
        foreach ($vaultFields as $fieldName) {
            $vaultIdentifier = $record[$fieldName] ?? '';
            if (!is_string($vaultIdentifier)) {
                continue;
            }

            if ($vaultIdentifier === '') {
                continue;
            }

            $identifiers[$fieldName] = $vaultIdentifier;
        }

        // A secret another live record still references is not this record's to
        // delete: a translation shares the default-language record's secret for
        // every `l10n_mode = exclude` field, so deleting the translation must
        // leave that secret — and the default record's credential — intact.
        foreach ($identifiers as $fieldName => $vaultIdentifier) {
            if ($this->isIdentifierReferencedElsewhere($table, $fieldName, $vaultIdentifier, $uid)) {
                unset($identifiers[$fieldName]);
            }
        }

        if ($identifiers === []) {
            return;
        }

        // Preflight: a vault delete cannot be undone through the vault (no
        // restore path), so a partially applied multi-field cleanup cannot be
        // compensated. Assert
        // every field's delete gate BEFORE removing the first secret — a record
        // whose second field is denied must lose neither secret.
        if (!$this->preflightSecretDeletions($table, $uid, $identifiers, $dataHandler)) {
            return;
        }

        // FlexFormVaultHook checks the record's FlexForm references again
        // while core runs the delete. Preflight them now as well, so a refused
        // or unlocatable FlexForm reference cancels the delete here, as a
        // refused plain secret does.
        $flexFieldName  = '';
        $flexIdentifier = null;

        try {
            $this->flexFormVaultHook->preflightRecordDeletion($table, $uid, $record, $flexFieldName, $flexIdentifier);
        } catch (Throwable $e) {
            $this->cancelRecordDeletion(
                $table,
                $uid,
                $flexFieldName,
                $flexIdentifier ?? '',
                $e,
                $dataHandler,
                self::NOTHING_DELETED_NOTICE,
            );

            return;
        }

        // Core runs its own delete checks (record and page permissions) only
        // after this hook, and may still keep the record. The secrets are
        // deleted in processCmdmap_postProcess(), once the record is gone
        // (#596).
        foreach ($identifiers as $fieldName => $vaultIdentifier) {
            $this->recordDeleteCleanup->collect($dataHandler, $table, $uid, $fieldName, $vaultIdentifier, false);
        }
    }

    /**
     * Called for every record core is asked to discard from a workspace.
     *
     * Only collected here, see {@see WorkspaceDiscardCleanup::collect()};
     * processCmdmap_postProcess() of the same DataHandler deletes.
     *
     * @param array<string, mixed> $record
     */
    public function processCmdmap_discardAction(// NOSONAR: TYPO3 DataHandler hook method name (fixed API contract)
        string $table,
        int $uid,
        array $record,
    ): void {
        $this->workspaceDiscardCleanup->collect($table, $uid, $record, $this->getVaultFieldNames($table));
    }

    /**
     * Cancels a record delete whose vault-secret preflight failed in
     * processCmdmap_preProcess(). Setting $commandIsProcessed = true makes
     * core skip its own deleteAction() (DataHandler runs this hook before the
     * command switch), so the record survives together with its secret.
     */
    public function processCmdmap(// NOSONAR: TYPO3 DataHandler hook method name (fixed API contract)
        string $command,
        string $table,
        string|int $id,
        mixed $value,
        bool &$commandIsProcessed,
        DataHandler $dataHandler,
        mixed $pasteUpdate,
    ): void {
        if ($command !== 'delete') {
            return;
        }

        $uid = is_numeric($id) ? (int) $id : 0;
        if (($this->deniedDeletions[$table][$uid] ?? false) === true) {
            unset($this->deniedDeletions[$table][$uid]);
            $commandIsProcessed = true;
        }
    }

    /**
     * Called after a record was duplicated.
     * Gives every new record its own clone of the source record's secrets.
     *
     * The command names one record, but a single command duplicates many: a
     * page copy duplicates the records on the page, a copy or localize carries
     * the inline children along (through `copyRecord_raw()`, which runs no
     * datamap hook at all), and a copy also duplicates the source's
     * translations. DataHandler records all of them in `copyMappingArray`, so
     * that map — not the command's own uid — is the list of records that need a
     * secret of their own.
     *
     * @param bool|array<string, mixed> $pasteUpdate TYPO3 core defaults this to `false`
     *                                               but reassigns it to `$value['update']`
     *                                               (an array) on the localize / copy-to-
     *                                               language path, so the type must accept
     *                                               both to avoid a TypeError before the
     *                                               command guard below runs
     */
    public function processCmdmap_postProcess(// NOSONAR: TYPO3 DataHandler hook method name (fixed API contract)
        string $command,
        string $table,
        string|int $id,
        mixed $value,
        DataHandler $dataHandler,
        bool|array $pasteUpdate,
    ): void {
        $this->workspaceDiscardCleanup->endCommand($dataHandler);
        $this->recordDeleteCleanup->endCommand($dataHandler);
        $isDuplication = in_array($command, self::DUPLICATION_COMMANDS, true);

        try {
            $this->settleKeptLiveSecrets($dataHandler);
            $this->workspaceDiscardCleanup->settle($dataHandler);
            $this->recordDeleteCleanup->settle($dataHandler);

            if (!$isDuplication) {
                return;
            }

            /** @phpstan-ignore property.internal */
            foreach ($dataHandler->copyMappingArray as $duplicatedTable => $idMap) {
                if (!is_string($duplicatedTable) || !is_array($idMap)) {
                    continue;
                }

                $vaultFields = $this->getVaultFieldNames($duplicatedTable);
                if ($vaultFields === []) {
                    continue;
                }

                $connection = $this->connectionPool->getConnectionForTable($duplicatedTable);

                /** @var mixed $newIdRaw */
                foreach ($idMap as $sourceIdRaw => $newIdRaw) {
                    $sourceUid = is_numeric($sourceIdRaw) ? (int) $sourceIdRaw : 0;
                    $newUid    = is_numeric($newIdRaw) ? (int) $newIdRaw : 0;
                    if ($sourceUid <= 0 || $newUid <= 0) {
                        continue;
                    }

                    $this->cloneSecretsIntoDuplicate(
                        $connection,
                        $duplicatedTable,
                        $sourceUid,
                        $newUid,
                        $vaultFields,
                        $dataHandler,
                    );
                }
            }
        } finally {
            // Leaving the context set would make the datamap pass discard a
            // scalar vault value of a later, unrelated write in this request.
            if ($isDuplication) {
                $this->endDuplicationCommand($dataHandler);
            }
        }
    }

    /**
     * Called when a DataHandler starts a command map. A DataHandler is never
     * nested in itself, so an entry it still has on the stack, and its
     * candidates, are left over from a command that threw before
     * processCmdmap_postProcess(); core has no try/finally to report that.
     * They are dropped here, and the secrets they name are kept. A copy or
     * localize that threw also leaves its duplication context armed, which
     * would make the datamap pass discard a later scalar vault value; it is
     * dropped too.
     */
    public function processCmdmap_beforeStart(DataHandler $dataHandler): void // NOSONAR: TYPO3 DataHandler hook method name (fixed API contract)
    {
        $this->workspaceDiscardCleanup->reset($dataHandler);
        $this->recordDeleteCleanup->reset($dataHandler);

        $handlerId = spl_object_id($dataHandler);
        unset(
            $this->keptLiveSecrets[$handlerId],
            $this->duplicationCommands[$handlerId],
        );
    }

    /**
     * Does the identifier an update of an existing secret submits (a rotate
     * or a clear) belong to this record? Only the identifier the record
     * itself stores counts, never the one the form carries: a foreign one
     * would rotate or delete another record's secret and write it into this
     * one. Refused writes are logged as an error the editor sees; a failing
     * lookup refuses too. A new secret submits no identifier and passes.
     */
    private function submittedIdentifierBelongsToRecord(string $table, string $fieldName, PendingSecret $pending, string|int $id, ?DataHandler $dataHandler): bool
    {
        if ($pending->isNew || $pending->identifier === '') {
            return true;
        }

        try {
            $workspace = $dataHandler instanceof DataHandler ? $this->workspaceVersionLookup->workspaceOfWrite($table, $dataHandler) : 0;
            $stored    = is_numeric($id) ? $this->storedValueOf($table, $fieldName, (int) $id, $workspace) : '';
        } catch (Throwable $e) {
            if ($dataHandler instanceof DataHandler) {
                $this->logVaultLookupFailure($dataHandler, $e, $table, is_numeric($id) ? (int) $id : 0, 'stored_identifier_lookup', 'Field "' . $fieldName . '" was not saved and its secret was left unchanged.');
            }

            return false;
        }

        if ($stored === $pending->identifier) {
            return true;
        }

        if ($dataHandler instanceof DataHandler) {
            /** @phpstan-ignore method.internal */
            $dataHandler->log(
                $table,
                is_numeric($id) ? (int) $id : 0,
                2,
                null,
                1,
                'Vault field "' . $fieldName . '" was not saved: the identifier submitted does not belong to this record. Nothing was changed.',
            );
        }

        return false;
    }

    /**
     * Does a record other than $uid, and other than one of its workspace
     * versions, still hold this identifier in the field? A failing lookup
     * counts as held: nothing is deleted on a guess.
     */
    private function isHeldByAnotherRecord(string $table, string $fieldName, string $identifier, int $uid): bool
    {
        try {
            $queryBuilder = $this->connectionPool->getQueryBuilderForTable($table);
            $queryBuilder->getRestrictions()->removeAll();
            $queryBuilder
                ->count('uid')
                ->from($table)
                ->where(
                    $queryBuilder->expr()->eq($fieldName, $queryBuilder->createNamedParameter($identifier)),
                    $queryBuilder->expr()->neq('uid', $queryBuilder->createNamedParameter($uid, Connection::PARAM_INT)),
                );

            /** @var array<string, array{ctrl?: array{delete?: string}}> $tca */
            $tca         = $GLOBALS['TCA'] ?? [];
            $deleteField = $tca[$table]['ctrl']['delete'] ?? '';
            if ($deleteField !== '') {
                $queryBuilder->andWhere($queryBuilder->expr()->eq($deleteField, $queryBuilder->createNamedParameter(0, Connection::PARAM_INT)));
            }

            if ($this->workspaceVersionLookup->isWorkspaceAware($table)) {
                $queryBuilder->andWhere($queryBuilder->expr()->neq('t3ver_oid', $queryBuilder->createNamedParameter($uid, Connection::PARAM_INT)));
            }

            $count = $queryBuilder->executeQuery()->fetchOne();

            return !is_numeric($count) || (int) $count > 0;
        } catch (Throwable) {
            return true;
        }
    }

    /**
     * The identifier a retyped field still names: the form carries it with a
     * blanked checksum when the editor cleared the field and then typed a new
     * value (vault-secret-element.js `clearSecret()` blanks the checksum only).
     * '' for every other submission.
     */
    private function retypedIdentifier(mixed $submitted): string
    {
        if (!is_array($submitted)) {
            return '';
        }

        $identifier = $submitted['_vault_identifier'] ?? '';
        $checksum   = $submitted['_vault_checksum'] ?? '';

        return is_string($identifier) && $checksum === '' ? $identifier : '';
    }

    /**
     * What the record itself stores in the field: in the live workspace the
     * row, in a workspace the record's own version of $workspace, or the live
     * row where there is none. '' for a row that does not exist. A failing
     * lookup throws.
     */
    private function storedValueOf(string $table, string $fieldName, int $uid, int $workspace): string
    {
        if ($workspace > 0) {
            $row = $this->unrestrictedRow($table, ['t3ver_wsid', $fieldName], ['uid' => $uid]);
            if (is_array($row) && is_numeric($row['t3ver_wsid'] ?? null) && (int) $row['t3ver_wsid'] === 0) {
                $version = $this->workspaceVersionLookup->versionOf($table, $uid, $workspace, true);
                $row     = $version ?? $row;
            }
        } else {
            $row = $this->unrestrictedRow($table, [$fieldName], ['uid' => $uid]);
        }

        $value = is_array($row) ? ($row[$fieldName] ?? '') : '';

        return is_string($value) ? $value : '';
    }

    /**
     * One row by equality conditions, read without the frontend restrictions
     * (hidden, starttime, endtime, deleted): a record the backend can edit
     * is a record the hook must see. A failing lookup throws.
     *
     * @param list<string>              $columns
     * @param array<string, int|string> $identifiers
     *
     * @return array<string, mixed>|false
     */
    private function unrestrictedRow(string $table, array $columns, array $identifiers): array|false
    {
        $queryBuilder = $this->connectionPool->getQueryBuilderForTable($table);
        $queryBuilder->getRestrictions()->removeAll();
        $queryBuilder->select(...$columns)->from($table);
        foreach ($identifiers as $column => $value) {
            $queryBuilder->andWhere($queryBuilder->expr()->eq($column, $queryBuilder->createNamedParameter($value)));
        }

        return $queryBuilder->executeQuery()->fetchAssociative();
    }

    /**
     * The live records whose versions a clear of $uid reaches: the record and
     * its translations.
     *
     * @return list<int>
     */
    private function liveRecordsOf(string $table, int $uid): array
    {
        $uids = [$uid];
        /** @var array<string, array{ctrl?: array{transOrigPointerField?: string}}> $tca */
        $tca     = $GLOBALS['TCA'] ?? [];
        $pointer = $tca[$table]['ctrl']['transOrigPointerField'] ?? '';
        if (is_string($pointer) && $pointer !== '') {
            $queryBuilder = $this->connectionPool->getQueryBuilderForTable($table);
            $queryBuilder->getRestrictions()->removeAll();
            $translations = $queryBuilder
                ->select('uid')
                ->from($table)
                ->where(
                    $queryBuilder->expr()->eq($pointer, $queryBuilder->createNamedParameter($uid, Connection::PARAM_INT)),
                    $queryBuilder->expr()->eq('t3ver_wsid', $queryBuilder->createNamedParameter(0, Connection::PARAM_INT)),
                )
                ->executeQuery()
                ->fetchFirstColumn();
            foreach ($translations as $translation) {
                if (is_numeric($translation)) {
                    $uids[] = (int) $translation;
                }
            }
        }

        return $uids;
    }

    /**
     * A clear on the live record revokes the secret everywhere (#609): once
     * its secret is deleted, the field is emptied in every workspace version
     * that still holds the identifier, so publishing such a version publishes
     * an empty field and never a dangling identifier. A version that holds a
     * secret of its own does not hold this identifier and is not touched. The
     * editor is told which versions were emptied.
     *
     * A write in a workspace changes a version only; it never reaches here.
     * A failing lookup or update is logged as an error: the secret is gone
     * then, and the versions that still name it have to be emptied by hand.
     */
    private function emptyVersionsHolding(string $table, string $fieldName, string $identifier, int $uid, DataHandler $dataHandler): void
    {
        try {
            if (!$this->workspaceVersionLookup->isWorkspaceAware($table) || $this->workspaceVersionLookup->workspaceOfWrite($table, $dataHandler) > 0) {
                return;
            }

            $versions = $this->workspaceVersionLookup->versionsHolding($table, $fieldName, $identifier, $this->liveRecordsOf($table, $uid));
        } catch (Throwable $e) {
            $this->logVaultLookupFailure($dataHandler, $e, $table, $uid, 'live_clear_versions', 'The secret was deleted, but the workspace versions that held it could not be emptied.');

            return;
        }

        if ($versions === []) {
            return;
        }

        // Every version is emptied before anything else runs: the notice is
        // built afterwards, so a failed lookup in it cannot leave a later
        // version holding the deleted identifier.
        $connection = $this->connectionPool->getConnectionForTable($table);
        $emptied    = [];
        foreach ($versions as $version) {
            try {
                // Matches the identifier too: a version whose field changed since
                // it was looked up keeps its new value, and only rows the UPDATE
                // changed are named in the notice.
                if ($connection->update($table, [$fieldName => ''], ['uid' => $version['uid'], $fieldName => $identifier]) > 0) {
                    $emptied[] = $version;
                }
            } catch (Throwable $e) {
                $this->logVaultLookupFailure($dataHandler, $e, $table, $uid, 'live_clear_versions', 'The secret was deleted, but the workspace version ' . $table . ':' . $version['uid'] . ' that held it could not be emptied.');
            }
        }

        if ($emptied === []) {
            return;
        }

        try {
            $this->announceEmptiedVersions($table, $fieldName, $emptied, $dataHandler);
        } catch (Throwable $e) {
            $this->logVaultLookupFailure($dataHandler, $e, $table, $uid, 'live_clear_notice', 'The secret was deleted and the workspace versions that held it were emptied; the notice naming them could not be shown.');
        }
    }

    /**
     * Tell the editor which workspace versions a live clear emptied. Workspaces
     * the backend user cannot access are counted, not named.
     *
     * @param list<array{uid: int, workspace: int, live: int}> $emptied
     */
    private function announceEmptiedVersions(string $table, string $fieldName, array $emptied, DataHandler $dataHandler): void
    {
        $named  = [];
        $hidden = 0;
        foreach ($emptied as $version) {
            if ($this->mayAccessWorkspace($dataHandler, $version['workspace'])) {
                $named[] = 'workspace "' . $this->workspaceTitle($version['workspace']) . '", record ' . $table . ':' . ($version['live'] > 0 ? $version['live'] : $version['uid']);
            } else {
                ++$hidden;
            }
        }

        if ($hidden > 0) {
            $named[] = $hidden . ' version(s) in workspaces you cannot access';
        }

        $this->pendingSecretPersister->addFlashMessage(
            'The secret of field "' . $fieldName . '" was deleted. The field was also emptied in the workspace versions that still held it ('
            . implode('; ', $named) . '); publishing such a version publishes an empty field.',
            'Vault secret removed from workspace versions',
            ContextualFeedbackSeverity::WARNING,
        );
    }

    private function mayAccessWorkspace(DataHandler $dataHandler, int $workspace): bool
    {
        /** @phpstan-ignore method.internal */
        return $dataHandler->BE_USER->checkWorkspace($workspace) !== false;
    }

    private function workspaceTitle(int $workspace): string
    {
        $title = $this->connectionPool
            ->getConnectionForTable('sys_workspace')
            ->select(['title'], 'sys_workspace', ['uid' => $workspace])
            ->fetchOne();

        return is_string($title) && $title !== '' ? $title : '#' . $workspace;
    }

    /**
     * Is this write, made in a workspace, a change of a secret the live
     * record holds? Then it is refused and logged as an error on the
     * DataHandler, which the editor sees: an existing secret can only be
     * changed in the live workspace. A failing lookup refuses the write too.
     */
    private function refusesWorkspaceChange(string $table, string $fieldName, string|int $id, ?DataHandler $dataHandler): bool
    {
        if (!$dataHandler instanceof DataHandler || !is_numeric($id) || $this->workspaceVersionLookup->workspaceOfWrite($table, $dataHandler) <= 0) {
            return false;
        }

        try {
            $refused = $this->liveValueOf($table, $fieldName, (int) $id) !== '';
        } catch (Throwable $e) {
            $this->logVaultLookupFailure($dataHandler, $e, $table, (int) $id, 'workspace_live_lookup', 'The value submitted for field "' . $fieldName . '" was not saved and the stored secret was left unchanged.');

            return true;
        }

        if ($refused) {
            /** @phpstan-ignore method.internal */
            $dataHandler->log(
                $table,
                (int) $id,
                2,
                null,
                1,
                'Vault field "' . $fieldName . '" was not saved: an existing secret can only be changed in the live workspace.'
                . ' The other fields of the record are saved as usual.',
            );
        }

        return $refused;
    }

    /**
     * What the live record's field holds for a write of $uid: the row itself
     * when it is live, the live record of a version, '' for a record that
     * exists only in a workspace. A failing lookup throws.
     */
    private function liveValueOf(string $table, string $fieldName, int $uid): string
    {
        $row       = $this->unrestrictedRow($table, ['t3ver_wsid', 't3ver_oid', $fieldName], ['uid' => $uid]);
        $workspace = is_array($row) ? ($row['t3ver_wsid'] ?? 0) : 0;
        $liveUid   = is_array($row) ? ($row['t3ver_oid'] ?? 0) : 0;
        if (is_numeric($workspace) && (int) $workspace > 0) {
            $row = is_numeric($liveUid) && (int) $liveUid > 0
                ? $this->unrestrictedRow($table, [$fieldName], ['uid' => (int) $liveUid])
                : false;
        }

        $value = is_array($row) ? ($row[$fieldName] ?? '') : '';

        return is_string($value) ? $value : '';
    }

    /**
     * Keep the live secrets on a publish (`version` command, action `swap`
     * or `publish`, called with the live uid and `swapWith` the version uid).
     * Where the live record holds a secret and its version something else,
     * the version's field is set to the live identifier before core copies
     * the version onto the live row. Such a version was created before the
     * live record got its secret, or still holds a former live identifier; a
     * change made in the workspace itself is refused at the write.
     *
     * A lookup that fails is logged as an error. It cannot stop the publish:
     * EXT:workspaces publishes in its own processCmdmap() hook and ignores
     * `$commandIsProcessed`.
     */
    private function keepLiveSecretsOnPublish(string $table, string|int $id, mixed $value, DataHandler $dataHandler): void
    {
        $versionUid  = is_array($value) ? ($value['swapWith'] ?? null) : null;
        $vaultFields = $this->getVaultFieldNames($table);
        if (!is_array($value)
            || !in_array($value['action'] ?? null, ['swap', 'publish'], true)
            || !is_numeric($versionUid)
            || !is_numeric($id)
            || (int) $versionUid === (int) $id
            || $vaultFields === []
            || !$this->workspaceVersionLookup->isWorkspaceAware($table)
        ) {
            return;
        }

        try {
            $connection = $this->connectionPool->getConnectionForTable($table);
            $live       = $this->unrestrictedRow($table, $vaultFields, ['uid' => (int) $id]);
            $version    = $this->unrestrictedRow($table, ['t3ver_oid', ...$vaultFields], ['uid' => (int) $versionUid]);
            $versionOf  = is_array($version) ? ($version['t3ver_oid'] ?? 0) : 0;
            if (!is_numeric($versionOf) || (int) $versionOf !== (int) $id) {
                return;
            }

            foreach ($vaultFields as $fieldName) {
                $liveId  = is_array($live) && is_string($live[$fieldName] ?? null) ? $live[$fieldName] : '';
                $draftId = is_array($version) && is_string($version[$fieldName] ?? null) ? $version[$fieldName] : '';
                if ($liveId === '' || $liveId === $draftId) {
                    continue;
                }

                $this->keptLiveSecrets[spl_object_id($dataHandler)][$table][(int) $versionUid][$fieldName] = $draftId;
                $connection->update($table, [$fieldName => $liveId], ['uid' => (int) $versionUid]);
            }
        } catch (Throwable $e) {
            $this->logVaultLookupFailure($dataHandler, $e, $table, (int) $id, 'publish_lookup', 'The vault fields of this record could not be compared with the live record before publishing; check that the live record kept its secrets.');
        }
    }

    /**
     * Settle the versions whose field a publish set to the live identifier.
     */
    private function settleKeptLiveSecrets(DataHandler $dataHandler): void
    {
        $handlerId = spl_object_id($dataHandler);
        $kept      = $this->keptLiveSecrets[$handlerId] ?? [];
        unset($this->keptLiveSecrets[$handlerId]);

        foreach ($kept as $table => $versions) {
            foreach ($versions as $versionUid => $fields) {
                foreach ($fields as $fieldName => $identifier) {
                    $this->settleKeptLiveSecret($dataHandler, $table, $versionUid, $fieldName, $identifier);
                }
            }
        }
    }

    /**
     * A version core did not publish still exists: it gets back what it
     * held. Otherwise the secret it held, which the live record did not take,
     * is deleted unless a row still holds it, as for a discarded version.
     */
    private function settleKeptLiveSecret(DataHandler $dataHandler, string $table, int $versionUid, string $fieldName, string $identifier): void
    {
        try {
            $connection = $this->connectionPool->getConnectionForTable($table);
            if ($connection->count('uid', $table, ['uid' => $versionUid]) > 0) {
                $connection->update($table, [$fieldName => $identifier], ['uid' => $versionUid]);

                return;
            }
        } catch (Throwable $e) {
            $this->workspaceDiscardCleanup->logFailure($dataHandler, $e, $table, $versionUid, $fieldName, $identifier, lookupFailed: true);

            return;
        }

        if ($identifier !== '') {
            $this->workspaceDiscardCleanup->deleteUnlessHeld($dataHandler, $table, $versionUid, $fieldName, $identifier, 'Workspace version published over a live secret');
        }
    }

    /**
     * The key processDatamap_preProcessFieldArray() registered a record's
     * pending secrets under. That is the id core passes, except in a
     * workspace: a live uid's data is written to its version, and core passes
     * the version uid after the write, so the pending secrets are found under
     * the version's live uid (`t3ver_oid`).
     */
    private function pendingKeyOf(string $table, string|int $id, int $uid, string $status, DataHandler $dataHandler): string|int
    {
        if (isset($this->pendingSecrets[$table][$id])
            || ($this->pendingSecrets[$table] ?? []) === []
            || $status !== 'update'
            || $uid <= 0
            || !$this->workspaceVersionLookup->isWorkspaceAware($table)
        ) {
            return $id;
        }

        // The version core created in this request is in its map; a version
        // that existed before is read from its row.
        /** @phpstan-ignore property.internal */
        $created = array_search($uid, $dataHandler->autoVersionIdMap[$table] ?? [], true);
        $liveUid = is_numeric($created) ? (int) $created : 0;

        if ($liveUid === 0) {
            try {
                $version = $this->connectionPool
                    ->getConnectionForTable($table)
                    ->select(['t3ver_oid'], $table, ['uid' => $uid])
                    ->fetchAssociative();
                $liveUid = is_array($version) && is_numeric($version['t3ver_oid'] ?? null) ? (int) $version['t3ver_oid'] : 0;
            } catch (Throwable $e) {
                $this->logVaultLookupFailure($dataHandler, $e, $table, $uid, 'workspace_version_lookup', 'The vault value entered for this record could not be matched to its workspace version and was not stored.');
            }
        }

        return $liveUid > 0 && isset($this->pendingSecrets[$table][$liveUid]) ? $liveUid : $id;
    }

    /**
     * Forget one duplicating command of this DataHandler.
     */
    private function endDuplicationCommand(DataHandler $dataHandler): void
    {
        $handlerId = spl_object_id($dataHandler);
        $remaining = ($this->duplicationCommands[$handlerId] ?? 0) - 1;

        if ($remaining > 0) {
            $this->duplicationCommands[$handlerId] = $remaining;

            return;
        }

        unset($this->duplicationCommands[$handlerId]);
    }

    /**
     * Decide whether a submitted vault field value is the nested pass of a
     * record duplication rather than a value a user entered.
     *
     * All three conditions must hold, and none of them is under the control of
     * a datamap caller:
     * - a duplicating command of THIS hook instance is currently running,
     * - the record is being created (`NEW…`), as every duplication does,
     * - the DataHandler is core's internal copy instance, which `getLocalTCE()`
     *   marks by disabling transformations.
     *
     * Array-shaped values are never duplication input: they are what the vault
     * FormEngine element submits.
     */
    private function isRecordDuplicationPass(mixed $value, string|int $id, ?DataHandler $dataHandler): bool
    {
        return $this->duplicationCommands !== []
            && !is_array($value)
            && is_string($id)
            && str_starts_with($id, 'NEW')
            && $dataHandler instanceof DataHandler
            && $dataHandler->dontProcessTransformations;
    }

    /**
     * Clone every vault secret of a source record into the record that was
     * duplicated from it.
     *
     * @param list<string> $vaultFields
     */
    private function cloneSecretsIntoDuplicate(
        Connection $connection,
        string $table,
        int $id,
        int $newId,
        array $vaultFields,
        DataHandler $dataHandler,
    ): void {
        $sourceRecord = $connection->select(
            $vaultFields,
            $table,
            ['uid' => $id],
        )->fetchAssociative();

        if ($sourceRecord === false) {
            return;
        }

        $updates = [];

        foreach ($vaultFields as $fieldName) {
            $sourceIdentifier = $sourceRecord[$fieldName] ?? '';
            if (!is_string($sourceIdentifier)) {
                continue;
            }

            if ($sourceIdentifier === '') {
                continue;
            }

            // The new record is a translation and this field is not
            // translatable: it holds the default-language record's identifier
            // on purpose. Cloning would fork the shared secret, so that
            // rotating the default record's credential would leave the
            // translation on the old one.
            if ($this->isSharedTranslationField($table, $fieldName, $newId)) {
                // A synchronized field follows the source record: the copy
                // took the field empty, so it gets the source's identifier.
                if (!in_array($fieldName, $this->getTranslationSharedFields($table), true)) {
                    try {
                        $connection->update($table, [$fieldName => $sourceIdentifier], ['uid' => $newId]);
                    } catch (Throwable) {
                        // The field stays empty and the next write of the source record fills it.
                    }
                }

                continue;
            }

            $sourceValue = null;

            try {
                // Get source secret
                $sourceValue = $this->vaultService->retrieve($sourceIdentifier);
                if ($sourceValue === null) {
                    // Not a skippable field: leaving the DataHandler-duplicated
                    // source identifier in place is precisely the outcome this
                    // method must prevent, so treat it as a copy failure.
                    throw SecretNotFoundException::forIdentifier($sourceIdentifier);
                }

                // Generate new UUID for copied record
                $newIdentifier = IdentifierValidator::generateUuid();

                // Store as new secret
                $this->vaultService->store($newIdentifier, $sourceValue, [
                    'metadata' => $this->recordLinkFactory->forField(
                        SecretRecordLink::SOURCE_RECORD_COPY,
                        $table,
                        $fieldName,
                        $newId,
                        ['copied_from' => $sourceIdentifier],
                    ),
                ]);

                // Track update for the copied record
                $updates[$fieldName] = $newIdentifier;
            } catch (Throwable $e) {
                // Fail closed across ALL vault fields: DataHandler has already
                // duplicated the source identifiers into the copy, so anything
                // short of clearing them leaves the copy sharing the SOURCE
                // record's secrets — rotating the copy would mutate the source,
                // deleting the copy would destroy the source's secret.
                $this->abandonCopiedSecrets(
                    $connection,
                    $table,
                    $newId,
                    $vaultFields,
                    $updates,
                    $fieldName,
                    $sourceIdentifier,
                    $e,
                    $dataHandler,
                );

                return;
            } finally {
                // Scrub the decrypted plaintext from memory (success or failure).
                if ($sourceValue !== null && $sourceValue !== '') {
                    sodium_memzero($sourceValue);
                }
            }
        }

        if ($updates !== []) {
            try {
                $connection->update($table, $updates, ['uid' => $newId]);
            } catch (Throwable $error) {
                $firstField       = array_key_first($updates);
                $sourceIdentifier = $sourceRecord[$firstField] ?? '';
                $this->abandonCopiedSecrets(
                    $connection,
                    $table,
                    $newId,
                    $vaultFields,
                    $updates,
                    $firstField,
                    is_string($sourceIdentifier) ? $sourceIdentifier : '',
                    $error,
                    $dataHandler,
                );
            }
        }
    }

    /**
     * Assert the delete gate of every secret before the first one goes, and
     * cancel the record delete at the first refusal.
     *
     * @param iterable<string, string> $identifiers field name => vault identifier
     *
     * @return bool False when the record delete was cancelled
     */
    private function preflightSecretDeletions(string $table, int $uid, iterable $identifiers, DataHandler $dataHandler): bool
    {
        foreach ($identifiers as $fieldName => $vaultIdentifier) {
            try {
                $this->vaultService->assertDeletable($vaultIdentifier);
            } catch (Throwable $e) {
                $this->cancelRecordDeletion(
                    $table,
                    $uid,
                    $fieldName,
                    $vaultIdentifier,
                    $e,
                    $dataHandler,
                    self::NOTHING_DELETED_NOTICE,
                );

                return false;
            }
        }

        return true;
    }

    /**
     * Fail closed on a record delete whose vault cleanup did not fully succeed:
     * remember the cancellation for {@see processCmdmap()}, log the cause
     * server-side and tell the editor the record was preserved.
     *
     * Deleting the record while a secret survives would orphan that secret AND
     * hide the failed (possibly denied) vault delete behind an apparently
     * successful record removal.
     */
    private function cancelRecordDeletion(
        string $table,
        int $uid,
        string $fieldName,
        string $vaultIdentifier,
        Throwable $error,
        DataHandler $dataHandler,
        string $scopeNotice,
    ): void {
        $userMessage = $this->failureReporter->report($error, [
            'table'      => $table,
            'field'      => $fieldName,
            'uid'        => $uid,
            'identifier' => $vaultIdentifier,
            'operation'  => 'delete',
        ]);

        $this->deniedDeletions[$table][$uid] = true;

        /** @phpstan-ignore method.internal */
        $dataHandler->log(
            $table,
            $uid,
            3,
            null,
            1,
            'Vault error during delete for field "' . $fieldName . '": ' . $userMessage
            . ' The record was preserved. ' . $scopeNotice,
        );
    }

    /**
     * Undo a partially completed record copy.
     *
     * Deletes every secret already cloned for this copy and blanks EVERY vault
     * field of the copied record — not only the ones that were cloned, because
     * the untouched ones still carry the source identifiers DataHandler
     * duplicated. The copy therefore ends up with no secrets at all instead of
     * silently aliasing the source's.
     *
     * The failure is logged as a system error (`error = 2`), one level above
     * the per-field warning the previous implementation emitted: the editor now
     * has to re-enter the secrets of the copy, which is not a detail they may
     * miss in a flash-message list.
     *
     * @param list<string>          $vaultFields   every vault field of the table
     * @param array<string, string> $clonedUpdates field name => identifier of the secrets cloned so far
     */
    private function abandonCopiedSecrets(
        Connection $connection,
        string $table,
        int $newId,
        array $vaultFields,
        array $clonedUpdates,
        string $failedField,
        string $sourceIdentifier,
        Throwable $error,
        DataHandler $dataHandler,
    ): void {
        foreach ($clonedUpdates as $clonedField => $clonedIdentifier) {
            try {
                $this->vaultService->delete($clonedIdentifier, 'Record copy rolled back');
            } catch (Throwable $compensationError) {
                // The clone is orphaned rather than dangerous (nothing
                // references it any more) — record it for the administrator and
                // keep rolling back the remaining fields.
                $this->failureReporter->report($compensationError, [
                    'table'      => $table,
                    'field'      => $clonedField,
                    'uid'        => $newId,
                    'identifier' => $clonedIdentifier,
                    'operation'  => 'copy_rollback',
                ]);
            }
        }

        $blanked = $this->blankVaultFields($connection, $table, $newId, $vaultFields);

        $userMessage = $this->failureReporter->report($error, [
            'table'      => $table,
            'field'      => $failedField,
            'uid'        => $newId,
            'identifier' => $sourceIdentifier,
            'operation'  => 'copy',
        ]);

        /** @phpstan-ignore method.internal */
        $dataHandler->log(
            $table,
            $newId,
            1,
            null,
            2,
            'Vault error during copy for field "' . $failedField . '": ' . $userMessage
            . ($blanked
                ? ' No secret was copied; all vault fields of the new record were cleared and must be filled in again.'
                : ' No secret was copied, but clearing the vault fields of the new record FAILED — it may still'
                    . ' reference the secrets of the source record and needs manual review.'),
        );
    }

    /**
     * Clear every vault field of a record.
     *
     * Best-effort: if this write fails the copy keeps the source identifiers —
     * the caller's DataHandler log entry states which of the two end states was
     * reached. There is nothing better to fall back to; the copy exists either
     * way.
     *
     * @param list<string> $vaultFields
     *
     * @return bool True when the fields were cleared, false when the write failed
     */
    private function blankVaultFields(Connection $connection, string $table, int $uid, array $vaultFields): bool
    {
        if ($uid <= 0 || $vaultFields === []) {
            return false;
        }

        try {
            $connection->update($table, array_fill_keys($vaultFields, ''), ['uid' => $uid]);

            return true;
        } catch (Throwable) {
            return false;
        }
    }

    /**
     * The identifier a translation must hold for a vault field it shares with
     * its default-language record, or null when this is not such a case.
     *
     * In a workspace the translation's write goes to its version, which
     * shares the field of the default record's version: a new secret entered
     * there before it is published. The translation points at the live
     * default record, so its version is looked up.
     *
     * @param array<string, mixed> $fieldArray
     */
    private function resolveSharedTranslationIdentifier(
        string $table,
        string $fieldName,
        string|int $id,
        array $fieldArray,
        ?DataHandler $dataHandler,
    ): ?string {
        $isShared = in_array($fieldName, $this->getTranslationSharedFields($table), true);
        if (!$isShared && !$this->followsDefaultRecord($table, $fieldName, $id)) {
            return null;
        }

        $parentUid = $this->translationSharedSecretResolver->resolveParentUid($table, $id, $fieldArray);
        if ($parentUid <= 0) {
            return null;
        }

        $workspace     = $dataHandler instanceof DataHandler ? $this->workspaceVersionLookup->workspaceOfWrite($table, $dataHandler) : 0;
        $parentVersion = $this->workspaceVersionLookup->versionOf($table, $parentUid, $workspace, true);
        $versionValue  = $parentVersion[$fieldName] ?? null;

        return is_string($versionValue)
            ? $versionValue
            : $this->translationSharedSecretResolver->readColumn($table, $parentUid, $fieldName);
    }

    /**
     * Does a translation of a field with `allowLanguageSynchronization` follow
     * its default-language record (language state `parent`)? Core's
     * DataMapProcessor::synchronizeFieldValues() copies the default record's
     * submitted value into the translation's data map for such a field (TYPO3
     * 14.3.14, DataMapProcessor.php lines 497-515), where it names an
     * identifier the translation does not store. The translation then takes the
     * default record's identifier, as for a shared field. Only the state the
     * translation persists counts, never a submitted one.
     *
     * The path only assigns the identifier read from the database and queues no
     * secret operation, so a translation cannot rotate or delete the default
     * record's secret through it. A value submitted for such a field directly is
     * removed from the data map before this hook runs
     * (DataMapProcessor::sanitizeTranslationItem(), lines 386-404).
     */
    private function followsDefaultRecord(string $table, string $fieldName, string|int $id): bool
    {
        /** @var array<string, array{columns?: array<string, array{config?: array{behaviour?: array{allowLanguageSynchronization?: bool}}}>}> $tca */
        $tca = $GLOBALS['TCA'] ?? [];
        if (($tca[$table]['columns'][$fieldName]['config']['behaviour']['allowLanguageSynchronization'] ?? false) !== true || !is_numeric($id)) {
            return false;
        }

        try {
            $row   = $this->unrestrictedRow($table, ['l10n_state'], ['uid' => (int) $id]);
            $state = is_array($row) && is_string($row['l10n_state'] ?? null) ? json_decode($row['l10n_state'], true) : null;
        } catch (Throwable) {
            return false;
        }

        return is_array($state) && ($state[$fieldName] ?? null) === 'parent';
    }

    /**
     * A shared field of a translated record keeps the default-language
     * record's identifier, so a duplication must not clone it: the clone would
     * fork the shared secret.
     */
    private function isSharedTranslationField(string $table, string $fieldName, int $uid): bool
    {
        return (in_array($fieldName, $this->getTranslationSharedFields($table), true) || $this->followsDefaultRecord($table, $fieldName, $uid))
            && $this->translationSharedSecretResolver->isTranslation($table, $uid);
    }

    /**
     * Whether a record other than $uid still references this secret in the same
     * field — a translation sharing its default record's secret, above all.
     */
    private function isIdentifierReferencedElsewhere(
        string $table,
        string $fieldName,
        string $identifier,
        int $uid,
    ): bool {
        return $this->translationSharedSecretResolver
            ->isValueReferencedElsewhere($table, $fieldName, $identifier, $uid);
    }

    /**
     * Vault fields of a table that translations share with the default-language
     * record, cached per table for the lifetime of this hook instance.
     *
     * @return list<string>
     */
    private function getTranslationSharedFields(string $table): array
    {
        return $this->sharedVaultFieldCache[$table]
            ??= $this->vaultFieldResolver->getTranslationSharedVaultFields($table);
    }

    /**
     * Decide whether the current backend user may write this vault field.
     *
     * Mirrors the FormEngine decision in
     * {@see \Netresearch\NrVault\Form\Element\VaultSecretElement}: that element
     * renders the input `readonly` when TSconfig denies `edit` OR sets
     * `readOnly`, so both settings mean "not writable" here as well. Both paths
     * ask the same {@see VaultFieldPermissionService}, which resolves
     * `vault.permissions` from the page-0 TSconfig regardless of the record's
     * page - so renderer and write path always see the same configuration.
     *
     * Without a backend user there is no TSconfig subject at all (CLI imports,
     * scheduler tasks): those callers keep their previous behaviour, the vault's
     * own ACL still governs the resulting store/rotate/delete.
     */
    private function isFieldWritable(string $table, string $fieldName): bool
    {
        $backendUser = $GLOBALS['BE_USER'] ?? null;
        if (!$backendUser instanceof BackendUserAuthentication) {
            return true;
        }

        return $this->fieldPermissionService->isAllowed($table, $fieldName, VaultFieldPermission::Edit)
            && !$this->fieldPermissionService->isReadOnly($table, $fieldName);
    }

    /**
     * Record a discarded vault field value in the DataHandler log.
     *
     * The entry is written with an error severity, so the backend surfaces it
     * as a flash message via `DataHandler::printLogErrorMessages()` - the editor
     * must not silently lose the value they typed.
     */
    private function logDeniedWrite(
        string $table,
        string|int $id,
        string $fieldName,
        ?DataHandler $dataHandler,
    ): void {
        if (!$dataHandler instanceof DataHandler) {
            return;
        }

        $uid = is_numeric($id) ? (int) $id : 0;

        /** @phpstan-ignore method.internal */
        $dataHandler->log(
            $table,
            $uid,
            $uid === 0 ? 1 : 2,
            null,
            1,
            'Vault field "' . $fieldName . '" is not editable for this user (TSconfig vault.permissions): the submitted value was discarded and the stored secret left unchanged.',
        );
    }

    /**
     * Log a failed lookup of the vault hooks on the DataHandler, with an error
     * severity so the editor sees it. Reporting itself must not stop the
     * remaining fields or commands.
     */
    private function logVaultLookupFailure(
        DataHandler $dataHandler,
        Throwable $error,
        string $table,
        int $uid,
        string $operation,
        string $outcome,
    ): void {
        try {
            $userMessage = $this->failureReporter->report($error, [
                'table'     => $table,
                'uid'       => $uid,
                'operation' => $operation,
            ]);

            /** @phpstan-ignore method.internal */
            $dataHandler->log($table, $uid, 2, null, 1, 'Vault error: ' . $userMessage . ' ' . $outcome);
        } catch (Throwable) {
            // Reporting must not stop the remaining work.
        }
    }

    /**
     * Roll back a field value after a failed vault operation.
     *
     * For new secrets, clears the field (removes the dangling UUID).
     * For updates, keeps the existing identifier (the old secret still exists).
     */
    private function rollBackField(string $table, int $uid, string $fieldName, string $rollBackValue): void
    {
        if ($uid <= 0) {
            return;
        }

        try {
            $this->connectionPool
                ->getConnectionForTable($table)
                ->update($table, [$fieldName => $rollBackValue], ['uid' => $uid]);
        } catch (Exception) {
            // Best-effort rollback - if this also fails, the DataHandler log entry
            // from the caller already documents the problem
        }
    }

    /**
     * Get field names with vaultSecret renderType from TCA schema.
     *
     * Discovery is delegated to {@see VaultFieldResolver}; results are cached
     * per table for the lifetime of this hook instance.
     *
     * @return list<string>
     */
    private function getVaultFieldNames(string $table): array
    {
        return $this->vaultFieldCache[$table]
            ??= $this->vaultFieldResolver->getVaultFieldsForTable($table);
    }
}
