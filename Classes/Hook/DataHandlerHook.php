<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Hook;

use Closure;
use Exception;
use Netresearch\NrVault\Domain\Dto\SecretRecordLink;
use Netresearch\NrVault\Exception\ConcurrentModificationException;
use Netresearch\NrVault\Exception\MutationNotificationException;
use Netresearch\NrVault\Exception\SecretNotFoundException;
use Netresearch\NrVault\Exception\VaultException;
use Netresearch\NrVault\Hook\Dto\PendingSecret;
use Netresearch\NrVault\Service\VaultFieldPermission;
use Netresearch\NrVault\Service\VaultFieldPermissionService;
use Netresearch\NrVault\Service\VaultServiceInterface;
use Netresearch\NrVault\Task\OrphanCleanupTask;
use Netresearch\NrVault\Utility\IdentifierValidator;
use Netresearch\NrVault\Utility\RecordId;
use Netresearch\NrVault\Utility\TranslationSharedSecretResolver;
use Netresearch\NrVault\Utility\VaultFieldResolver;
use RuntimeException;
use Throwable;
use TYPO3\CMS\Core\Authentication\BackendUserAuthentication;
use TYPO3\CMS\Core\Authentication\CommandLineUserAuthentication;
use TYPO3\CMS\Core\Database\Connection;
use TYPO3\CMS\Core\Database\ConnectionPool;
use TYPO3\CMS\Core\DataHandling\DataHandler;
use TYPO3\CMS\Core\Type\ContextualFeedbackSeverity;
use WeakMap;

use function array_search;
use function count;
use function implode;
use function in_array;
use function is_array;
use function is_numeric;
use function is_string;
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
 *
 * What a run of a DataHandler leaves for a later hook call is kept in WeakMaps
 * keyed by that DataHandler, so it ends when PHP frees it: core calls no hook when a
 * command or data map throws, and PHP gives the object id of a freed
 * DataHandler to a later one.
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
     * Pending secrets to be stored after database operations. An entry
     * outlives its record when core refuses the write or the run throws, so it
     * must reach neither another DataHandler nor the next run of this one.
     *
     * @var WeakMap<DataHandler|self, array<string, array<string|int, array<string, PendingSecret>>>> DataHandler (this hook without one) => table => record id => field
     */
    private WeakMap $pendingSecrets;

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
     * @var WeakMap<DataHandler, int> commands in flight
     */
    private WeakMap $duplicationCommands;

    /** @var array<string, list<string>> Per-table cache of vault field names */
    private array $vaultFieldCache = [];

    /** @var array<string, list<string>> Per-table cache of vault fields shared with translations */
    private array $sharedVaultFieldCache = [];

    /**
     * Record deletes of a DataHandler (keyed by table) whose vault-secret cleanup failed in
     * processCmdmap_preProcess() and that must therefore be cancelled in
     * processCmdmap(): deleting the record while its secret survives would
     * orphan the secret AND hide the failed (possibly denied) vault delete
     * behind an apparently successful record removal. An entry stays until the
     * next delete of the record starts.
     *
     * @var WeakMap<DataHandler, array<string, array<int, true>>>
     */
    private WeakMap $deniedDeletions;

    /**
     * Vault fields a publish would have changed on the live record: the live
     * record holds a secret, its version something else. The version's field
     * is set to the live identifier in processCmdmap_preProcess(), and what
     * it held is settled in processCmdmap_postProcess() of the same
     * DataHandler.
     *
     * @var WeakMap<DataHandler, array<string, array<int, array<string, string>>>> table => version uid => field => identifier the version held
     */
    private WeakMap $keptLiveSecrets;

    /**
     * The identifier each record of the current data map run submitted for a
     * vault field, after it was checked against the record. The default
     * record is written before its translations are processed, so a clear
     * pushed to a synchronized translation can only be compared with this.
     *
     * @var WeakMap<DataHandler, array<string, array<int, array<string, string>>>> table => uid => field => identifier
     */
    private WeakMap $submittedIdentifiers;

    /**
     * What the workspace writes of this data map run staged over a live
     * secret, keyed like $pendingSecrets: the live record, the workspace and
     * what the field held before the write (restored when storing fails). The
     * field is recorded in WorkspaceSecretDrafts once its secret is stored.
     *
     * @var WeakMap<DataHandler|self, array<string, array<string|int, array<string, array{live: int, workspace: int, restore: string, liveIdentifier: string, liveVersion: int, created: bool, copyAccess: bool}>>>>
     */
    private WeakMap $draftWrites;

    /**
     * The versions a publish handed over, so that what the workspace recorded
     * for them is dropped once core has published them.
     *
     * @var WeakMap<DataHandler, array<string, array<int, array{live: int, workspace: int}>>> table => version uid
     */
    private WeakMap $publishedVersions;

    /**
     * Recorded drafts a publish applies once core published the version, by
     * field: the live identifier to rotate and the live record.
     *
     * @var WeakMap<DataHandler, array<string, array<int, array<string, array{live: string, liveUid: int, workspace: int, liveRevision: int}>>>> table => version uid => field
     */
    private WeakMap $publishedDrafts;

    /**
     * Fields the workspace cleared that a publish applies once core published
     * the version: the live identifier to delete.
     *
     * @var WeakMap<DataHandler, array<string, array<int, array<string, array{live: string, liveUid: int, workspace: int, liveRevision: int}>>>> table => version uid => field
     */
    private WeakMap $publishedClears;

    /**
     * Discards whose record of staged secrets could not be dropped, logged
     * when the command ends.
     *
     * @var list<array{error: Throwable, table: string, uid: int}>
     */
    private array $discardForgetFailures = [];

    /**
     * Versions whose discard core was asked for in this command. What the
     * workspace recorded for one is dropped in processCmdmap_postProcess(),
     * once the version row is gone: a discard core refuses keeps its record.
     * A nested DataHandler ends its command before core removed the versions of
     * the outer one, so it must leave those alone.
     *
     * @var WeakMap<DataHandler, list<array{table: string, uid: int, live: int, workspace: int}>>
     */
    private WeakMap $discardedVersions;

    /**
     * The live secrets this command map has rotated to a staged value, with the
     * version number the rotation gave them. A translation that shares the
     * secret is published after its parent and finds it rotated.
     *
     * @var WeakMap<DataHandler, array<string, int>> live identifier => version number
     */
    private WeakMap $appliedSecrets;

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
        private readonly WorkspaceSecretDrafts $workspaceDrafts,
        private readonly ReplacedSecretCleanup $replacedSecretCleanup,
        private readonly PreparedVersionRows $preparedVersionRows,
        private readonly LanguageParentHook $languageParentHook,
        private readonly SharedSecretDecision $sharedSecretDecision,
        private readonly ?ClearedTranslationCleanup $clearedTranslationCleanup = null,
    ) {
        $this->appliedSecrets       = new WeakMap();
        $this->pendingSecrets       = new WeakMap();
        $this->duplicationCommands  = new WeakMap();
        $this->deniedDeletions      = new WeakMap();
        $this->keptLiveSecrets      = new WeakMap();
        $this->submittedIdentifiers = new WeakMap();
        $this->draftWrites          = new WeakMap();
        $this->publishedVersions    = new WeakMap();
        $this->publishedDrafts      = new WeakMap();
        $this->publishedClears      = new WeakMap();
        $this->discardedVersions    = new WeakMap();
    }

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
     * Called before a data map run: a run that threw never reached
     * processDatamap_afterAllOperations(), and what it left must not reach the
     * next run of the same DataHandler.
     */
    public function processDatamap_beforeStart(DataHandler $dataHandler): void // NOSONAR: TYPO3 DataHandler hook method name (fixed API contract)
    {
        $this->replacedSecretCleanup->reset($dataHandler);
        $this->clearedTranslationCleanup?->reset($dataHandler);
        unset($this->submittedIdentifiers[$dataHandler], $this->pendingSecrets[$dataHandler], $this->draftWrites[$dataHandler]);
    }

    /**
     * Delete the secrets the records of this data map run replaced, and empty
     * the translations that hold a secret it cleared. Forget what
     * they submitted, and the secrets of records core did not write: a
     * DataHandler object can run another data map.
     */
    public function processDatamap_afterAllOperations(DataHandler $dataHandler): void // NOSONAR: TYPO3 DataHandler hook method name (fixed API contract)
    {
        foreach ($this->flexFormVaultHook->takeClears($dataHandler) as $clear) {
            $this->emptyVersionsHolding($clear['table'], $clear['column'], $clear['identifier'], $clear['uid'], $dataHandler, isShared: $clear['isShared'], embedded: true);
        }

        $this->replacedSecretCleanup->settle($dataHandler);
        $this->clearedTranslationCleanup?->settle($dataHandler);
        unset($this->submittedIdentifiers[$dataHandler], $this->pendingSecrets[$dataHandler], $this->draftWrites[$dataHandler]);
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
        $run             = $dataHandler ?? $this;

        foreach ($vaultFieldNames as $fieldName) {
            // A marker of an earlier write of this record and field never
            // outlives the write that set it: only a write staged below sets it.
            if (isset($this->draftWrites[$run][$table][$id][$fieldName])) {
                $draftWrites = $this->draftWrites[$run];
                unset($draftWrites[$table][$id][$fieldName]);
                $this->draftWrites[$run] = $draftWrites;
            }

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

            // A synchronised field: core copies the stored value of the parent
            // or the source, which is an identifier and not a typed value.
            if ($this->isIdentifierOfFollowedRecord($fieldArray, $table, $fieldName, $id, $dataHandler)) {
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

            $pending = $this->ownValueInsteadOfShared($table, $fieldName, $id, $fieldArray, $pending, $dataHandler);
            if (!$pending instanceof PendingSecret) {
                if (is_string($pending)) {
                    $fieldArray[$fieldName] = $pending;
                } else {
                    unset($fieldArray[$fieldName]);
                }

                continue;
            }

            // In a workspace a write over a secret the live record holds is a
            // draft: it never touches the live secret, and publishing the
            // version applies it (#614). A new secret, where the live record
            // has none, is stored for the version.
            $staged = $this->stageWorkspaceWrite($table, $fieldName, $id, $pending, $fieldArray, $dataHandler);
            if ($staged === false) {
                unset($fieldArray[$fieldName]);
                continue;
            }

            if (is_array($staged)) {
                $pending = $staged['pending'];
            }

            // The secret a retype replaces is deleted once the run is over, but
            // only when it is the one the record itself stores.
            if ($pending->replacedIdentifier !== '' && !$this->isStoredIdentifier($table, $fieldName, $pending->replacedIdentifier, $id, $dataHandler)) {
                $pending = PendingSecret::createNew($pending->value, $pending->identifier);
            }

            // An update acts on the identifier the record itself stores, never on
            // the one the form submits: a foreign identifier would rotate or
            // delete another record's secret.
            if (!$this->submittedIdentifierBelongsToRecord($table, $fieldName, $pending, $id, $dataHandler, $fieldArray)) {
                unset($fieldArray[$fieldName]);
                continue;
            }

            if ($dataHandler instanceof DataHandler && !$pending->isNew && $pending->identifier !== '' && !RecordId::isNew($id)) {
                $this->submittedIdentifiers[$dataHandler] ??= [];
                $this->submittedIdentifiers[$dataHandler][$table][(int) $id][$fieldName] = $pending->identifier;
            }

            // Store pending secret for post-processing
            $this->pendingSecrets[$run] ??= [];
            $this->pendingSecrets[$run][$table][$id][$fieldName] = $pending;
            if (is_array($staged)) {
                $this->draftWrites[$run] ??= [];
                $this->draftWrites[$run][$table][$id][$fieldName] = ['live' => $staged['live'], 'workspace' => $staged['workspace'], 'restore' => $staged['restore'], 'liveIdentifier' => $staged['liveIdentifier'], 'liveVersion' => $staged['liveVersion'], 'created' => $staged['created'], 'copyAccess' => $staged['copyAccess']];
            }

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
        $uid = RecordId::writtenUid($status, $table, $id, $dataHandler);

        // Process pending secrets for this record. In a workspace core writes
        // a live uid's data to its version and passes the version uid here,
        // while the pending secret was registered under the live uid (#582).
        // A secret registered without a DataHandler is found under this hook.
        $run        = $dataHandler;
        $pendingKey = $this->pendingKeyOf($table, $id, $uid, $status, $dataHandler, $this->pendingSecrets[$run][$table] ?? []);
        if (!isset($this->pendingSecrets[$run][$table][$pendingKey])) {
            $run        = $this;
            $pendingKey = $this->pendingKeyOf($table, $id, $uid, $status, $dataHandler, $this->pendingSecrets[$run][$table] ?? []);
        }

        $pendingSecrets   = $this->pendingSecrets[$run] ?? [];
        $draftWrites      = $this->draftWrites[$run] ?? [];
        $pendingForRecord = $pendingSecrets[$table][$pendingKey] ?? [];
        if ($pendingForRecord === []) {
            return;
        }

        if ($status === 'new' && $uid === 0) {
            // Core has created no record, so no secret is stored for it.
            unset($pendingSecrets[$table][$pendingKey]);
            $this->pendingSecrets[$run] = $pendingSecrets;

            return;
        }

        foreach ($pendingForRecord as $fieldName => $pending) {
            // Roll back the dangling UUID - clear the field so no orphan
            // reference remains. New records always clear (no prior value);
            // updates keep the prior identifier IFF a prior checksum was
            // captured (i.e. the old secret actually existed). A retype goes
            // back to the secret it would have replaced.
            $rollbackValue = $pending->replacedIdentifier;
            if (!$pending->isNew && $pending->originalChecksum !== '') {
                $rollbackValue = $pending->identifier;
            }

            // A draft that fails to store leaves the version with what it held.
            $draftWrite = $draftWrites[$table][$pendingKey][$fieldName] ?? null;
            if ($draftWrite !== null) {
                $rollbackValue = $draftWrite['restore'];
            }

            // A clear is recorded before the draft it replaces is deleted: a
            // record that names a deleted draft could not be published.
            $isStagedClear = $draftWrite !== null && $pending->value === '';
            $undoClear     = $isStagedClear ? $this->recordClear($table, $fieldName, $uid, $draftWrite, $dataHandler) : null;
            if ($isStagedClear && !$undoClear instanceof Closure) {
                continue;
            }

            // Filled by the failure-message factory below when persist() catches.
            // Captured here so the flash message and the DataHandler log detail —
            // which core replays to the same user — carry the SAME correlation
            // reference for one failure, and neither carries the cause.
            $userMessage = '';

            $persist = function () use ($pending, $table, $fieldName, $uid, $rollbackValue, $dataHandler, &$userMessage): ?Throwable {
                return $this->pendingSecretPersister->persist(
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
                    fn (MutationNotificationException $e) => $this->failureReporter->reportNotificationFailure($e, $dataHandler, $table, $uid, $fieldName),
                );
            };

            // The first draft of a change is a new secret: it is created under
            // the right to rotate the live secret that assertMayStage() checked,
            // not under a separate right to create secrets. A secret of the
            // version that becomes the draft is rotated under its own access and
            // takes the access of the live secret with the new value.
            $accessCopied = false;
            $error        = match (true) {
                $draftWrite === null || $isStagedClear => $persist(),
                $draftWrite['created']                 => $this->workspaceDrafts->stageScope($pending->identifier, $persist),
                $draftWrite['copyAccess']              => $this->workspaceDrafts->rotateTakingAccess($draftWrite['liveIdentifier'], $pending->identifier, $persist, $accessCopied),
                default                                => $persist(),
            };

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
                if ($undoClear instanceof Closure) {
                    $this->undoClear($undoClear, $table, $fieldName, $uid, $dataHandler);
                }

                continue;
            }

            if ($draftWrite !== null && !$isStagedClear) {
                $this->recordDraft($table, $fieldName, $uid, $draftWrite, $pending->identifier, $draftWrite['copyAccess'] && !$accessCopied, $dataHandler);
            }

            if ($pending->replacedIdentifier !== '') {
                $this->replacedSecretCleanup->collect($dataHandler, $table, $uid, $fieldName, $pending->replacedIdentifier, false);
            }

            if ($pending->value === '' && $pending->identifier !== '' && $draftWrite === null) {
                $this->emptyVersionsHolding($table, $fieldName, $pending->identifier, $uid, $dataHandler);
            } elseif ($pending->value === '' && $pending->replacedIdentifier !== '') {
                $this->emptyVersionsHolding($table, $fieldName, $pending->replacedIdentifier, $uid, $dataHandler, isShared: true);
            }

            if ($pending->value === '') {
                $this->collectClear($table, $fieldName, $uid, $pending->identifier, $draftWrite, $dataHandler);
            }
        }

        // Clean up pending secrets
        unset($pendingSecrets[$table][$pendingKey], $draftWrites[$table][$pendingKey]);
        $this->pendingSecrets[$run] = $pendingSecrets;
        $this->draftWrites[$run]    = $draftWrites;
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
            $this->duplicationCommands[$dataHandler] = ($this->duplicationCommands[$dataHandler] ?? 0) + 1;
        }

        // For both vault hooks: this one runs first. The id is the live record
        // of a publish, and either one of a discard or a delete. A command that
        // leaves the version in place is left out: another hook can run it
        // inside a publish, before core has read the prepared row.
        $action = $command === 'version' && is_array($value) ? $value['action'] ?? '' : '';
        $ends   = in_array($command, ['version', 'discard', 'delete'], true) && !in_array($action, ['setStage', 'new'], true);
        if ($ends && !RecordId::isNew($id)) {
            $this->preparedVersionRows->restoreVersion($table, (int) $id);
        }

        if ($command === 'version') {
            $versionUid = RecordId::uidOfCommandValue(is_array($value) ? ($value['swapWith'] ?? null) : null);
            if ($ends && $versionUid > 0) {
                $this->preparedVersionRows->restoreVersion($table, $versionUid);
            }

            $this->keepLiveSecretsOnPublish($table, $id, $value, $dataHandler);

            return;
        }

        if ($command !== 'delete') {
            return;
        }

        // The only place that drops a refusal: another hook may run a command
        // map, or the same delete, on this DataHandler between a refusal and
        // its cancellation, and core must not delete then.
        $denied = $this->deniedDeletions[$dataHandler] ?? [];
        unset($denied[$table][(int) $id]);
        $this->deniedDeletions[$dataHandler] = $denied;

        // A table without vault fields of its own can still have inline
        // children that do, and a discard of its workspace version reaches them.
        $vaultFields = $this->getVaultFieldNames($table);
        if ($vaultFields === [] && ($this->workspaceVersionLookup->workspaceOf($dataHandler) <= 0 || !$this->workspaceVersionLookup->isWorkspaceAware($table) || !$this->workspaceDiscardCleanup->hasVaultInlineChildren($table))) {
            return;
        }

        // Read the whole row: the vault fields hold the UUIDs, and the FlexForm
        // preflight below resolves its data structure from the record-type
        // columns. Only the deleted restriction applies, as core's delete does:
        // a record that is already soft-deleted is skipped, so a delete of a
        // record in the recycler collects nothing, and RecordDeleteCleanup
        // never mistakes it for one this command deleted. A hidden or
        // time-restricted record is read, as core deletes it too.
        $connection   = $this->connectionPool->getConnectionForTable($table);
        $queryBuilder = $connection->createQueryBuilder();
        $restrictions = $queryBuilder->getRestrictions();
        $restrictions->removeAll();
        $queryBuilder
            ->select('*')
            ->from($table)
            ->where($queryBuilder->expr()->eq('uid', $queryBuilder->createNamedParameter((int) $id, Connection::PARAM_INT)));
        /** @var array<string, array{ctrl?: array{delete?: mixed}}> $tca */
        $tca         = $GLOBALS['TCA'] ?? [];
        $deleteField = $tca[$table]['ctrl']['delete'] ?? '';
        if (is_string($deleteField) && $deleteField !== '') {
            $queryBuilder->andWhere($queryBuilder->expr()->eq($deleteField, $queryBuilder->createNamedParameter(0, Connection::PARAM_INT)));
        }

        $record = $queryBuilder->executeQuery()->fetchAssociative();

        if ($record === false) {
            return;
        }

        // Core discards the inline children of a discarded version with it and
        // asks nobody about their secrets, so their delete gates are asserted
        // here, before it discards anything (#615).
        if (!$this->preflightDiscardedChildren($table, (int) $id, $record, $dataHandler)) {
            return;
        }

        // In a workspace core never deletes a live row of a workspace-aware
        // table: a delete of the live record, or of its modified version,
        // turns that version into a delete placeholder, and the live record
        // keeps its secret until the deletion is published (#590). A live
        // record whose version is already a placeholder has that version
        // discarded instead; its own secrets are checked before core does it.
        if ($this->workspaceVersionLookup->deleteMakesAPlaceholder($table, $record, $dataHandler)) {
            $this->preflightDiscardedPlaceholder($table, (int) $id, $record, $vaultFields, $dataHandler);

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
        $vaultFields = $this->getVaultFieldNames($table);
        $this->workspaceDiscardCleanup->collect($table, $uid, $record, $vaultFields);

        // What the workspace recorded for a discarded version goes with it,
        // once core has removed the version (see forgetDiscardedVersions()).
        $version     = $vaultFields === [] ? null : $this->workspaceDiscardCleanup->versionToDiscard($table, $uid, $record);
        $dataHandler = $this->workspaceDiscardCleanup->innermostCommandHandler();
        if ($version !== null && $dataHandler instanceof DataHandler) {
            $this->discardedVersions[$dataHandler] ??= [];
            $this->discardedVersions[$dataHandler][] = ['table' => $table, 'uid' => $version['uid'], 'live' => $version['live'], 'workspace' => $version['workspace']];
        }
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

        $uid = RecordId::uidOf($id);
        if (isset($this->deniedDeletions[$dataHandler][$table][$uid])) {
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
        $this->forgetDiscardedVersions($dataHandler);
        $this->logDiscardForgetFailures($dataHandler);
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
     * Called when a DataHandler starts a command map. Core never nests a
     * DataHandler in itself, so an entry it still has on the stack, and its
     * candidates, are left over from a command that threw before
     * processCmdmap_postProcess(); core has no try/finally to report that.
     * They are dropped here, and the secrets they name are kept. A copy or
     * localize that threw also leaves its duplication context armed, which
     * would make the datamap pass discard a later scalar vault value; it is
     * dropped too. A version whose publish threw gets back what it held, here
     * for both vault hooks.
     */
    public function processCmdmap_beforeStart(DataHandler $dataHandler): void // NOSONAR: TYPO3 DataHandler hook method name (fixed API contract)
    {
        $this->workspaceDiscardCleanup->reset($dataHandler);
        $this->recordDeleteCleanup->reset($dataHandler);
        $this->preparedVersionRows->restoreLeftOver($dataHandler);

        unset(
            $this->discardedVersions[$dataHandler],
            $this->keptLiveSecrets[$dataHandler],
            $this->publishedDrafts[$dataHandler],
            $this->publishedClears[$dataHandler],
            $this->publishedVersions[$dataHandler],
            $this->appliedSecrets[$dataHandler],
            $this->duplicationCommands[$dataHandler],
        );
    }

    /**
     * Drop what the workspace recorded for the versions core discarded: only
     * where the version row is gone. A version core refused to discard still
     * holds its draft secret and keeps its record. A failure is reported by
     * logDiscardForgetFailures(); a record that stays is applied only to a
     * publish of the version it names.
     */
    private function forgetDiscardedVersions(DataHandler $dataHandler): void
    {
        $versions = $this->discardedVersions[$dataHandler] ?? [];
        unset($this->discardedVersions[$dataHandler]);
        foreach ($versions as $version) {
            try {
                if ($this->workspaceVersionLookup->rowExists($version['table'], $version['uid'])) {
                    continue;
                }

                $this->workspaceDrafts->forget($version['table'], $version['live'], $version['workspace'], null, $version['uid']);
            } catch (Throwable $e) {
                $this->discardForgetFailures[] = ['error' => $e, 'table' => $version['table'], 'uid' => $version['uid']];
            }
        }
    }

    /**
     * Tell the editor that the record of a discarded version's staged secrets
     * could not be dropped.
     */
    private function logDiscardForgetFailures(DataHandler $dataHandler): void
    {
        $failures                    = $this->discardForgetFailures;
        $this->discardForgetFailures = [];
        foreach ($failures as $failure) {
            $this->logVaultLookupFailure($dataHandler, $failure['error'], $failure['table'], $failure['uid'], 'workspace_draft_forget', 'The version was discarded, but what the workspace recorded for its staged secrets could not be dropped; a record that stays is never applied to another version.');
        }
    }

    /**
     * Does the identifier an update of an existing secret submits (a rotate
     * or a clear) belong to this record? Only the identifier the record
     * itself stores counts, never the one the form carries: a foreign one
     * would rotate or delete another record's secret and write it into this
     * one. Refused writes are logged as an error the editor sees; a failing
     * lookup refuses too. A new secret submits no identifier and passes.
     *
     * @param array<string, mixed> $fieldArray
     */
    private function submittedIdentifierBelongsToRecord(string $table, string $fieldName, PendingSecret $pending, string|int $id, ?DataHandler $dataHandler, array $fieldArray = []): bool
    {
        if ($pending->isNew || $pending->identifier === '') {
            return true;
        }

        try {
            $workspace = $dataHandler instanceof DataHandler ? $this->workspaceVersionLookup->workspaceOfWrite($table, $dataHandler) : 0;
            $stored    = !RecordId::isNew($id) ? $this->storedValueOf($table, $fieldName, (int) $id, $workspace) : '';
        } catch (Throwable $e) {
            if ($dataHandler instanceof DataHandler) {
                $this->logVaultLookupFailure($dataHandler, $e, $table, RecordId::uidOf($id), 'stored_identifier_lookup', 'Field "' . $fieldName . '" was not saved and its secret was left unchanged.');
            }

            return false;
        }

        if ($stored === $pending->identifier) {
            return true;
        }

        if ($this->isPushedFromDefaultRecord($table, $fieldName, $pending->identifier, $id, $dataHandler, $fieldArray)) {
            // Not an error: the entry stays in the data map and is processed as
            // for any rotate or clear, so the translation follows the default record.
            return true;
        }

        if ($dataHandler instanceof DataHandler) {
            /** @phpstan-ignore method.internal */
            $dataHandler->log(
                $table,
                RecordId::uidOf($id),
                2,
                null,
                1,
                'Vault field "' . $fieldName . '" was not saved: the identifier submitted does not belong to this record. Nothing was changed.',
            );
        }

        return false;
    }

    /**
     * Does the record itself store this submitted identifier in the field? A
     * failing lookup is logged and counts as no.
     */
    private function isStoredIdentifier(string $table, string $fieldName, string $identifier, string|int $id, ?DataHandler $dataHandler): bool
    {
        if (!$dataHandler instanceof DataHandler || RecordId::isNew($id)) {
            return false;
        }

        try {
            return $this->storedValueOf($table, $fieldName, (int) $id, $this->workspaceVersionLookup->workspaceOfWrite($table, $dataHandler)) === $identifier;
        } catch (Throwable $e) {
            $this->logVaultLookupFailure($dataHandler, $e, $table, (int) $id, 'replaced_identifier_lookup', 'The secret that the new value of field "' . $fieldName . '" replaces was not deleted and stays in the vault.');

            return false;
        }
    }

    /**
     * Is the submitted identifier the one core pushed from the default
     * record? With `allowLanguageSynchronization` core copies the default
     * record's submitted value into each translation whose stored state for
     * the field is `parent` (TYPO3 14.3.14, DataMapProcessor.php lines
     * 497-515). That identifier is the default record's, so it is not an
     * error.
     *
     * @param array<string, mixed> $fieldArray
     */
    private function isPushedFromDefaultRecord(string $table, string $fieldName, string $identifier, string|int $id, ?DataHandler $dataHandler, array $fieldArray): bool
    {
        // Only an identifier the default record submitted in this run counts;
        // what its column stores is not enough. A request that changes the
        // translation's own state to something else is not a push either. Core strips a value
        // submitted directly for such a field (DataMapProcessor::
        // sanitizeTranslationItem()); this check does not rely on that.
        if (!$dataHandler instanceof DataHandler || RecordId::uidOf($id) === 0) {
            return false;
        }

        try {
            $uid       = (int) $id;
            $workspace = $this->workspaceVersionLookup->workspaceOfWrite($table, $dataHandler);
            // t3ver_wsid exists only on a workspace-aware table.
            $aware = $this->workspaceVersionLookup->isWorkspaceAware($table);
            $row   = $this->unrestrictedRow($table, $aware ? ['t3ver_wsid', 'l10n_state'] : ['l10n_state'], ['uid' => $uid]);
            // In a workspace the state is the one of the translation's own
            // version, as for storedValueOf(); the live row only where there is none.
            if ($aware && $workspace > 0 && is_array($row) && is_numeric($row['t3ver_wsid'] ?? null) && (int) $row['t3ver_wsid'] === 0) {
                $row = $this->workspaceVersionLookup->versionOf($table, $uid, $workspace, true) ?? $row;
            }

            $state = is_array($row) && is_string($row['l10n_state'] ?? null) ? json_decode($row['l10n_state'], true) : null;
            if (!is_array($state) || ($state[$fieldName] ?? null) !== 'parent') {
                return false;
            }

            // Core resubmits the state it stores with a push; a different
            // state in the same save changes what the translation follows.
            if (array_key_exists('l10n_state', $fieldArray)) {
                $submittedState = is_string($fieldArray['l10n_state']) ? json_decode($fieldArray['l10n_state'], true) : $fieldArray['l10n_state'];
                if (!is_array($submittedState)) {
                    return false;
                }

                // The order of the keys is not significant.
                ksort($submittedState);
                $storedState = $state;
                ksort($storedState);
                if ($submittedState !== $storedState) {
                    return false;
                }
            }

            $parentUid = $this->translationSharedSecretResolver->resolveParentUid($table, $uid, []);

            // Core may refuse the save of the default record after this.
            /** @phpstan-ignore property.internal */
            if ($parentUid <= 0 || !$this->languageParentHook->mayEditRecord($table, $parentUid, $dataHandler->BE_USER)) {
                return false;
            }

            // The default record is written first, so a clear has emptied its
            // field by now: the comparison is with what it submitted.
            return ($this->submittedIdentifiers[$dataHandler][$table][$parentUid][$fieldName] ?? null) === $identifier;
        } catch (Throwable) {
            return false;
        }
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
     * The live records whose versions a clear of $uid reaches: the record, its
     * translations, and those that name it as their source.
     *
     * @return list<int>
     */
    private function liveRecordsOf(string $table, int $uid): array
    {
        $uids = [$uid];
        /** @var array<string, array{ctrl?: array{transOrigPointerField?: string, translationSource?: string}}> $tca */
        $tca     = $GLOBALS['TCA'] ?? [];
        $pointer = $tca[$table]['ctrl']['transOrigPointerField'] ?? '';
        $source  = $tca[$table]['ctrl']['translationSource'] ?? '';
        if (is_string($pointer) && $pointer !== '') {
            $queryBuilder = $this->connectionPool->getQueryBuilderForTable($table);
            $queryBuilder->getRestrictions()->removeAll();
            $translations = $queryBuilder
                ->select('uid')
                ->from($table)
                ->where(
                    $queryBuilder->expr()->or(
                        $queryBuilder->expr()->eq($pointer, $queryBuilder->createNamedParameter($uid, Connection::PARAM_INT)),
                        $source === '' ? null : $queryBuilder->expr()->eq($source, $queryBuilder->createNamedParameter($uid, Connection::PARAM_INT)),
                    ),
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
     * Hand a clear on to the translations that still hold what the record held.
     *
     * @param array{live: int, workspace: int, restore: string, liveIdentifier: string, liveVersion: int, created: bool, copyAccess: bool}|null $draftWrite for a clear staged over a live secret
     */
    private function collectClear(string $table, string $fieldName, int $uid, string $identifier, ?array $draftWrite, DataHandler $dataHandler): void
    {
        $staged = null;
        if ($draftWrite !== null) {
            $identifier = $draftWrite['restore'];
            $staged     = [
                'live'   => $draftWrite['liveIdentifier'],
                'record' => function (int $liveUid, int $versionUid) use ($table, $fieldName, $draftWrite): void {
                    $this->workspaceDrafts->record($table, $liveUid, $fieldName, $draftWrite['workspace'], '', $versionUid, $draftWrite['liveIdentifier'], $draftWrite['liveVersion']);
                },
            ];
        }

        if ($identifier === '') {
            return;
        }

        try {
            $workspace = $this->workspaceVersionLookup->workspaceOfWrite($table, $dataHandler);
            $parent    = $workspace > 0 ? $this->liveRecordOf($table, $fieldName, $uid)['uid'] : $uid;
            $this->clearedTranslationCleanup?->collect($dataHandler, $table, $fieldName, $identifier, $parent > 0 ? $parent : $uid, $workspace, false, $staged);
        } catch (Throwable $e) {
            $this->logVaultLookupFailure($dataHandler, $e, $table, $uid, 'clear_translations', 'Field "' . $fieldName . '" was cleared, but the translations that hold the same secret could not be looked up.');
        }
    }

    /**
     * A clear on the live record revokes the secret everywhere (#609): once
     * its secret is deleted, the field is emptied in every workspace version
     * that still holds the identifier, so publishing such a version publishes
     * an empty field and never a dangling identifier. A version that holds a
     * secret of its own does not hold this identifier and is not touched. The
     * editor is told which versions were emptied.
     *
     * A write in a workspace changes a version only; it never reaches here. A
     * publish that clears the field does ($publishing). Where another record
     * keeps the secret ($isShared), only the versions of this one are emptied.
     * In the XML of a FlexForm ($embedded) only the element is.
     * A failing lookup or update is logged as an error: the secret is gone
     * then, and the versions that still name it have to be emptied by hand.
     */
    private function emptyVersionsHolding(string $table, string $fieldName, string $identifier, int $uid, DataHandler $dataHandler, bool $publishing = false, bool $isShared = false, bool $embedded = false): void
    {
        [$done, $held] = $isShared ? ['The field was cleared', 'its secret'] : ['The secret was deleted', 'it'];

        try {
            if (!$this->workspaceVersionLookup->isWorkspaceAware($table) || (!$publishing && $this->workspaceVersionLookup->workspaceOfWrite($table, $dataHandler) > 0)) {
                return;
            }

            $versions = $this->workspaceVersionLookup->versionsHolding($table, $fieldName, $identifier, $isShared ? [$uid] : $this->liveRecordsOf($table, $uid), $embedded);
            $versions = array_filter($versions, static fn (array $version): bool => !$isShared || $version['live'] === $uid);
        } catch (Throwable $e) {
            $this->logVaultLookupFailure($dataHandler, $e, $table, $uid, 'live_clear_versions', $done . ', but the workspace versions that held ' . $held . ' could not be emptied.');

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
                $value = $embedded ? TranslationSharedSecretResolver::replaceEmbeddedIdentifier($version['value'], $identifier, '') : '';
                if ($connection->update($table, [$fieldName => $value], ['uid' => $version['uid'], $fieldName => $embedded ? $version['value'] : $identifier]) > 0) {
                    $emptied[] = $version;
                }
            } catch (Throwable $e) {
                $this->logVaultLookupFailure($dataHandler, $e, $table, $uid, 'live_clear_versions', $done . ', but the workspace version ' . $table . ':' . $version['uid'] . ' that held ' . $held . ' could not be emptied.');
            }
        }

        if ($emptied === []) {
            return;
        }

        try {
            $this->announceEmptiedVersions($table, $fieldName, $emptied, $dataHandler, $isShared);
        } catch (Throwable $e) {
            $this->logVaultLookupFailure($dataHandler, $e, $table, $uid, 'live_clear_notice', $done . ' and the workspace versions that held ' . $held . ' were emptied; the notice naming them could not be shown.');
        }
    }

    /**
     * Tell the editor which workspace versions a live clear emptied. Workspaces
     * the backend user cannot access are counted, not named.
     *
     * @param list<array{uid: int, workspace: int, live: int, value: string}> $emptied
     */
    private function announceEmptiedVersions(string $table, string $fieldName, array $emptied, DataHandler $dataHandler, bool $isShared): void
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
            ($isShared ? 'Field "' . $fieldName . '" was cleared.' : 'The secret of field "' . $fieldName . '" was deleted.') . ' The field was also emptied in the workspace versions that still held it ('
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
     * Stage a write made in a workspace over a secret the live record holds
     * (#614). The write is a draft: it never rotates or deletes the live
     * secret. Returns null where this is no such write (live workspace, a
     * record without a live secret), false where the write is left out
     * (logged where the editor has to know), otherwise the pending secret to
     * store instead:
     *
     * - a new value over the live secret, or over a cleared field, stores a
     *   draft secret under a fresh identifier,
     * - a new value over the draft the workspace recorded for this field
     *   rotates that draft,
     * - a clear deletes the recorded draft, or deletes nothing where the
     *   version holds the live secret.
     *
     * A secret that is not the recorded draft is never rotated or deleted
     * from here, whatever identifier the form carries.
     *
     * @param array<string, mixed> $fieldArray
     *
     * @return array{pending: PendingSecret, live: int, workspace: int, restore: string, liveIdentifier: string, liveVersion: int, created: bool, copyAccess: bool}|false|null
     */
    private function stageWorkspaceWrite(string $table, string $fieldName, string|int $id, PendingSecret $pending, array $fieldArray, ?DataHandler $dataHandler): array|false|null
    {
        if (!$dataHandler instanceof DataHandler || RecordId::isNew($id)) {
            return null;
        }

        $workspace = $this->workspaceVersionLookup->workspaceOfWrite($table, $dataHandler);
        if ($workspace <= 0) {
            return null;
        }

        try {
            $live = $this->liveRecordOf($table, $fieldName, (int) $id);
            if ($live['value'] === '') {
                return null;
            }

            $stored      = $this->storedValueOf($table, $fieldName, (int) $id, $workspace);
            $recorded    = $this->workspaceDrafts->recorded($table, $live['uid'], $fieldName, $workspace);
            $liveVersion = $this->workspaceDrafts->liveVersionOf($live['value']);
        } catch (Throwable $e) {
            $this->logVaultLookupFailure($dataHandler, $e, $table, (int) $id, 'workspace_live_lookup', 'The value submitted for field "' . $fieldName . '" was not saved and the stored secret was left unchanged.');

            return false;
        }

        if (!$pending->isNew && $pending->identifier !== '') {
            if (!$this->submittedIdentifierBelongsToRecord($table, $fieldName, $pending, $id, $dataHandler, $fieldArray)) {
                return false;
            }

            // The identifier core pushed from the default record: the
            // translation follows what the default record's draft does.
            // A translation that holds a draft of its own (staged by an
            // earlier push) follows the default record by rotating that draft
            // to the pushed value, so both rows apply the same value.
            if ($stored !== $pending->identifier && !($recorded !== null && $recorded !== '' && $stored === $recorded)) {
                return false;
            }
        }

        $clear = $pending->value === '';

        try {
            $this->workspaceDrafts->assertMayStage($live['value'], $clear);
        } catch (Throwable) {
            /** @phpstan-ignore method.internal */
            $dataHandler->log(
                $table,
                (int) $id,
                2,
                null,
                1,
                'Vault field "' . $fieldName . '" was not saved: the secret of the live record can only be changed by someone who may '
                . ($clear ? 'delete' : 'rotate') . ' it. The other fields of the record are saved as usual.',
            );

            return false;
        }

        // What the version holds besides the live secret is its own secret: the
        // recorded draft, or one the version got otherwise (a clone made with
        // the version). It is the draft of this change.
        $draft   = $stored !== '' && $stored !== $live['value'] ? $stored : '';
        $adopted = $draft !== '' && $draft !== $recorded;
        if ($adopted || ($clear && $draft !== '')) {
            // Only a secret that belongs to this field of this record and that no
            // other row holds is the version's own; any other identifier is left
            // alone and the change gets a draft of its own. A clear deletes a
            // recorded draft only when no other row holds it either.
            try {
                $versionUid = $this->versionRowUid($table, (int) $id, $workspace);
                $held       = $versionUid <= 0
                    || $this->translationSharedSecretResolver->isValueHeldByAnyRow($table, $fieldName, $draft, [$versionUid])
                    || ($adopted && !$this->workspaceDrafts->isLinkedTo($draft, $table, $live['uid'], $fieldName));
            } catch (Throwable $e) {
                $this->logVaultLookupFailure($dataHandler, $e, $table, (int) $id, 'workspace_draft_holders', 'The value submitted for field "' . $fieldName . '" was not saved and the stored secret was left unchanged.');

                return false;
            }

            if ($held) {
                $draft   = '';
                $adopted = false;
            }
        }

        if ($clear) {
            $next = PendingSecret::createUpdate('', $draft, '');
        } elseif ($draft !== '') {
            $next = PendingSecret::createUpdate($pending->value, $draft, $pending->originalChecksum !== '' ? $pending->originalChecksum : 'staged');
        } else {
            $next = PendingSecret::createNew($pending->value, IdentifierValidator::generateUuid());
        }

        return ['pending' => $next, 'live' => $live['uid'], 'workspace' => $workspace, 'restore' => $stored, 'liveIdentifier' => $live['value'], 'liveVersion' => $liveVersion, 'created' => $next->isNew, 'copyAccess' => $next->isNew || $adopted];
    }

    /**
     * The uid of the version a write of $uid reaches in the workspace: the row
     * itself when it is a version, else the live record's version. 0 where
     * there is none. A failing lookup throws.
     */
    private function versionRowUid(string $table, int $uid, int $workspace): int
    {
        $row = $this->unrestrictedRow($table, ['t3ver_wsid'], ['uid' => $uid]);
        if (is_array($row) && is_numeric($row['t3ver_wsid'] ?? null) && (int) $row['t3ver_wsid'] === 0) {
            $version = $this->workspaceVersionLookup->versionOf($table, $uid, $workspace, true);

            return is_array($version) && is_numeric($version['uid'] ?? null) ? (int) $version['uid'] : 0;
        }

        return is_array($row) ? $uid : 0;
    }

    /**
     * The live record a write of $uid reaches and what its field holds: the
     * row itself when it is live, the live record of a version. Uid 0 and ''
     * for a record that exists only in a workspace. A failing lookup throws.
     *
     * @return array{uid: int, value: string}
     */
    private function liveRecordOf(string $table, string $fieldName, int $uid): array
    {
        $row       = $this->unrestrictedRow($table, ['t3ver_wsid', 't3ver_oid', $fieldName], ['uid' => $uid]);
        $workspace = is_array($row) ? ($row['t3ver_wsid'] ?? 0) : 0;
        $liveUid   = $uid;
        if (is_numeric($workspace) && (int) $workspace > 0) {
            $liveUid = is_numeric($row['t3ver_oid'] ?? null) ? (int) $row['t3ver_oid'] : 0;
            $row     = $liveUid > 0 ? $this->unrestrictedRow($table, [$fieldName], ['uid' => $liveUid]) : false;
        }

        $value = is_array($row) ? ($row[$fieldName] ?? '') : '';

        return ['uid' => $liveUid, 'value' => is_string($value) ? $value : ''];
    }

    /**
     * Record a clear made in the workspace. Returns what puts the earlier
     * record back when the draft cannot be deleted, null where the clear was
     * given up and the error logged: the version then holds its draft again.
     *
     * @param array{live: int, workspace: int, restore: string, liveIdentifier: string, liveVersion: int, created: bool, copyAccess: bool} $draftWrite
     *
     * @return (Closure(): void)|null
     */
    private function recordClear(string $table, string $fieldName, int $uid, array $draftWrite, DataHandler $dataHandler): ?Closure
    {
        try {
            return $this->workspaceDrafts->recordClear($table, $draftWrite['live'], $fieldName, $draftWrite['workspace'], $uid, $draftWrite['liveIdentifier'], $draftWrite['liveVersion']);
        } catch (Throwable $e) {
            $this->rollBackField($table, $uid, $fieldName, $draftWrite['restore']);
            $this->logVaultLookupFailure($dataHandler, $e, $table, $uid, 'workspace_draft_clear_record', 'Field "' . $fieldName . '" was not cleared, and what the workspace holds for it is unchanged.');

            return null;
        }
    }

    /**
     * @param Closure(): void $undoClear what recordClear() returned
     */
    private function undoClear(Closure $undoClear, string $table, string $fieldName, int $uid, DataHandler $dataHandler): void
    {
        try {
            $undoClear();
        } catch (Throwable $e) {
            $this->logVaultLookupFailure($dataHandler, $e, $table, $uid, 'workspace_draft_undo', 'Field "' . $fieldName . '" was not cleared, but what the workspace recorded for it could not be put back; publishing the version keeps the live secret.');
        }
    }

    /**
     * Record the draft of a change, once its secret is stored. A failing
     * record is logged as an error: publishing then keeps the live secret and
     * the staged change is lost.
     *
     * A draft this write created first takes the live secret's owner, groups
     * and frontend flag: another editor of the workspace may change or clear
     * it. Where that fails, the draft is deleted before anything is recorded,
     * so what the workspace recorded for the field earlier stays. A secret the
     * version held itself has its new value by then and keeps it.
     *
     * @param array{live: int, workspace: int, restore: string, liveIdentifier: string, liveVersion: int, created: bool, copyAccess: bool} $draftWrite
     */
    private function recordDraft(string $table, string $fieldName, int $uid, array $draftWrite, string $identifier, bool $copyAccess, DataHandler $dataHandler): void
    {
        try {
            if ($copyAccess) {
                $this->workspaceDrafts->copyAccess($draftWrite['liveIdentifier'], $identifier);
            }
        } catch (Throwable $e) {
            if ($draftWrite['created']) {
                $this->rollBackField($table, $uid, $fieldName, $draftWrite['restore']);
                $this->logVaultLookupFailure($dataHandler, $e, $table, $uid, 'workspace_draft_access', 'The change of field "' . $fieldName . '" was not saved: the access of the live secret could not be copied to it.');
                $this->discardNewDraft($table, $fieldName, $uid, $identifier, $dataHandler);

                return;
            }

            $this->logVaultLookupFailure($dataHandler, $e, $table, $uid, 'workspace_draft_access', 'The change of field "' . $fieldName . '" was saved, but the access of the live secret could not be copied to it: only those who had access to the secret of this version can change it.');
        }

        try {
            $this->workspaceDrafts->record($table, $draftWrite['live'], $fieldName, $draftWrite['workspace'], $identifier, $uid, $draftWrite['liveIdentifier'], $draftWrite['liveVersion']);
        } catch (Throwable $e) {
            $this->logVaultLookupFailure($dataHandler, $e, $table, $uid, 'workspace_draft_record', 'The change of field "' . $fieldName . '" was stored, but could not be recorded for the workspace; publishing the version keeps the live secret.');
        }
    }

    /**
     * Delete a draft this write created, under the right it was created with.
     */
    private function discardNewDraft(string $table, string $fieldName, int $uid, string $identifier, DataHandler $dataHandler): void
    {
        try {
            $this->workspaceDrafts->stageScope($identifier, function () use ($table, $fieldName, $uid, $identifier, $dataHandler): void {
                $this->failureReporter->runChange(fn () => $this->vaultService->delete($identifier, 'Workspace draft discarded: the access of the live secret could not be copied'), $dataHandler, $table, $uid, $fieldName);
            });
        } catch (Throwable $e) {
            $this->logVaultLookupFailure($dataHandler, $e, $table, $uid, 'workspace_draft_discard', 'The secret stored for the change of field "' . $fieldName . '" could not be deleted; it stays in the vault and no record uses it.');
        }
    }

    /**
     * Keep the live secrets on a publish (`version` command, action `swap`
     * or `publish`, called with the live uid and `swapWith` the version uid).
     * Where the live record holds a secret and its version something else,
     * the version's field is set to the live identifier before core copies
     * the version onto the live row. Such a version was created before the
     * live record got its secret, or still holds a former live identifier. A
     * change recorded for exactly this version is applied once core published it.
     *
     * A lookup that fails is logged as an error. It cannot stop the publish:
     * EXT:workspaces publishes in its own processCmdmap() hook and ignores
     * `$commandIsProcessed`.
     */
    private function keepLiveSecretsOnPublish(string $table, string|int $id, mixed $value, DataHandler $dataHandler): void
    {
        $versionUid  = RecordId::uidOfCommandValue(is_array($value) ? ($value['swapWith'] ?? null) : null);
        $vaultFields = $this->getVaultFieldNames($table);
        if (!is_array($value)
            || !in_array($value['action'] ?? null, ['swap', 'publish'], true)
            || $versionUid <= 0
            || RecordId::isNew($id)
            || $versionUid === (int) $id
            || $vaultFields === []
            || !$this->workspaceVersionLookup->isWorkspaceAware($table)
        ) {
            return;
        }

        try {
            $live      = $this->unrestrictedRow($table, $vaultFields, ['uid' => (int) $id]);
            $version   = $this->unrestrictedRow($table, ['t3ver_oid', 't3ver_wsid', 't3ver_state', ...$vaultFields], ['uid' => $versionUid]);
            $versionOf = is_array($version) ? ($version['t3ver_oid'] ?? 0) : 0;
            if (!is_numeric($versionOf) || (int) $versionOf !== (int) $id) {
                return;
            }

            $workspace = is_array($version) && is_numeric($version['t3ver_wsid'] ?? null) ? (int) $version['t3ver_wsid'] : 0;
            // A delete placeholder publishes a delete: nothing is applied to a
            // record that goes away.
            $placeholder = is_array($version) && is_numeric($version['t3ver_state'] ?? null) && (int) $version['t3ver_state'] === 2;
            if ($workspace > 0) {
                $this->publishedVersions[$dataHandler] ??= [];
                $this->publishedVersions[$dataHandler][$table][$versionUid] = ['live' => (int) $id, 'workspace' => $workspace];
            }

            foreach ($vaultFields as $fieldName) {
                $liveId  = is_array($live) && is_string($live[$fieldName] ?? null) ? $live[$fieldName] : '';
                $stored  = is_array($version) && is_string($version[$fieldName] ?? null) ? $version[$fieldName] : '';
                $draftId = $this->preparedVersionRows->heldBy($table, $versionUid, $fieldName, $stored);
                if ($liveId === '') {
                    // A draft staged over a live secret that was cleared in live
                    // since is not a new secret: the live field stays empty.
                    if ($workspace > 0 && !$placeholder && $draftId !== '') {
                        $this->dropDraftOverClearedLive($table, (int) $id, $fieldName, $workspace, $versionUid, $draftId, $dataHandler);
                    }

                    continue;
                }

                // Only what the workspace recorded for exactly what this
                // version holds is applied: a recorded draft the version still
                // holds, or a recorded clear of a field the version has empty.
                $change   = $workspace > 0 && !$placeholder ? $this->recordedForPublish($table, (int) $id, $fieldName, $workspace, $versionUid, $liveId, $draftId, $dataHandler) : null;
                $recorded = $change['identifier'] ?? null;
                $plan     = ['live' => $liveId, 'liveUid' => (int) $id, 'workspace' => $workspace, 'liveRevision' => $change['liveRevision'] ?? 0];
                if ($recorded === '' && $draftId === '' && ($stored === '' || $this->emptyForClear($dataHandler, $table, (int) $id, $versionUid, $fieldName))) {
                    $this->publishedClears[$dataHandler] ??= [];
                    $this->publishedClears[$dataHandler][$table][$versionUid][$fieldName] = $plan;

                    continue;
                }

                if ($recorded !== null && $recorded !== '' && $recorded === $draftId) {
                    $this->publishedDrafts[$dataHandler] ??= [];
                    $this->publishedDrafts[$dataHandler][$table][$versionUid][$fieldName] = $plan;
                } elseif ($liveId === $draftId) {
                    continue;
                }

                $this->keptLiveSecrets[$dataHandler] ??= [];
                $this->keptLiveSecrets[$dataHandler][$table][$versionUid][$fieldName] = $draftId;
                if (!$this->preparedVersionRows->write($dataHandler, $table, $versionUid, (int) $id, $workspace, $fieldName, $draftId, [$draftId], $liveId, $stored)) {
                    unset($this->keptLiveSecrets[$dataHandler][$table][$versionUid][$fieldName]);
                    if (isset($this->publishedDrafts[$dataHandler])) {
                        unset($this->publishedDrafts[$dataHandler][$table][$versionUid][$fieldName]);
                    }

                    /** @phpstan-ignore method.internal */
                    $dataHandler->log($table, (int) $id, 2, null, 1, 'Field "' . $fieldName . '" of the version was changed while it was published. Check the secret of this field in the live record.');
                }
            }
        } catch (Throwable $e) {
            $this->logVaultLookupFailure($dataHandler, $e, $table, (int) $id, 'publish_lookup', 'The vault fields of this record could not be compared with the live record before publishing; check that the live record kept its secrets.');
        }
    }

    /**
     * An earlier publish failed, and the version still names the live secret in
     * a field the workspace cleared. Core publishes the column as it is, so the
     * clear may delete the live secret only once the column is empty again.
     */
    private function emptyForClear(DataHandler $dataHandler, string $table, int $liveUid, int $versionUid, string $fieldName): bool
    {
        try {
            if ($this->preparedVersionRows->takeBack($table, $versionUid, $fieldName)) {
                return true;
            }

            throw new VaultException('The field of the version was written since the publish that failed.', 1798225206);
        } catch (Throwable $e) {
            $this->logVaultLookupFailure($dataHandler, $e, $table, $liveUid, 'workspace_draft_clear_prepare', 'The clear staged for field "' . $fieldName . '" was not applied. Check the field in the live record, and clear it again if it still holds a secret.');

            return false;
        }
    }

    /**
     * The version holds a draft that was staged over a live secret which is
     * gone from the live field. The version's field is emptied before core
     * publishes it, the draft is deleted unless another row holds it, and its
     * record is dropped. A draft the workspace did not record for this version
     * (a new secret) is not touched. A failing step is logged.
     */
    private function dropDraftOverClearedLive(string $table, int $liveUid, string $fieldName, int $workspace, int $versionUid, string $draftId, DataHandler $dataHandler): void
    {
        try {
            if ($this->workspaceDrafts->draftOverClearedLive($table, $liveUid, $fieldName, $workspace, $versionUid) !== $draftId) {
                return;
            }

            $this->connectionPool->getConnectionForTable($table)->update($table, [$fieldName => ''], ['uid' => $versionUid]);
            if (!$this->translationSharedSecretResolver->isValueHeldByAnyRow($table, $fieldName, $draftId, [$versionUid])) {
                $this->failureReporter->runChange(fn () => $this->workspaceDrafts->deleteDraft($table, $liveUid, $fieldName, $workspace, $versionUid, $draftId), $dataHandler, $table, $liveUid, $fieldName);
            }

            $this->workspaceDrafts->forget($table, $liveUid, $workspace, $fieldName, $versionUid);
            /** @phpstan-ignore method.internal */
            $dataHandler->log($table, $liveUid, 2, null, 1, 'The change staged in the workspace for field "' . $fieldName . '" was dropped: the live secret was cleared after it was staged. The live field stays empty.');
        } catch (Throwable $e) {
            $this->logVaultLookupFailure($dataHandler, $e, $table, $liveUid, 'workspace_draft_cleared_live', 'The change staged for field "' . $fieldName . '" could not be checked against the cleared live secret; check that the live record published no secret for it.');
        }
    }

    /**
     * What the workspace recorded for the field, for the publish of this
     * version. A lookup that fails is logged and counts as nothing recorded:
     * the version's field is still reset to the live identifier, so core
     * never publishes a draft identifier over the live one. The staged change
     * is then not applied; publishing needs the schema update of this version.
     *
     * @return array{identifier: string, liveRevision: int}|null what is recorded, and the revision of the live secret it may be applied to
     */
    private function recordedForPublish(string $table, int $liveUid, string $fieldName, int $workspace, int $versionUid, string $liveIdentifier, string $heldIdentifier, DataHandler $dataHandler): ?array
    {
        try {
            // Before the lookup drops a record that is out of date.
            $isApplied = $this->isAppliedAlready($table, $liveUid, $fieldName, $workspace, $versionUid, $liveIdentifier, $heldIdentifier, $dataHandler);
            $dropped   = '';
            $live      = $this->workspaceDrafts->liveSecretOf($liveIdentifier);
            $recorded  = $this->workspaceDrafts->recordedForVersion($table, $liveUid, $fieldName, $workspace, $versionUid, $liveIdentifier, $live->getVersion(), $dropped);
            if ($dropped !== '' && !$isApplied) {
                /** @phpstan-ignore method.internal */
                $dataHandler->log($table, $liveUid, 2, null, 1, 'The change staged in the workspace for field "' . $fieldName . '" was ignored and dropped: ' . $dropped . '. The live secret is kept.');
            }

            return $recorded === null ? null : ['identifier' => $recorded, 'liveRevision' => $live->getRevision()];
        } catch (Throwable $e) {
            $this->logVaultLookupFailure($dataHandler, $e, $table, $liveUid, 'workspace_draft_lookup', 'The change staged for field "' . $fieldName . '" could not be looked up; publishing keeps the live secret and does not apply it.');

            return null;
        }
    }

    /**
     * Has this command map rotated the live secret to the value the version
     * holds? A version that shared the applied draft names the live secret
     * itself by now. A check that fails counts as no.
     */
    private function isAppliedAlready(string $table, int $liveUid, string $fieldName, int $workspace, int $versionUid, string $liveIdentifier, string $heldIdentifier, DataHandler $dataHandler): bool
    {
        $appliedVersion = $this->appliedSecrets[$dataHandler][$liveIdentifier] ?? null;

        try {
            return $appliedVersion !== null
                && $appliedVersion === $this->workspaceDrafts->liveVersionOf($liveIdentifier)
                && ($heldIdentifier === $liveIdentifier || $this->workspaceDrafts->draftEqualsLive($table, $liveUid, $fieldName, $workspace, $versionUid, $liveIdentifier, $heldIdentifier));
        } catch (Throwable) {
            return false;
        }
    }

    /**
     * Settle the versions whose field a publish set to the live identifier.
     */
    private function settleKeptLiveSecrets(DataHandler $dataHandler): void
    {
        $kept     = $this->keptLiveSecrets[$dataHandler] ?? [];
        $drafts   = $this->publishedDrafts[$dataHandler] ?? [];
        $clears   = $this->publishedClears[$dataHandler] ?? [];
        $versions = $this->publishedVersions[$dataHandler] ?? [];
        unset($this->keptLiveSecrets[$dataHandler], $this->publishedDrafts[$dataHandler], $this->publishedClears[$dataHandler], $this->publishedVersions[$dataHandler]);

        foreach ($kept as $table => $keptVersions) {
            foreach ($keptVersions as $versionUid => $fields) {
                foreach ($fields as $fieldName => $identifier) {
                    $this->settleKeptLiveSecret($dataHandler, $table, $versionUid, $fieldName, $identifier, $drafts[$table][$versionUid][$fieldName] ?? null);
                }
            }
        }

        foreach ($clears as $table => $clearedVersions) {
            foreach ($clearedVersions as $versionUid => $fields) {
                foreach ($fields as $fieldName => $plan) {
                    $this->settlePublishedClear($dataHandler, $table, $versionUid, $fieldName, $plan);
                }
            }
        }

        foreach ($versions as $table => $publishedVersions) {
            foreach ($publishedVersions as $versionUid => $version) {
                $this->forgetPublishedDrafts($dataHandler, $table, $versionUid, $version);
            }
        }
    }

    /**
     * Core published the version (its row is gone): what the workspace
     * recorded for it has been applied or is obsolete, and is dropped. A
     * version core did not publish keeps its record.
     *
     * @param array{live: int, workspace: int} $version
     */
    private function forgetPublishedDrafts(DataHandler $dataHandler, string $table, int $versionUid, array $version): void
    {
        try {
            if ($this->workspaceVersionLookup->rowExists($table, $versionUid)) {
                return;
            }

            $this->workspaceDrafts->forget($table, $version['live'], $version['workspace'], null, $versionUid);
        } catch (Throwable $e) {
            $this->logVaultLookupFailure($dataHandler, $e, $table, $version['live'], 'workspace_draft_forget', 'The version was published, but what the workspace recorded for it could not be dropped; it is never applied again.');
        }
    }

    /**
     * The rows a publish of the record removes or empties: the default live
     * record and the versions of it and of its translations in every
     * workspace. A live translation is not among them; it keeps a secret it
     * holds alive.
     *
     * @return list<int>
     */
    private function rowsOfRecord(string $table, int $liveUid): array
    {
        $live         = $this->liveRecordsOf($table, $liveUid);
        $queryBuilder = $this->connectionPool->getQueryBuilderForTable($table);
        $queryBuilder->getRestrictions()->removeAll();
        $versions = $queryBuilder
            ->select('uid')
            ->from($table)
            ->where($queryBuilder->expr()->in('t3ver_oid', $queryBuilder->createNamedParameter($live, Connection::PARAM_INT_ARRAY)))
            ->executeQuery()
            ->fetchFirstColumn();
        $uids = [$liveUid];
        foreach ($versions as $version) {
            if (is_numeric($version)) {
                $uids[] = (int) $version;
            }
        }

        return array_values(array_unique($uids));
    }

    /**
     * Core published a version whose field the workspace cleared: the live
     * secret is revoked everywhere, as for a clear of the live record (#609).
     *
     * @param array{live: string, liveUid: int, workspace: int, liveRevision: int} $plan
     */
    private function settlePublishedClear(DataHandler $dataHandler, string $table, int $versionUid, string $fieldName, array $plan): void
    {
        try {
            if ($this->workspaceVersionLookup->rowExists($table, $versionUid)) {
                return;
            }

            $own     = $this->rowsOfRecord($table, $plan['liveUid']);
            $deleted = $this->workspaceDrafts->underClearScope(
                $table,
                $plan['liveUid'],
                $fieldName,
                $plan['workspace'],
                $versionUid,
                $plan['live'],
                fn (): bool => $this->workspaceDiscardCleanup->deleteUnlessHeld($dataHandler, $table, $versionUid, $fieldName, $plan['live'], 'Workspace version published with the secret cleared', $own, $plan['liveRevision']),
            );
            // The versions that still name the secret are emptied only once it
            // is gone, as for a clear of the live record.
            if ($deleted === true) {
                $this->emptyVersionsHolding($table, $fieldName, $plan['live'], $plan['liveUid'], $dataHandler, publishing: true);
            }
        } catch (ConcurrentModificationException) {
            $this->keepClearedLiveSecret($dataHandler, $table, $fieldName, $plan);
        } catch (Throwable $e) {
            $this->logVaultLookupFailure($dataHandler, $e, $table, $plan['liveUid'], 'workspace_draft_clear', 'The version was published with field "' . $fieldName . '" cleared, but the live secret could not be deleted.');
        }
    }

    /**
     * Another write changed the live secret after the publish compared it. Core
     * has emptied the live field, which gets the identifier back unless
     * somebody filled it since: the clear was staged over the earlier value.
     *
     * @param array{live: string, liveUid: int, workspace: int, liveRevision: int} $plan
     */
    private function keepClearedLiveSecret(DataHandler $dataHandler, string $table, string $fieldName, array $plan): void
    {
        try {
            $this->connectionPool->getConnectionForTable($table)->update($table, [$fieldName => $plan['live']], ['uid' => $plan['liveUid'], $fieldName => '']);
            /** @phpstan-ignore method.internal */
            $dataHandler->log($table, $plan['liveUid'], 2, null, 1, 'The clear staged for field "' . $fieldName . '" was not applied: the live secret was changed by another write while the version was published. The live record keeps the newer secret; clear the field again if it is still to be removed.');
        } catch (Throwable $e) {
            $this->logVaultLookupFailure($dataHandler, $e, $table, $plan['liveUid'], 'workspace_draft_clear_conflict', 'The live secret of field "' . $fieldName . '" was changed by another write while the version was published and is kept, but the live field could not be set back to it.');
        }
    }

    /**
     * Core published a version that held a recorded draft: the live secret
     * takes the draft's value, the versions that still hold the draft follow
     * the live secret, and the draft is deleted. Where the live secret cannot
     * be rotated it stays as it is and the error names the field; the staged
     * change has to be entered again. The draft then stays in the vault, because
     * its value is kept nowhere else.
     *
     * @param array{live: string, liveUid: int, workspace: int, liveRevision: int} $plan
     */
    private function applyStagedSecret(DataHandler $dataHandler, string $table, int $versionUid, string $fieldName, string $draft, array $plan): void
    {
        try {
            $this->failureReporter->runChange(fn () => $this->workspaceDrafts->rotateLiveToDraft($table, $plan['liveUid'], $fieldName, $plan['workspace'], $versionUid, $plan['live'], $draft, $plan['liveRevision']), $dataHandler, $table, $plan['liveUid'], $fieldName);
        } catch (Throwable $e) {
            if ($e instanceof ConcurrentModificationException) {
                /** @phpstan-ignore method.internal */
                $dataHandler->log($table, $plan['liveUid'], 2, null, 1, 'The secret staged for field "' . $fieldName . '" was not applied: the live secret was changed by another write while the version was published. The live record keeps the newer secret. The staged copy stays in the vault. Enter the change again if it is still wanted, and check that no record uses the copy before you delete it.');
            } else {
                $this->logVaultLookupFailure($dataHandler, $e, $table, $plan['liveUid'], 'workspace_draft_apply', 'The version was published, but the secret staged for field "' . $fieldName . '" could not be applied to the live secret. The live secret is unchanged. The staged copy stays in the vault. Enter the change again, and check that no record uses the copy before you delete it.');
            }

            try {
                $this->repointVersionsHolding($table, $fieldName, $draft, $plan['live'], $plan['liveUid']);
            } catch (Throwable $lookup) {
                $this->logVaultLookupFailure($dataHandler, $lookup, $table, $plan['liveUid'], 'workspace_draft_cleanup', 'Another version can still hold the staged copy for field "' . $fieldName . '".');
            }

            return;
        }

        try {
            $this->appliedSecrets[$dataHandler] ??= [];
            $this->appliedSecrets[$dataHandler][$plan['live']] = $this->workspaceDrafts->liveVersionOf($plan['live']);
        } catch (Throwable) {
            // The next version that shares the secret is then reported as dropped.
        }

        try {
            $this->deleteStagedCopy($dataHandler, $table, $versionUid, $fieldName, $draft, $plan);
        } catch (SecretNotFoundException) {
            // Already gone, which is what applying asks for.
        } catch (Throwable $e) {
            $this->logVaultLookupFailure($dataHandler, $e, $table, $plan['liveUid'], 'workspace_draft_cleanup', 'The secret staged for field "' . $fieldName . '" was applied, but the staged copy could not be deleted or is still named by another version. The staged copy stays in the vault and has to be deleted by hand.');
        }
    }

    /**
     * Delete the staged copy once the versions that held it hold the live
     * identifier. A row outside the published record that holds it keeps it:
     * the copy is then left in the vault and the reason is logged. A failing
     * lookup throws.
     *
     * @param array{live: string, liveUid: int, workspace: int, liveRevision: int} $plan
     */
    private function deleteStagedCopy(DataHandler $dataHandler, string $table, int $versionUid, string $fieldName, string $draft, array $plan): void
    {
        $this->repointVersionsHolding($table, $fieldName, $draft, $plan['live'], $plan['liveUid']);
        if ($this->translationSharedSecretResolver->isValueHeldByAnyRow($table, $fieldName, $draft, $this->rowsOfRecord($table, $plan['liveUid']))) {
            $this->logVaultLookupFailure($dataHandler, new RuntimeException('The staged copy is held by another row.'), $table, $plan['liveUid'], 'workspace_draft_held', 'The secret staged for field "' . $fieldName . '" is held by another row and was not deleted.');

            return;
        }

        $this->failureReporter->runChange(fn () => $this->workspaceDrafts->deleteDraft($table, $plan['liveUid'], $fieldName, $plan['workspace'], $versionUid, $draft), $dataHandler, $table, $plan['liveUid'], $fieldName);
    }

    /**
     * The versions that still hold the draft (a translation sharing the
     * field) hold the live identifier from now on. A failing lookup throws.
     */
    private function repointVersionsHolding(string $table, string $fieldName, string $draft, string $live, int $liveUid): void
    {
        $versions = $this->workspaceVersionLookup->versionsHolding($table, $fieldName, $draft, $this->liveRecordsOf($table, $liveUid));
        if ($versions === []) {
            return;
        }

        $connection = $this->connectionPool->getConnectionForTable($table);
        foreach ($versions as $version) {
            $connection->update($table, [$fieldName => $live], ['uid' => $version['uid'], $fieldName => $draft]);
        }
    }

    /**
     * A version core did not publish still exists: it gets back what it
     * held. Otherwise the secret it held, which the live record did not take,
     * is deleted unless a row still holds it, as for a discarded version. A
     * secret the workspace recorded as a draft is applied instead.
     *
     * @param array{live: string, liveUid: int, workspace: int, liveRevision: int}|null $stagedPlan
     */
    private function settleKeptLiveSecret(DataHandler $dataHandler, string $table, int $versionUid, string $fieldName, string $identifier, ?array $stagedPlan = null): void
    {
        try {
            if ($this->workspaceVersionLookup->rowExists($table, $versionUid)) {
                $this->preparedVersionRows->takeBack($table, $versionUid, $fieldName);

                return;
            }

            $this->preparedVersionRows->forget($table, $versionUid, $fieldName);
        } catch (Throwable $e) {
            $this->workspaceDiscardCleanup->logFailure($dataHandler, $e, $table, $versionUid, $fieldName, $identifier, lookupFailed: true);

            return;
        }

        if ($identifier !== '' && $stagedPlan !== null) {
            $this->applyStagedSecret($dataHandler, $table, $versionUid, $fieldName, $identifier, $stagedPlan);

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
     *
     * @param array<string|int, array<string, PendingSecret>> $pendingOfTable record id => field
     */
    private function pendingKeyOf(string $table, string|int $id, int $uid, string $status, DataHandler $dataHandler, array $pendingOfTable): string|int
    {
        if (isset($pendingOfTable[$id])
            || $pendingOfTable === []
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
                $version = $this->unrestrictedRow($table, ['t3ver_oid'], ['uid' => $uid]);
                $liveUid = is_array($version) && is_numeric($version['t3ver_oid'] ?? null) ? (int) $version['t3ver_oid'] : 0;
            } catch (Throwable $e) {
                $this->logVaultLookupFailure($dataHandler, $e, $table, $uid, 'workspace_version_lookup', 'The vault value entered for this record could not be matched to its workspace version and was not stored.');
            }
        }

        return $liveUid > 0 && isset($pendingOfTable[$liveUid]) ? $liveUid : $id;
    }

    /**
     * Forget one duplicating command of this DataHandler.
     */
    private function endDuplicationCommand(DataHandler $dataHandler): void
    {
        $remaining = ($this->duplicationCommands[$dataHandler] ?? 0) - 1;

        if ($remaining > 0) {
            $this->duplicationCommands[$dataHandler] = $remaining;

            return;
        }

        unset($this->duplicationCommands[$dataHandler]);
    }

    /**
     * Decide whether a submitted vault field value is the nested pass of a
     * record duplication rather than a value a user entered.
     *
     * All four conditions must hold, and none of them is under the control of
     * a datamap caller:
     * - a duplicating command is running, or threw and PHP still holds its
     *   DataHandler,
     * - the record is being created (`NEW…`), as every duplication does,
     * - the DataHandler is core's internal copy instance, which `getLocalTCE()`
     *   marks by disabling transformations,
     * - that instance runs inside another DataHandler. An import that disables
     *   transformations itself is the outermost one. Its values stay a user's
     *   also while an entry of a copy that threw exists: PHP frees a
     *   DataHandler that refers to itself only when it collects cycles.
     *
     * Array-shaped values are never duplication input: they are what the vault
     * FormEngine element submits.
     */
    private function isRecordDuplicationPass(mixed $value, string|int $id, ?DataHandler $dataHandler): bool
    {
        return count($this->duplicationCommands) > 0
            && !is_array($value)
            && is_string($id)
            && str_starts_with($id, 'NEW')
            && $dataHandler instanceof DataHandler
            && $dataHandler->dontProcessTransformations
            && !$dataHandler->isOuterMostInstance();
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
        $sourceRecord = $this->unrestrictedRow($table, $vaultFields, ['uid' => $id]);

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
                $options = [
                    'metadata' => $this->recordLinkFactory->forField(
                        SecretRecordLink::SOURCE_RECORD_COPY,
                        $table,
                        $fieldName,
                        $newId,
                        ['copied_from' => $sourceIdentifier],
                    ),
                ];
                $this->failureReporter->runChange(fn () => $this->vaultService->store($newIdentifier, $sourceValue, $options), $dataHandler, $table, $newId, $fieldName);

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
     * Assert the delete gates of the inline children core discards with a
     * version. A method of its own, like {@see preflightDiscardedPlaceholder()}:
     * the callee is a generator with parameters, and Xdebug 3.5.3 looks up the
     * caller's current branch in the generator's smaller branch table. From a
     * long caller that read is out of bounds and can crash the path coverage of
     * the release evidence. https://bugs.xdebug.org/view.php?id=2252 reports a
     * crash at the same place, without this cause.
     *
     * @param array<string, mixed> $record
     *
     * @return bool False when the record delete was cancelled
     */
    private function preflightDiscardedChildren(string $table, int $uid, array $record, DataHandler $dataHandler): bool
    {
        return $this->preflightSecretDeletions($table, $uid, $this->workspaceDiscardCleanup->secretsOfDiscardedChildren($table, $record, $dataHandler), $dataHandler);
    }

    /**
     * Assert the delete gates of the secrets of a discarded placeholder.
     *
     * @param array<string, mixed> $record
     * @param list<string>         $vaultFields
     *
     * @return bool False when the record delete was cancelled
     */
    private function preflightDiscardedPlaceholder(string $table, int $uid, array $record, array $vaultFields, DataHandler $dataHandler): bool
    {
        return $this->preflightSecretDeletions($table, $uid, $this->workspaceDiscardCleanup->secretsOfDiscardedPlaceholder($table, $record, $vaultFields, $dataHandler), $dataHandler);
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
        try {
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
        } catch (Throwable $e) {
            // The lookup of the secrets itself failed (a child query, a
            // holder query): fail closed, as for a refused secret.
            $this->cancelRecordDeletion($table, $uid, '', '', $e, $dataHandler, self::NOTHING_DELETED_NOTICE);

            return false;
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

        $this->deniedDeletions[$dataHandler] ??= [];
        $this->deniedDeletions[$dataHandler][$table][$uid] = true;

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
                $this->failureReporter->runChange(fn () => $this->vaultService->delete($clonedIdentifier, 'Record copy rolled back'), $dataHandler, $table, $newId, $clonedField);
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
        if (!in_array($fieldName, $this->getTranslationSharedFields($table), true)) {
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
     * Is the value the identifier that the parent or the source of the record
     * stores? It is never stored as the value of a secret. The record takes it
     * over, and shares the secret from now on, only when it holds it already or
     * when the user may write the field and edit the other record. Otherwise the
     * field keeps what it holds. What is submitted decides nothing here.
     *
     * @param array<string, mixed> $fieldArray
     */
    private function isIdentifierOfFollowedRecord(array &$fieldArray, string $table, string $fieldName, string|int $id, ?DataHandler $dataHandler): bool
    {
        $value = $fieldArray[$fieldName] ?? null;
        if (!is_string($value) || $value === '' || !$dataHandler instanceof DataHandler || !$this->vaultFieldResolver->isSynchronisedColumn($table, $fieldName)) {
            return false;
        }

        $uid = RecordId::uidOf($id);

        try {
            $workspace = $this->workspaceVersionLookup->workspaceOfWrite($table, $dataHandler);
            $holders   = array_filter(
                [...$this->translationSharedSecretResolver->parentAndSource($table, $id, $fieldArray), ...$this->translationSharedSecretResolver->parentAndSource($table, $id, [])],
                fn (int $followed): bool => $this->storedValueOf($table, $fieldName, $followed, $workspace) === $value,
            );
            if ($holders === []) {
                return false;
            }

            $stored = $uid > 0 ? $this->storedValueOf($table, $fieldName, $uid, $workspace) : '';
            if ($stored === $value) {
                return true;
            }

            foreach ($this->isFieldWritable($table, $fieldName) ? $holders : [] as $holder) {
                /** @phpstan-ignore property.internal */
                if ($this->languageParentHook->mayEditRecord($table, $holder, $dataHandler->BE_USER)) {
                    if ($stored !== '') {
                        $this->replacedSecretCleanup->collect($dataHandler, $table, $uid, $fieldName, $stored, false);
                    }

                    return true;
                }
            }

            /** @phpstan-ignore method.internal */
            $dataHandler->log($table, $uid, $uid === 0 ? 1 : 2, null, 1, sprintf(SharedSecretDecision::LEFT_OUT, $fieldName));
        } catch (Throwable $e) {
            $this->logVaultLookupFailure($dataHandler, $e, $table, $uid, 'synchronised_identifier_lookup', 'Field "' . $fieldName . '" was not saved and its secret was left unchanged.');
        }

        unset($fieldArray[$fieldName]);

        return true;
    }

    /**
     * A field that shares its secret with a record it does not follow gets a
     * value of its own: a new secret for a typed value, and an empty field for a
     * clear. The shared secret stays as it is while another row holds it.
     * {@see SharedSecretDecision} says when that is so. A field that follows a
     * record which got such a new secret shares it with that record.
     *
     * A change of the followed record that the user may not make there is left
     * out here too.
     *
     * In a workspace the change is refused: publishing applies it to the secret
     * of the live record, which is the shared one. A clear of a secret that no
     * live record holds empties the version.
     *
     * @param array<string, mixed> $fieldArray
     *
     * @return PendingSecret|string|null the identifier the field shares with the record it follows, null to leave the field out
     */
    private function ownValueInsteadOfShared(string $table, string $fieldName, string|int $id, array $fieldArray, PendingSecret $pending, ?DataHandler $dataHandler): PendingSecret|string|null
    {
        $identifier = $pending->isNew ? $pending->replacedIdentifier : $pending->identifier;
        if ($identifier === '' || !$dataHandler instanceof DataHandler || RecordId::isNew($id) || $this->vaultFieldResolver->getTranslationParentField($table) === null) {
            return $pending;
        }

        try {
            if ($this->sharedSecretDecision->isHandedOnWithoutRight($table, $fieldName, (int) $id, $fieldArray, $dataHandler)) {
                /** @phpstan-ignore method.internal */
                $dataHandler->log($table, RecordId::uidOf($id), 2, null, 1, sprintf(SharedSecretDecision::LEFT_OUT, $fieldName));

                return null;
            }

            $workspace = $this->workspaceVersionLookup->workspaceOfWrite($table, $dataHandler);
            // A publish changes the secret of the live record, whatever draft the
            // version holds.
            $live     = $workspace > 0 ? $this->liveRecordOf($table, $fieldName, (int) $id)['value'] : '';
            $isClear  = $pending->value === '' && $live === '';
            $isShared = $this->sharedSecretDecision->reachesAnotherRecord($table, $fieldName, $live !== '' ? $live : $identifier, (int) $id, $fieldArray, $dataHandler, $isClear, false);
            if (!$isShared || !$this->isStoredIdentifier($table, $fieldName, $identifier, $id, $dataHandler)) {
                return $pending;
            }

            if ($isClear) {
                return new PendingSecret('', '', '', false, $identifier);
            }

            if ($workspace <= 0) {
                $followed = $this->sharedSecretDecision->followedChange($table, $fieldName, (int) $id, $fieldArray, $dataHandler);
                $taken    = $followed > 0 ? $this->storedValueOf($table, $fieldName, $followed, 0) : '';
                if ($taken !== '' && $taken !== $identifier) {
                    $this->replacedSecretCleanup->collect($dataHandler, $table, (int) $id, $fieldName, $identifier, false);

                    return $taken;
                }

                return PendingSecret::createNew($pending->value, IdentifierValidator::generateUuid(), $identifier);
            }

            /** @phpstan-ignore method.internal */
            $dataHandler->log($table, RecordId::uidOf($id), 2, null, 1, 'Vault field "' . $fieldName . '" was not saved: it shares its secret with another record. It can get a value of its own in the live workspace only.');
        } catch (Throwable $e) {
            $this->logVaultLookupFailure($dataHandler, $e, $table, RecordId::uidOf($id), 'synchronised_identifier_lookup', 'Field "' . $fieldName . '" was not saved and its secret was left unchanged.');
        }

        return null;
    }

    /**
     * A shared field of a translated record keeps the default-language
     * record's identifier, so a duplication must not clone it: the clone would
     * fork the shared secret.
     */
    private function isSharedTranslationField(string $table, string $fieldName, int $uid): bool
    {
        return in_array($fieldName, $this->getTranslationSharedFields($table), true)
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

        $uid = RecordId::uidOf($id);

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
