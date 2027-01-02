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
use Netresearch\NrVault\Exception\SecretNotFoundException;
use Netresearch\NrVault\Exception\VaultException;
use Netresearch\NrVault\Hook\Dto\FlexFormPendingSecret;
use Netresearch\NrVault\Service\VaultServiceInterface;
use Netresearch\NrVault\Utility\IdentifierValidator;
use Netresearch\NrVault\Utility\RecordId;
use Netresearch\NrVault\Utility\TranslationSharedSecretResolver;
use RuntimeException;
use Throwable;
use TYPO3\CMS\Core\Configuration\FlexForm\FlexFormTools;
use TYPO3\CMS\Core\Database\Connection;
use TYPO3\CMS\Core\Database\ConnectionPool;
use TYPO3\CMS\Core\DataHandling\DataHandler;
use TYPO3\CMS\Core\Information\Typo3Version;
use TYPO3\CMS\Core\Messaging\FlashMessage;
use TYPO3\CMS\Core\Messaging\FlashMessageService;
use TYPO3\CMS\Core\Schema\TcaSchema;
use TYPO3\CMS\Core\Schema\TcaSchemaFactory;
use TYPO3\CMS\Core\Type\ContextualFeedbackSeverity;
use TYPO3\CMS\Core\Utility\GeneralUtility;
use WeakMap;
use WeakReference;

use function array_filter;
use function array_key_exists;
use function array_keys;
use function array_map;
use function array_splice;
use function array_values;
use function count;
use function in_array;
use function is_array;
use function is_int;
use function is_numeric;
use function is_string;
use function sprintf;
use function strval;

/**
 * DataHandler hook for vault secrets in FlexForm fields.
 *
 * Processes FlexForm XML to detect and handle vault secret fields.
 * Works alongside the regular DataHandlerHook for standard TCA fields.
 *
 * Vault identifiers are UUIDs stored in the FlexForm XML.
 */
final class FlexFormVaultHook
{
    /**
     * The DataHandler commands that duplicate a record.
     *
     * Mirrors {@see DataHandlerHook::DUPLICATION_COMMANDS}: a FlexForm field is
     * duplicated by exactly the same commands, and its vault identifiers travel
     * inside the copied XML.
     */
    private const DUPLICATION_COMMANDS = ['copy', 'localize', 'copyToLanguage', 'inlineLocalizeSynchronize'];

    /**
     * What the data map run of a DataHandler queued, per DataHandler: a run
     * that never reached its database operation must not leave its secrets
     * for the next run, which may write the version of the same live record.
     * It is keyed by the DataHandler itself, so it ends when PHP frees it, and
     * a later DataHandler never sees it.
     *
     * @var WeakMap<DataHandler, array<string, array<string|int, list<FlexFormPendingSecret>>>> table => record id
     */
    private WeakMap $pendingFlexSecrets;

    /** @var WeakMap<DataHandler, list<array{table: string, uid: int, column: string, identifier: string, isShared: bool}>> */
    private WeakMap $liveClears;

    /**
     * The XML a default-language record stored before its own write in a run,
     * per shared column. Core writes the default record first and then pushes
     * the same value to each translation, whose comparison would otherwise see
     * the already rewritten XML (a clear would look like a foreign identifier).
     *
     * @var WeakMap<DataHandler, array<string, array<int, array<string, array<array-key, mixed>>>>>|null
     */
    private ?WeakMap $sharedBeforeWrite = null;

    /**
     * The DataHandler instances currently running a duplicating command, each
     * with the number of such commands in flight.
     *
     * @see DataHandlerHook::$duplicationCommands for why this is counted and
     *      why the command context — never the shape of the submitted value —
     *      is what the datamap pass keys on
     *
     * @var WeakMap<DataHandler, int> commands in flight
     */
    private WeakMap $duplicationCommands;

    /**
     * The DataHandlers whose command is in flight, innermost last. Core calls
     * processCmdmap_discardAction() without the DataHandler. Held weakly: a
     * command that threw never reaches processCmdmap_postProcess(), and its
     * DataHandler must not stay alive for that.
     *
     * @var list<WeakReference<DataHandler>>
     */
    private array $commandHandlers = [];

    /**
     * The FlexForm vault secrets of workspace versions a discard was asked
     * for, settled in processCmdmap_postProcess() of the same DataHandler.
     *
     * @var WeakMap<DataHandler, array<string, array<int, array<string, array{uids: list<int>, identifiers: list<string>}>>>> table => version uid => column => the uids a secret's record link may name, and the identifiers
     */
    private WeakMap $discardedFlexSecrets;

    /**
     * The versions whose FlexForm XML a publish set to the live identifiers,
     * and the identifiers it displaced. {@see PreparedVersionRows} holds the
     * XML they held.
     *
     * @var WeakMap<DataHandler, array<string, array<int, array<string, array{displaced: list<string>, live: int}>>>> table => version uid => column
     */
    private WeakMap $keptLiveFlexSecrets;

    /**
     * Whether the datamap pass currently being processed writes a duplicated
     * record. Set for the duration of one `processDatamap_preProcessFieldArray()`
     * call instead of threaded through the FlexForm traversal.
     */
    private bool $inDuplicationPass = false;

    public function __construct(
        private readonly ConnectionPool $connectionPool,
        private readonly TcaSchemaFactory $tcaSchemaFactory,
        private readonly VaultServiceInterface $vaultService,
        private readonly FlexFormTools $flexFormTools,
        private readonly FlashMessageService $flashMessageService,
        private readonly VaultFailureReporter $failureReporter,
        private readonly TranslationSharedSecretResolver $translationSharedSecretResolver,
        private readonly RecordLinkFactoryInterface $recordLinkFactory,
        private readonly RecordDeleteCleanup $recordDeleteCleanup,
        private readonly WorkspaceVersionLookup $workspaceVersionLookup,
        private readonly ReplacedSecretCleanup $replacedSecretCleanup,
        private readonly PreparedVersionRows $preparedVersionRows,
        private readonly SharedSecretDecision $sharedSecretDecision,
        private readonly ?ClearedTranslationCleanup $clearedTranslationCleanup = null,
    ) {
        $this->pendingFlexSecrets   = new WeakMap();
        $this->liveClears           = new WeakMap();
        $this->duplicationCommands  = new WeakMap();
        $this->discardedFlexSecrets = new WeakMap();
        $this->keptLiveFlexSecrets  = new WeakMap();
    }

    /**
     * Called before database operations.
     * Scans FlexForm fields for vault secrets.
     *
     * @param array<string, mixed> $fieldArray
     */
    public function processDatamap_preProcessFieldArray(// NOSONAR: TYPO3 DataHandler hook method name (fixed API contract)
        array &$fieldArray,
        string $table,
        string|int $id,
        ?DataHandler $dataHandler = null,
    ): void {
        if (!$this->tcaSchemaFactory->has($table)) {
            return;
        }

        $schema = $this->tcaSchemaFactory->get($table);

        // The conditions of DataHandlerHook::isRecordDuplicationPass().
        $this->inDuplicationPass = count($this->duplicationCommands) > 0
            && is_string($id)
            && str_starts_with($id, 'NEW')
            && $dataHandler instanceof DataHandler
            && $dataHandler->dontProcessTransformations
            && !$dataHandler->isOuterMostInstance();

        try {
            $this->processFlexFields($fieldArray, $table, $id, $schema, $dataHandler);
        } finally {
            $this->inDuplicationPass = false;
        }
    }

    /**
     * Called after database operations.
     * Stores vault secrets with the correct record UID for FlexForm fields.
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

        // Process pending FlexForm secrets. The write that creates a workspace
        // version was captured under the live uid, and core reports it under
        // the uid of the version it created.
        $pending    = $this->pendingFlexSecrets[$dataHandler] ?? [];
        $pendingKey = $id;
        if (!isset($pending[$table][$id]) && $uid > 0 && $this->workspaceVersionLookup->isWorkspaceAware($table)) {
            $liveUid    = $this->translationSharedSecretResolver->readColumn($table, $uid, 't3ver_oid');
            $pendingKey = is_numeric($liveUid) && (int) $liveUid > 0 ? (int) $liveUid : $id;
        }

        // No secret is stored for a record that core has not created.
        $created = $status !== 'new' || $uid > 0;
        foreach ($created ? $pending[$table][$pendingKey] ?? [] : [] as $secretData) {
            $this->storeFlexFormSecret($secretData, $table, $uid, $dataHandler);
        }

        // Clean up
        unset($pending[$table][$pendingKey]);
        $this->pendingFlexSecrets[$dataHandler] = $pending;
    }

    /**
     * Called before a data map run: a run that threw never reached
     * processDatamap_afterAllOperations(), so what it captured must not reach
     * the next run of the same DataHandler. Within a run the capture stays
     * between the writes of the default record and of its translations.
     */
    public function processDatamap_beforeStart(DataHandler $dataHandler): void // NOSONAR: TYPO3 DataHandler hook method name (fixed API contract)
    {
        $this->replacedSecretCleanup->reset($dataHandler);
        $this->clearedTranslationCleanup?->reset($dataHandler);
        unset($this->sharedBeforeWrite[$dataHandler], $this->pendingFlexSecrets[$dataHandler], $this->liveClears[$dataHandler]);
    }

    /**
     * The elements this data map run cleared, and whether another record keeps
     * their secret. {@see DataHandlerHook} empties the versions of these
     * records, as for the vault fields of a plain column.
     *
     * @return list<array{table: string, uid: int, column: string, identifier: string, isShared: bool}>
     */
    public function takeClears(DataHandler $dataHandler): array
    {
        $clears = $this->liveClears[$dataHandler] ?? [];
        unset($this->liveClears[$dataHandler]);

        return $clears;
    }

    /**
     * Called after a data map run: the secrets its records replaced are deleted,
     * and the translations that hold a cleared one are emptied, now that every
     * record is written. What the default records stored before
     * their writes is only valid for that run, and a DataHandler object can run
     * another data map.
     */
    public function processDatamap_afterAllOperations(DataHandler $dataHandler): void // NOSONAR: TYPO3 DataHandler hook method name (fixed API contract)
    {
        $this->replacedSecretCleanup->settle($dataHandler);
        $this->clearedTranslationCleanup?->settle($dataHandler);
        unset($this->sharedBeforeWrite[$dataHandler], $this->pendingFlexSecrets[$dataHandler]);
    }

    /**
     * Preflight the unshared vault references of a record core is about to
     * hard-delete, and collect them for deletion once core has deleted it.
     * Core runs its record and page checks only after this hook, so
     * {@see RecordDeleteCleanup::settle()} deletes them in
     * DataHandlerHook::processCmdmap_postProcess(). When core refuses the
     * delete, the record keeps them (#596). A direct deleteAction() call
     * outside a command map (core's cleanup:versions) gets no
     * processCmdmap_postProcess(), so there the secrets are deleted at once,
     * before core's checks, and a failure keeps the record. Soft-delete/recycle
     * keeps the secrets for record restoration.
     *
     * @param array<string, mixed> $recordToDelete
     */
    public function processCmdmap_deleteAction(
        // NOSONAR: TYPO3 DataHandler hook method name (fixed API contract)
        string $table,
        int $id,
        array $recordToDelete,
        bool &$recordWasDeleted,
        DataHandler $dataHandler,
    ): void {
        if (!$this->isHardDelete($table)) {
            return;
        }

        $flexFieldName    = '';
        $identifier       = null;
        $deletionsStarted = false;

        try {
            if (!$this->tcaSchemaFactory->has($table)) {
                return;
            }

            $selected  = $this->selectDeletableFlexSecrets($table, $id, $recordToDelete, $flexFieldName, $identifier);
            $inCommand = $this->recordDeleteCleanup->isCommandInProgress($dataHandler);

            foreach ($selected as $identifier => $flexFieldName) {
                if ($inCommand) {
                    $this->recordDeleteCleanup->collect($dataHandler, $table, $id, $flexFieldName, $identifier, true);
                    continue;
                }

                // No processCmdmap_postProcess() follows a direct deleteAction()
                // call (core's cleanup:versions), so the secret goes now, before
                // core's checks, as it did before #596. A delete may persist
                // before a post-persistence event observer throws.
                $deletionsStarted = true;
                $this->failureReporter->runChange(fn () => $this->vaultService->delete($identifier, 'Record deleted'), $dataHandler, $table, $id, $flexFieldName);
            }
        } catch (Throwable $error) {
            // Core must keep the record even if the reporter or editor log also fails.
            $recordWasDeleted = true;
            $this->reportFlexDeleteFailure(
                $error,
                $table,
                $id,
                $flexFieldName,
                $identifier,
                $deletionsStarted,
                $dataHandler,
            );
        }
    }

    /**
     * Preflight the FlexForm vault references of a record that is about to be
     * deleted, without deleting anything.
     *
     * For {@see DataHandlerHook}, which preflights the plain TCA vault secrets
     * of a record before core runs its delete and this hook's
     * {@see processCmdmap_deleteAction()}. Calling this as well makes the
     * preflight record-wide: a FlexForm reference that would be refused, or
     * whose vault positions cannot be located, cancels the delete with no
     * secret of either kind collected. The selection is the one
     * processCmdmap_deleteAction() collects; a soft delete selects nothing,
     * because FlexForm secrets survive it.
     *
     * @param array<string, mixed> $record        The complete row; resolving the data structure needs its record-type columns
     * @param string               $flexFieldName Set to the FlexForm column being checked when the preflight fails
     * @param string|null          $identifier    Set to the reference being checked when the preflight fails
     *
     * @throws Throwable when a reference is refused or cannot be located
     */
    public function preflightRecordDeletion(
        string $table,
        int $id,
        array $record,
        string &$flexFieldName = '',
        ?string &$identifier = null,
    ): void {
        if (!$this->isHardDelete($table) || !$this->tcaSchemaFactory->has($table)) {
            return;
        }

        $this->selectDeletableFlexSecrets($table, $id, $record, $flexFieldName, $identifier);
    }

    /**
     * Called before a command is executed.
     *
     * Remembers that a duplicating command is running, which is the only signal
     * {@see processVaultSecretValue()} accepts for "this identifier was copied
     * here by DataHandler".
     *
     * `$pasteUpdate` is typed `mixed` because TYPO3 core reassigns its `false`
     * default to `$value['update']` (an array) on the localize / copy-to-
     * language path.
     */
    public function processCmdmap_preProcess(// NOSONAR: TYPO3 DataHandler hook method name (fixed API contract)
        string $command,
        string $table,
        string|int $id,
        mixed $value,
        DataHandler $dataHandler,
    ): void {
        $this->commandHandlers[] = WeakReference::create($dataHandler);

        if (in_array($command, self::DUPLICATION_COMMANDS, true)) {
            $this->duplicationCommands[$dataHandler] = ($this->duplicationCommands[$dataHandler] ?? 0) + 1;
        }

        if ($command === 'version') {
            $this->keepLiveFlexSecretsOnPublish($table, $id, $value, $dataHandler);
        }
    }

    /**
     * Called for every record core is asked to discard from a workspace: the
     * FlexForm vault secrets of the version are only collected here, and
     * processCmdmap_postProcess() of the same DataHandler deletes those that
     * no row holds any more, as for the vault fields of a plain column
     * ({@see DataHandlerHook::processCmdmap_discardAction()}).
     *
     * @param array<string, mixed> $record the row core was asked to discard, a live row when it is asked by the live uid
     */
    public function processCmdmap_discardAction(// NOSONAR: TYPO3 DataHandler hook method name (fixed API contract)
        string $table,
        int $uid,
        array $record,
    ): void {
        $dataHandler = $this->innermostCommandHandler();
        if (!$dataHandler instanceof DataHandler
            || !$this->tcaSchemaFactory->has($table)
            || !$this->workspaceVersionLookup->isWorkspaceAware($table)
        ) {
            return;
        }

        $schema         = $this->tcaSchemaFactory->get($table);
        $configurations = $this->getFlexFieldConfigurations($schema);
        if ($configurations === []) {
            return;
        }

        $workspace = $record['t3ver_wsid'] ?? 0;
        if (!is_numeric($workspace) || (int) $workspace <= 0) {
            // The live row: core discards the version of the DataHandler
            // user's workspace, which it looks up after this hook.
            $record = $this->workspaceVersionLookup->versionOf($table, $uid, $this->workspaceVersionLookup->workspaceOf($dataHandler));
            if ($record === null) {
                return;
            }
        }

        $versionUid = $record['uid'] ?? null;
        if (!is_numeric($versionUid)) {
            return;
        }

        foreach ($configurations as $column => $configuration) {
            $xml = $record[$column] ?? '';
            if (!is_string($xml)) {
                continue;
            }

            try {
                $identifiers = $this->collectFlexVaultSecretIdentifiers($xml, $table, $column, $configuration, $record, $schema);
            } catch (Throwable $e) {
                // The secrets stay when their positions cannot be located.
                $this->reportFlexWorkspaceFailure($dataHandler, $e, $table, (int) $versionUid, $column, '', 'flexform_discard_collect');

                continue;
            }

            if ($identifiers !== []) {
                $liveUid = $record['t3ver_oid'] ?? 0;
                $this->discardedFlexSecrets[$dataHandler] ??= [];
                $this->discardedFlexSecrets[$dataHandler][$table][(int) $versionUid][$column] = [
                    'uids'        => array_values(array_filter([(int) $versionUid, is_numeric($liveUid) ? (int) $liveUid : 0], static fn (int $candidate): bool => $candidate > 0)),
                    'identifiers' => $identifiers,
                ];
            }
        }
    }

    /**
     * Called when a DataHandler starts a command map. A DataHandler is never
     * nested in itself, so what it still holds from a command that threw before
     * processCmdmap_postProcess() is left over, and is dropped here. Core has no
     * try/finally for that, and processCmdmap_afterFinish() is not called after
     * a throw. The version XML a publish had rewritten before it threw is put
     * back by {@see PreparedVersionRows}, which {@see DataHandlerHook} calls for
     * both hooks.
     */
    public function processCmdmap_beforeStart(DataHandler $dataHandler): void // NOSONAR: TYPO3 DataHandler hook method name (fixed API contract)
    {
        unset($this->discardedFlexSecrets[$dataHandler], $this->keptLiveFlexSecrets[$dataHandler], $this->duplicationCommands[$dataHandler]);
        $this->forgetCommandHandler($dataHandler);
    }

    /**
     * Called when all commands of a command map are done. It runs only after a
     * command map that did not throw, so it drops what a command that ended
     * without processCmdmap_postProcess() left behind; after a throw the next
     * command map of the DataHandler does it in processCmdmap_beforeStart().
     */
    public function processCmdmap_afterFinish(DataHandler $dataHandler): void // NOSONAR: TYPO3 DataHandler hook method name (fixed API contract)
    {
        unset($this->discardedFlexSecrets[$dataHandler], $this->keptLiveFlexSecrets[$dataHandler]);
        $this->forgetCommandHandler($dataHandler);
    }

    /**
     * Called after a record was duplicated.
     * Gives every duplicated record its own clones of the source record's
     * FlexForm secrets.
     *
     * Like the TCA path, the command names one record while `copyMappingArray`
     * lists all of them — including inline children, which core duplicates
     * through `copyRecord_raw()` without running a single datamap hook, so
     * their XML still carries the source record's identifiers verbatim.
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
        for ($i = count($this->commandHandlers) - 1; $i >= 0; --$i) {
            if ($this->commandHandlers[$i]->get() === $dataHandler) {
                array_splice($this->commandHandlers, $i, 1);

                break;
            }
        }

        $this->settleFlexSecretsOfPublishedVersions($dataHandler);

        if (!in_array($command, self::DUPLICATION_COMMANDS, true)) {
            return;
        }

        try {
            /** @phpstan-ignore property.internal */
            foreach ($dataHandler->copyMappingArray as $duplicatedTable => $idMap) {
                if (!is_string($duplicatedTable) || !is_array($idMap)) {
                    continue;
                }

                if (!$this->tcaSchemaFactory->has($duplicatedTable)) {
                    continue;
                }

                $schema         = $this->tcaSchemaFactory->get($duplicatedTable);
                $flexFieldNames = array_keys($this->getFlexFieldConfigurations($schema));
                if ($flexFieldNames === []) {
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

                    $this->cloneFlexSecretsIntoDuplicate(
                        $connection,
                        $duplicatedTable,
                        $schema,
                        $sourceUid,
                        $newUid,
                        $dataHandler,
                    );
                }
            }
        } finally {
            $remaining = ($this->duplicationCommands[$dataHandler] ?? 0) - 1;

            if ($remaining > 0) {
                $this->duplicationCommands[$dataHandler] = $remaining;
            } else {
                unset($this->duplicationCommands[$dataHandler]);
            }
        }
    }

    /**
     * Store no secret for a column that is left out of the write.
     */
    public function forgetPendingSecrets(DataHandler $dataHandler, string $table, string|int $id, string $column): void
    {
        $pending = $this->pendingFlexSecrets[$dataHandler] ?? [];
        // Queued under the live uid when core has created the version since.
        $live = $this->workspaceVersionLookup->isWorkspaceAware($table) ? (int) $this->translationSharedSecretResolver->readColumn($table, RecordId::uidOf($id), 't3ver_oid') : 0;
        foreach ([$id, $live] as $key) {
            $queued = $pending[$table][$key] ?? [];
            if ($queued !== []) {
                $pending[$table][$key] = array_values(array_filter($queued, static fn (FlexFormPendingSecret $secret): bool => $secret->flexField !== $column));
            }
        }

        $this->pendingFlexSecrets[$dataHandler] = $pending;
    }

    /**
     * Resolve the record row the FlexForm data structure lookup needs.
     *
     * The data structure of a FlexForm field is selected by the record type,
     * which is not necessarily part of the submitted field array on an update,
     * so the persisted row is loaded and the submitted values are layered on
     * top of it.
     *
     * @param array<string, mixed> $fieldArray
     *
     * @return array<string, mixed>
     */
    public function resolveRecordRow(string $table, string|int $id, array $fieldArray): array
    {
        $persistedRow = [];

        if (RecordId::uidOf($id) > 0) {
            try {
                $persistedRow = $this->readRows($table, [(int) $id])[(int) $id] ?? [];
            } catch (Throwable) {
                // Without the persisted row the data structure lookup may fail;
                // the fail-closed handling then discards the plaintext.
            }
        }

        return array_merge($persistedRow, $fieldArray);
    }

    /**
     * Forget every command of the DataHandler, and the ones whose DataHandler
     * is gone.
     */
    private function forgetCommandHandler(DataHandler $dataHandler): void
    {
        $this->commandHandlers = array_values(array_filter(
            $this->commandHandlers,
            static fn (WeakReference $reference): bool => $reference->get() !== null && $reference->get() !== $dataHandler,
        ));
    }

    private function innermostCommandHandler(): ?DataHandler
    {
        for ($i = count($this->commandHandlers) - 1; $i >= 0; --$i) {
            $dataHandler = $this->commandHandlers[$i]->get();
            if ($dataHandler !== null) {
                return $dataHandler;
            }
        }

        return null;
    }

    /**
     * The unique, existing, unshared vault references of a record's FlexForm
     * columns, each already through assertDeletable().
     *
     * $flexFieldName and $identifier track the column and reference being
     * processed, so a caller that catches the failure can report where it
     * happened.
     *
     * @param array<string, mixed> $record
     *
     * @return array<string, string> Identifier => first FlexForm column holding it
     */
    private function selectDeletableFlexSecrets(
        string $table,
        int $id,
        array $record,
        string &$flexFieldName,
        ?string &$identifier,
    ): array {
        $selected = $this->collectUnsharedFlexIdentifiers($table, $id, $record, $flexFieldName, $identifier);
        $this->dropAbsentFlexSecrets($selected, $flexFieldName, $identifier);

        foreach ($selected as $identifier => $flexFieldName) {
            $this->vaultService->assertDeletable($identifier);
        }

        return $selected;
    }

    /**
     * The vault references at configured positions of a record's FlexForm
     * columns, unique, without any identity that another live record shares.
     *
     * Sharing excludes the complete identity: once any column's occurrence is
     * shared, another occurrence in an unshared column cannot select it.
     *
     * @param array<string, mixed> $record
     *
     * @return array<string, string> Identifier => first FlexForm column holding it
     */
    private function collectUnsharedFlexIdentifiers(
        string $table,
        int $id,
        array $record,
        string &$flexFieldName,
        ?string &$identifier,
    ): array {
        $schema = $this->tcaSchemaFactory->get($table);
        /** @var array<string, string> $selected Identifier => first FlexForm column. */
        $selected = [];
        /** @var array<string, bool> $shared Identity-wide exclusions across FlexForm columns. */
        $shared = [];
        foreach ($this->getFlexFieldConfigurations($schema) as $flexFieldName => $fieldConfig) {
            $identifier = null;
            $xmlValue   = $record[$flexFieldName] ?? '';
            if (!is_string($xmlValue) || $xmlValue === '') {
                continue;
            }

            $candidates = $this->collectFlexVaultSecretIdentifiers(
                $xmlValue,
                $table,
                $flexFieldName,
                $fieldConfig,
                $record,
                $schema,
            );
            foreach ($candidates as $identifier) {
                if ($this->translationSharedSecretResolver->isIdentifierEmbeddedElsewhere(
                    $table,
                    $flexFieldName,
                    $identifier,
                    $id,
                )) {
                    $shared[$identifier] = true;
                    unset($selected[$identifier]);
                    continue;
                }

                if (!isset($shared[$identifier])) {
                    $selected[$identifier] ??= $flexFieldName;
                }
            }
        }

        return $selected;
    }

    /**
     * Drop the references whose secret is gone. A false `exists()` does not
     * establish absence: it reports availability, and disabled custody stays
     * administrable through `getMetadata()`. Only its SecretNotFoundException
     * excludes a reference; any other failure propagates.
     *
     * @param array<string, string> $selected Identifier => FlexForm column
     */
    private function dropAbsentFlexSecrets(array &$selected, string &$flexFieldName, ?string &$identifier): void
    {
        foreach ($selected as $identifier => $flexFieldName) {
            if ($this->vaultService->exists($identifier)) {
                continue;
            }

            try {
                // Disabled custody remains administrable without decrypting its value.
                $this->vaultService->getMetadata($identifier);
            } catch (SecretNotFoundException) {
                unset($selected[$identifier]);
            }
        }
    }

    /**
     * Process every FlexForm field of the submitted field array.
     *
     * @param array<string, mixed> $fieldArray
     */
    private function processFlexFields(
        array &$fieldArray,
        string $table,
        string|int $id,
        TcaSchema $schema,
        ?DataHandler $dataHandler = null,
    ): void {
        /** @var array<string, mixed>|null $recordRow */
        $recordRow = null;

        foreach ($schema->getFields() as $field) {
            $fieldConfig = $field->getConfiguration();

            // Check for FlexForm type fields
            $configType = $fieldConfig['type'] ?? '';
            if (!is_string($configType)) {
                continue;
            }

            if ($configType !== 'flex') {
                continue;
            }

            $fieldName = $field->getName();

            // Check if this FlexForm field is being saved
            if (!isset($fieldArray[$fieldName])) {
                continue;
            }

            if (!is_array($fieldArray[$fieldName])) {
                continue;
            }

            /** @var array<string, mixed> $flexData */
            $flexData = $fieldArray[$fieldName];
            // Resolved lazily: the record row is only needed once a FlexForm
            // field is actually part of the current save.
            $recordRow ??= $this->resolveRecordRow($table, $id, $fieldArray);
            // Process the FlexForm data array
            $unreadable = $this->processFlexFormData(
                $flexData,
                $table,
                $id,
                $fieldName,
                ['config' => $fieldConfig],
                $schema,
                $recordRow,
                $dataHandler,
            );
            if ($unreadable) {
                // The stored XML could not be read, so no submitted identifier can
                // be checked: leave the column out of the write and keep what is stored,
                // and tell the editor that the changes were not saved.
                unset($fieldArray[$fieldName]);
                $this->reportUnreadableColumn($table, $id, $fieldName, $dataHandler);

                continue;
            }

            $fieldArray[$fieldName] = $flexData;
        }
    }

    /**
     * Tell the editor that a FlexForm column was left out of the write because
     * its stored value could not be read: the DataHandler log shows an error
     * entry and a flash message follows.
     */
    private function reportUnreadableColumn(string $table, string|int $id, string $fieldName, ?DataHandler $dataHandler): void
    {
        $message = 'FlexForm field "' . $fieldName . '" was not saved: its stored value could not be read, so the vault identifiers it submits cannot be checked. Nothing was changed.';
        if ($dataHandler instanceof DataHandler) {
            /** @phpstan-ignore method.internal */
            $dataHandler->log($table, RecordId::uidOf($id), 2, null, 1, $message);
        }

        $this->addFlashMessage($message, 'Vault Error', ContextualFeedbackSeverity::ERROR);
    }

    /**
     * Clone the FlexForm secrets of a source record into the record duplicated
     * from it.
     *
     * The source XML, read through its data structure, is the map: every
     * element configured with renderType `vaultSecret` that holds the
     * identifier of an existing secret marks a position the duplicate must fill
     * with a clone. A UUID in any other element is ordinary content and stays
     * as it is, the same matcher the write and delete paths use. The
     * duplicate's own value at a vault position is either the source identifier
     * (core duplicated the XML verbatim) or empty (the datamap pass cleared
     * it) — any other value was produced by an ordinary write and is left
     * alone.
     */
    private function cloneFlexSecretsIntoDuplicate(
        Connection $connection,
        string $table,
        TcaSchema $schema,
        int $sourceUid,
        int $newUid,
        DataHandler $dataHandler,
    ): void {
        // Both rows in ONE query: issuing a second select() on the connection
        // that DataHandler just wrote through did not see the freshly inserted
        // copy, which silently skipped the clone.
        $rows = $this->readRows($table, [$sourceUid, $newUid]);

        $sourceRecord = $rows[$sourceUid] ?? null;
        $copiedRecord = $rows[$newUid] ?? null;

        if ($sourceRecord === null || $copiedRecord === null) {
            return;
        }

        $flexFieldConfigurations = $this->getFlexFieldConfigurations($schema);
        $flexFieldNames          = array_keys($flexFieldConfigurations);
        $sharedFlexFields        = $this->translationSharedFlexFields($table, $flexFieldNames);
        // Resolved once per duplicated record, and only when a shared column
        // exists at all: every other duplicate pays no query for it.
        $duplicateIsTranslation = $sharedFlexFields !== []
            && $this->translationSharedSecretResolver->isTranslation($table, $newUid);

        foreach ($flexFieldNames as $flexFieldName) {
            // The duplicate is a translation and this column is not
            // translatable: its XML holds the default-language record's
            // identifiers on purpose. Cloning would fork the shared secrets, so
            // that rotating the default record's credential would leave the
            // translation on the old one. A same-language copy is not a
            // translation, so it still gets its own clones.
            if ($duplicateIsTranslation && in_array($flexFieldName, $sharedFlexFields, true)) {
                continue;
            }

            $sourceXml = $sourceRecord[$flexFieldName] ?? '';
            $copyXml   = $copiedRecord[$flexFieldName] ?? '';
            if (!is_string($sourceXml) || !is_string($copyXml)) {
                continue;
            }

            if ($sourceXml === '' || $copyXml === '') {
                continue;
            }

            // xml2arrayProcess() rather than xml2array(): the latter memoizes
            // through the runtime cache, which a hook must not depend on.
            $sourceArray = GeneralUtility::xml2arrayProcess($sourceXml);
            $copyArray   = GeneralUtility::xml2arrayProcess($copyXml);
            if (!is_array($sourceArray) || !is_array($copyArray)) {
                continue;
            }

            // The cheap syntax scan first: a value without any identifier-shaped
            // string has no vault position and needs no data structure.
            if ($this->extractVaultIdentifiersFromXml($sourceXml) === []) {
                continue;
            }

            $dataStructure = $this->getFlexFormDataStructure(
                ['config' => $flexFieldConfigurations[$flexFieldName]],
                $table,
                $flexFieldName,
                $sourceRecord,
                $schema,
            );
            if ($dataStructure === null) {
                $this->reportUnlocatedCopyPositions($table, $flexFieldName, $newUid, $dataHandler);

                continue;
            }

            /** @var array<string, mixed> $sourceArray */
            $positions = $this->collectVaultSecretPositions($sourceArray, $dataStructure);
            if ($positions === []) {
                continue;
            }

            $this->cloneFlexField($connection, $table, $flexFieldName, $newUid, $positions, $copyArray, $copyXml, $dataHandler);
        }
    }

    /**
     * The FlexForm columns of a table that translations share with the
     * default-language record.
     *
     * @param list<string> $flexFieldNames
     *
     * @return list<string>
     */
    private function translationSharedFlexFields(string $table, array $flexFieldNames): array
    {
        $shared = [];

        foreach ($flexFieldNames as $flexFieldName) {
            if ($this->translationSharedSecretResolver->isSharedColumn($table, $flexFieldName)) {
                $shared[] = $flexFieldName;
            }
        }

        return $shared;
    }

    /**
     * Read the given records, indexed by uid.
     *
     * Whole rows, not just the FlexForm columns: resolving a FlexForm data
     * structure needs the record-type columns that select it.
     *
     * @param list<int> $uids
     *
     * @return array<int, array<string, mixed>>
     */
    private function readRows(string $table, array $uids): array
    {
        $queryBuilder = $this->connectionPool->getQueryBuilderForTable($table);
        $queryBuilder->getRestrictions()->removeAll();

        $rows = $queryBuilder
            ->select('*')
            ->from($table)
            ->where(
                $queryBuilder->expr()->in(
                    'uid',
                    $queryBuilder->createNamedParameter($uids, Connection::PARAM_INT_ARRAY),
                ),
            )
            ->executeQuery()
            ->fetchAllAssociative();

        $indexed = [];
        foreach ($rows as $row) {
            /** @var mixed $uid */
            $uid = $row['uid'] ?? null;
            if (!is_numeric($uid)) {
                continue;
            }

            $indexed[(int) $uid] = $row;
        }

        return $indexed;
    }

    /**
     * Clone one FlexForm column, including its final serialized link.
     *
     * A failed link can have persisted before throwing. Compensation therefore
     * clears every recognized position with an unconditional write, rather than
     * comparing with the stale copy XML. Clearing and clone cleanup remain
     * best-effort; the editor notice distinguishes cleared and uncertain state.
     *
     * @param list<array{path: list<string>, identifier: string}> $positions
     * @param array<array-key, mixed>                             $copyArray
     */
    private function cloneFlexField(
        Connection $connection,
        string $table,
        string $flexFieldName,
        int $newUid,
        array $positions,
        array $copyArray,
        string $copyXml,
        DataHandler $dataHandler,
    ): void {
        /** @var list<string> $clonedIdentifiers */
        $clonedIdentifiers = [];
        $sourceIdentifier  = $positions[0]['identifier'];

        try {
            foreach ($positions as $position) {
                // A clone for an item the copy does not have would be a secret
                // no record names.
                if (!$this->hasPath($copyArray, $position['path'])) {
                    continue;
                }

                $sourceIdentifier = $position['identifier'];
                $currentValue     = $this->valueAtPath($copyArray, $position['path']);
                if ($currentValue !== '' && $currentValue !== $sourceIdentifier) {
                    continue;
                }

                $secretValue = null;

                try {
                    $secretValue = $this->vaultService->retrieve($sourceIdentifier);
                    if ($secretValue === null) {
                        throw SecretNotFoundException::forIdentifier(
                            $sourceIdentifier,
                        );
                    }

                    $newIdentifier = IdentifierValidator::generateUuid();
                    $options       = [
                        'metadata' => $this->recordLinkFactory->forFlexField(
                            SecretRecordLink::SOURCE_FLEXFORM_RECORD_COPY,
                            $table,
                            $flexFieldName,
                            $newUid,
                            ['copied_from' => $sourceIdentifier],
                        ),
                    ];
                    $this->failureReporter->runChange(fn () => $this->vaultService->store($newIdentifier, $secretValue, $options), $dataHandler, $table, $newUid, $flexFieldName);
                    $clonedIdentifiers[] = $newIdentifier;
                    $this->setValueAtPath(
                        $copyArray,
                        $position['path'],
                        $newIdentifier,
                    );
                } finally {
                    if ($secretValue !== null && $secretValue !== '') {
                        sodium_memzero($secretValue);
                    }
                }
            }

            /** @phpstan-ignore method.internal */
            $newXml = $this->flexFormTools->flexArray2Xml($copyArray);
            if ($newXml !== $copyXml) {
                $connection->update(
                    $table,
                    [$flexFieldName => $newXml],
                    ['uid' => $newUid],
                );
            }
        } catch (Throwable $error) {
            $this->abandonFlexClones(
                $clonedIdentifiers,
                $table,
                $flexFieldName,
                $newUid,
                $dataHandler,
            );
            foreach ($positions as $positionToClear) {
                $this->setValueAtPath($copyArray, $positionToClear['path'], '');
            }

            $blanked = false;

            try {
                /** @phpstan-ignore method.internal */
                $clearedXml = $this->flexFormTools->flexArray2Xml($copyArray);
                $connection->update(
                    $table,
                    [$flexFieldName => $clearedXml],
                    ['uid' => $newUid],
                );
                $blanked = true;
            } catch (Throwable $clearingError) {
                $this->failureReporter->report(
                    $clearingError,
                    [
                        'table'     => $table,
                        'flexField' => $flexFieldName,
                        'uid'       => $newUid,
                        'operation' => 'flexform_copy_clear',
                    ],
                );
            }

            $this->reportFlexCopyFailure(
                $error,
                $table,
                $flexFieldName,
                $newUid,
                $sourceIdentifier,
                $dataHandler,
                $blanked,
            );
        }
    }

    /**
     * Attempt deletion of the clones stored before a duplication failed.
     *
     * A failed clearing write can retain links even to already-deleted clones.
     * No whole-record rollback or always-unreferenced orphan is guaranteed.
     *
     * @param list<string> $clonedIdentifiers
     */
    private function abandonFlexClones(
        array $clonedIdentifiers,
        string $table,
        string $flexFieldName,
        int $newUid,
        DataHandler $dataHandler,
    ): void {
        foreach ($clonedIdentifiers as $clonedIdentifier) {
            try {
                $this->failureReporter->runChange(fn () => $this->vaultService->delete($clonedIdentifier, 'Record copy rolled back'), $dataHandler, $table, $newUid, $flexFieldName);
            } catch (Throwable $compensationError) {
                // Clearing has not completed yet. Its outcome determines
                // whether a surviving clone is unreferenced; report the
                // compensation failure and keep attempting cleanup.
                $this->failureReporter->report(
                    $compensationError,
                    [
                        'table'      => $table,
                        'flexField'  => $flexFieldName,
                        'uid'        => $newUid,
                        'identifier' => $clonedIdentifier,
                        'operation'  => 'flexform_copy_rollback',
                    ],
                );
            }
        }
    }

    /**
     * Tell the editor whether the failed copy column was cleared.
     */
    private function reportFlexCopyFailure(
        Throwable $error,
        string $table,
        string $flexFieldName,
        int $newUid,
        string $sourceIdentifier,
        DataHandler $dataHandler,
        bool $blanked,
    ): void {
        $userMessage = $this->failureReporter->report(
            $error,
            [
                'table'      => $table,
                'flexField'  => $flexFieldName,
                'uid'        => $newUid,
                'identifier' => $sourceIdentifier,
                'operation'  => 'flexform_copy',
            ],
        );

        /** @phpstan-ignore method.internal */
        $dataHandler->log(
            $table,
            $newUid,
            1,
            null,
            2,
            'Vault error during copy for FlexForm field "' . $flexFieldName . '": ' . $userMessage . ($blanked ? ' The copy failed; the vault positions of this FlexForm column were cleared and must be filled in again.' : ' Clearing the vault positions of this FlexForm column FAILED; the duplicate may still reference source or abandoned cloned secrets and needs manual review.'),
        );
    }

    /**
     * Tell the editor that a FlexForm column of a duplicate kept whatever
     * vault references core copied into it.
     *
     * Without its data structure the copy path cannot tell a vault position
     * from an ordinary element holding a UUID. Cloning or clearing every
     * identifier-shaped value would rewrite ordinary content, so nothing is
     * changed; the duplicate may still reference the source record's secrets.
     */
    private function reportUnlocatedCopyPositions(
        string $table,
        string $flexFieldName,
        int $newUid,
        DataHandler $dataHandler,
    ): void {
        $userMessage = $this->failureReporter->report(
            new RuntimeException(
                sprintf(
                    'The FlexForm data structure of %s.%s could not be resolved, so its vault secret positions cannot be located.',
                    $table,
                    $flexFieldName,
                ),
                1792483203,
            ),
            [
                'table'     => $table,
                'flexField' => $flexFieldName,
                'uid'       => $newUid,
                'operation' => 'flexform_copy',
            ],
        );

        /** @phpstan-ignore method.internal */
        $dataHandler->log(
            $table,
            $newUid,
            1,
            null,
            2,
            'Vault error during copy for FlexForm field "' . $flexFieldName . '": ' . $userMessage . ' Its vault positions could not be located, so no secret was cloned; the duplicate may still reference secrets of the source record and needs manual review.',
        );
    }

    /**
     * Every position of a parsed FlexForm value that its data structure
     * configures with renderType `vaultSecret` and that holds the identifier
     * of an existing secret, as the path of array keys leading to it.
     *
     * @param array<string, mixed> $flexData
     * @param array<string, mixed> $dataStructure
     *
     * @return list<array{path: list<string>, identifier: string}>
     */
    private function collectVaultSecretPositions(array $flexData, array $dataStructure): array
    {
        /** @var list<array{path: list<string>, identifier: string}> $positions */
        $positions = [];

        $this->walkVaultSecretElements(
            $flexData,
            $dataStructure,
            function (array &$fieldData, string $sheetName, string $fieldPath, array $keyPath) use (&$positions): void {
                $value = $fieldData['vDEF'] ?? null;
                if (!is_string($value) || !IdentifierValidator::looksLikeVaultIdentifier($value)) {
                    return;
                }

                if (!$this->vaultService->exists($value)) {
                    return;
                }

                $positions[] = ['path' => [...$keyPath, 'vDEF'], 'identifier' => $value];
            },
        );

        return $positions;
    }

    /**
     * The string value a path points at, or an empty string when the path does
     * not lead to one.
     *
     * @param array<array-key, mixed> $node
     * @param list<string>            $path
     */
    private function valueAtPath(array $node, array $path): string
    {
        $current = $node;

        foreach ($path as $key) {
            if (!is_array($current) || !array_key_exists($key, $current)) {
                return '';
            }

            $current = $current[$key];
        }

        return is_string($current) ? $current : '';
    }

    /**
     * Does the path lead to a node, whatever it holds?
     *
     * @param array<array-key, mixed> $node
     * @param list<string>            $path
     */
    private function hasPath(array $node, array $path): bool
    {
        $current = $node;

        foreach ($path as $key) {
            if (!is_array($current) || !array_key_exists($key, $current)) {
                return false;
            }

            $current = $current[$key];
        }

        return true;
    }

    /**
     * Write a string value at a path, leaving the rest of the structure alone.
     * A path that does not exist is left unwritten, unless $createMissing asks
     * for its nodes.
     *
     * @param array<array-key, mixed> $node
     * @param list<string>            $path
     */
    private function setValueAtPath(array &$node, array $path, string $value, bool $createMissing = false): void
    {
        $current = &$node;

        foreach ($path as $key) {
            if (!is_array($current)) {
                return;
            }

            if (!array_key_exists($key, $current)) {
                if (!$createMissing) {
                    return;
                }

                $current[$key] = [];
            }

            $current = &$current[$key];
        }

        $current = $value;
    }

    /**
     * Process FlexForm data array to find vault fields.
     * Handles both flat FlexForm fields and section container elements.
     *
     * @param array<string, mixed> $data
     * @param array<string, mixed> $flexFieldConfig
     * @param array<string, mixed> $recordRow
     *
     * @return bool True when the stored XML could not be read and the column must stay out of the write
     */
    private function processFlexFormData(
        array &$data,
        string $table,
        string|int $id,
        string $flexFieldName,
        array $flexFieldConfig,
        TcaSchema $schema,
        array $recordRow,
        ?DataHandler $dataHandler = null,
    ): bool {
        // The XML the record itself stores, read once and only when a position
        // submits an identifier to compare with it. `$unreadable` records that
        // the read failed.
        $stored     = false;
        $unreadable = false;
        $storedAt   = function (array $path) use (&$stored, &$unreadable, $table, $id, $flexFieldName, $dataHandler): ?string {
            $stored = $stored === false ? $this->storedFlexArray($table, $id, $flexFieldName, $dataHandler) : $stored;
            if ($stored === null) {
                $unreadable = true;

                return null;
            }

            return $this->valueAtPath($stored, array_map(strval(...), $path));
        };
        // The XML the live record stores, read once and only in a workspace,
        // where a position that holds a secret there cannot be changed. Null
        // when it cannot be read.
        $live   = false;
        $liveAt = function (array $path) use (&$live, $table, $id, $flexFieldName): ?string {
            $live = $live === false ? $this->liveFlexArray($table, $id, $flexFieldName) : $live;

            return $live === null ? null : $this->valueAtPath($live, array_map(strval(...), $path));
        };
        $pendingBefore = $dataHandler instanceof DataHandler ? count($this->pendingFlexSecrets[$dataHandler][$table][$id] ?? []) : 0;

        $dataStructure = $this->getFlexFormDataStructure(
            $flexFieldConfig,
            $table,
            $flexFieldName,
            $recordRow,
            $schema,
        );
        if ($dataStructure === null) {
            $this->discardUnprocessedVaultPlaintext($data, $table, $id, $flexFieldName, $storedAt);

            return $unreadable;
        }

        if (!is_array($data['data'] ?? null)) {
            return false;
        }

        $this->walkVaultSecretElements(
            $data,
            $dataStructure,
            function (array &$fieldData, string $sheetName, string $fieldPath, array $keyPath) use ($table, $id, $flexFieldName, $recordRow, $dataHandler, $storedAt, $liveAt): void {
                $this->processVaultSecretValue(
                    $fieldData,
                    $table,
                    $id,
                    $flexFieldName,
                    $sheetName,
                    $fieldPath,
                    static fn (): ?string => $storedAt([...$keyPath, 'vDEF']),
                    $dataHandler,
                    static fn (): ?string => $liveAt([...$keyPath, 'vDEF']),
                    $recordRow,
                    fn (int $uid): string => $this->valueAtPath($this->storedFlexArray($table, $uid, $flexFieldName, $dataHandler) ?? [], array_map(strval(...), [...$keyPath, 'vDEF'])),
                );
            },
        );

        $this->discardUnprocessedVaultPlaintext($data, $table, $id, $flexFieldName, $storedAt);

        if ($unreadable && $dataHandler instanceof DataHandler && isset($this->pendingFlexSecrets[$dataHandler][$table][$id])) {
            // Secrets queued by this pass would be stored with identifiers the
            // XML never receives.
            $pending = $this->pendingFlexSecrets[$dataHandler];
            array_splice($pending[$table][$id], $pendingBefore);
            $this->pendingFlexSecrets[$dataHandler] = $pending;
        }

        return $unreadable;
    }

    /**
     * Visit every element of a FlexForm value that its data structure
     * configures with renderType `vaultSecret`, flat fields and section
     * container fields alike.
     *
     * The single matcher for "this position holds a vault secret": the write
     * path converts the visited values, the delete path collects them, and the
     * copy path collects their positions. The fourth visitor argument is the
     * path of array keys from `$data` to the visited element, which tells two
     * items of one section apart where `$fieldPath` names only the element.
     *
     * @param array<string, mixed>                                                                                         $data
     * @param array<string, mixed>                                                                                         $dataStructure
     * @param callable(array<mixed, mixed> &$fieldData, string $sheetName, string $fieldPath, list<string> $keyPath): void $visitor
     */
    private function walkVaultSecretElements(array &$data, array $dataStructure, callable $visitor): void
    {
        if (!is_array($data['data'] ?? null)) {
            return;
        }

        foreach ($data['data'] as $sheetName => &$sheetData) {
            if (!is_array($sheetData)) {
                continue;
            }

            /** @var array<string, mixed> $sheets */
            $sheets = $dataStructure['sheets'] ?? [];
            /** @var array{ROOT?: array{el?: array<string, mixed>}} $sheetConfig */
            $sheetConfig = is_array($sheets[$sheetName] ?? null) ? $sheets[$sheetName] : [];

            if (!is_array($sheetData['lDEF'] ?? null)) {
                continue;
            }

            $this->walkSheetFields($sheetData['lDEF'], $sheetConfig, (string) $sheetName, $visitor);
        }

        unset($sheetData);
    }

    /**
     * The per-sheet half of walkVaultSecretElements(): visit the vaultSecret
     * fields of one sheet's `lDEF` block, flat or inside a section container.
     * `$fields` is passed by reference so the visitor's changes reach `$data`.
     *
     * @param array<mixed, mixed>                                                                                          $fields
     * @param array{ROOT?: array{el?: array<string, mixed>}}                                                               $sheetConfig
     * @param callable(array<mixed, mixed> &$fieldData, string $sheetName, string $fieldPath, list<string> $keyPath): void $visitor
     */
    private function walkSheetFields(array &$fields, array $sheetConfig, string $sheetName, callable $visitor): void
    {
        foreach ($fields as $fieldPath => &$fieldData) {
            if (!is_array($fieldData)) {
                continue;
            }

            $fieldPathStr  = (string) $fieldPath;
            $elementConfig = $this->getFlexFormElementConfig($sheetConfig, $fieldPathStr);

            $configArray = $elementConfig['config'] ?? [];
            $renderType  = is_array($configArray) ? ($configArray['renderType'] ?? '') : '';
            $keyPath     = ['data', $sheetName, 'lDEF', $fieldPathStr];
            if (is_string($renderType) && $renderType === 'vaultSecret') {
                $visitor($fieldData, $sheetName, $fieldPathStr, $keyPath);

                continue;
            }

            // Check for section container with repeating elements
            $this->processSectionContainerFields(
                $fieldData,
                $sheetConfig,
                $sheetName,
                $fieldPathStr,
                $keyPath,
                $visitor,
            );
        }

        unset($fieldData);
    }

    /**
     * Process a single vault secret value from FlexForm data.
     *
     * @param array<mixed, mixed>  $fieldData
     * @param Closure(): ?string   $storedIdentifier the identifier the record stores at this position, null when unreadable
     * @param Closure(): ?string   $liveIdentifier   the identifier the live record stores at this position, empty when it has none, null when unreadable
     * @param array<string, mixed> $recordRow        the record with the submitted values
     * @param Closure(int): string $identifierOf     the identifier another record stores at this position
     */
    private function processVaultSecretValue(
        array &$fieldData,
        string $table,
        string|int $id,
        string $flexFieldName,
        string $sheetName,
        string $fieldPath,
        Closure $storedIdentifier,
        ?DataHandler $dataHandler = null,
        ?Closure $liveIdentifier = null,
        array $recordRow = [],
        ?Closure $identifierOf = null,
    ): void {
        $value = $fieldData['vDEF'] ?? '';

        // The nested pass of a record duplication: the value is the SOURCE
        // record's stored identifier, which only looks like a typed secret.
        // Clear it here and let processCmdmap_postProcess() clone the source
        // secret into the same position of the copied XML.
        if ($this->inDuplicationPass && !is_array($value)) {
            $fieldData['vDEF'] = '';

            return;
        }

        if (is_array($value)) {
            $rawSecretValue     = $value['value'] ?? $value[0] ?? '';
            $rawIdentifier      = $value['_vault_identifier'] ?? '';
            $rawChecksum        = $value['_vault_checksum'] ?? '';
            $secretValue        = is_string($rawSecretValue) || is_int($rawSecretValue) ? (string) $rawSecretValue : '';
            $existingIdentifier = is_string($rawIdentifier) ? $rawIdentifier : '';
            $originalChecksum   = is_string($rawChecksum) ? $rawChecksum : '';
        } else {
            $secretValue        = is_string($value) || is_int($value) ? (string) $value : '';
            $existingIdentifier = '';
            $originalChecksum   = '';
        }

        // A rotate, an untouched save and a clear name an identifier the form
        // carried. Only the identifier this position stores in the record's
        // own XML counts: a foreign one would rotate or delete another
        // record's secret, or be written into this record's XML.
        $updatesExisting = $existingIdentifier !== '' && ($secretValue === '' || $originalChecksum !== '');
        if ($updatesExisting) {
            $stored = $storedIdentifier();
            if ($stored !== $existingIdentifier) {
                $fieldData['vDEF'] = $stored ?? '';
                if ($dataHandler instanceof DataHandler) {
                    /** @phpstan-ignore method.internal */
                    $dataHandler->log(
                        $table,
                        RecordId::uidOf($id),
                        2,
                        null,
                        1,
                        'Vault field "' . $fieldPath . '" of "' . $flexFieldName . '" was not saved: the identifier submitted does not belong to this record. Nothing was changed.',
                    );
                }

                return;
            }
        }

        // A secret that the record shares with one that does not take the
        // change over, such as a former translation or the parent of a
        // translation with a state of its own, is neither rotated nor deleted
        // from here.
        $changesExisting = $updatesExisting && ($secretValue !== '' || $originalChecksum === '');

        try {
            // Also a clear with a new value, which names the secret it replaces.
            if ($dataHandler instanceof DataHandler && $existingIdentifier !== '' && ($secretValue !== '' || $originalChecksum === '')
                && $this->sharedSecretDecision->isHandedOnWithoutRight($table, $flexFieldName, RecordId::uidOf($id), $recordRow, $dataHandler)
            ) {
                $fieldData['vDEF'] = $storedIdentifier() ?? '';
                /** @phpstan-ignore method.internal */
                $dataHandler->log($table, RecordId::uidOf($id), 2, null, 1, sprintf(SharedSecretDecision::LEFT_OUT, $fieldPath));

                return;
            }

            $sharesSecret = $changesExisting && $dataHandler instanceof DataHandler
                && $this->sharedSecretDecision->reachesAnotherRecord($table, $flexFieldName, $existingIdentifier, RecordId::uidOf($id), $recordRow, $dataHandler, $secretValue === '', true);
            $followed = $sharesSecret && $secretValue !== '' ? $this->sharedSecretDecision->followedChange($table, $flexFieldName, RecordId::uidOf($id), $recordRow, $dataHandler) : 0;
            $taken    = $followed > 0 && $identifierOf instanceof Closure ? $identifierOf($followed) : '';
        } catch (Throwable $e) {
            // The submitted identifier is not compared with the stored one for a
            // clear with a new value.
            $fieldData['vDEF'] = $storedIdentifier() ?? '';
            if ($dataHandler instanceof DataHandler) {
                $userMessage = $this->failureReporter->report($e, ['table' => $table, 'flexField' => $flexFieldName, 'fieldPath' => $fieldPath, 'uid' => RecordId::uidOf($id), 'identifier' => $existingIdentifier, 'operation' => 'flexform_shared_lookup']);
                /** @phpstan-ignore method.internal */
                $dataHandler->log($table, RecordId::uidOf($id), 2, null, 1, 'Vault field "' . $fieldPath . '" of "' . $flexFieldName . '" was not saved and its secret was left unchanged. ' . $userMessage);
            }

            return;
        }

        // A new plaintext value was entered: store it as a new secret or rotate
        // the existing one. See PendingSecretExtractor::extract() for the full
        // empty-value rationale — this mirrors it for FlexForm-embedded fields.
        if ($secretValue !== '') {
            $isNewSecret        = $existingIdentifier === '' || $originalChecksum === '' || $sharesSecret;
            $replacedIdentifier = '';
            if ($isNewSecret) {
                // A first secret names no identifier to compare, but the column
                // is written back onto the stored XML: read it, so an unreadable
                // one leaves the column and the vault unchanged. A new record
                // has none and reads as empty. A retype names the secret it
                // replaces, which counts only when this position stores it.
                $replacedIdentifier = $storedIdentifier() === $existingIdentifier ? $existingIdentifier : '';
            }

            // In a workspace the write goes to a version, and publishing never
            // changes a live secret: a secret the live record holds can only
            // be changed in the live workspace (#604). A new secret, where the
            // live record has none, is stored for the version.
            if ($this->refusesWorkspaceChange($fieldData, $table, $id, $flexFieldName, $fieldPath, $existingIdentifier, $storedIdentifier, $liveIdentifier, $dataHandler)) {
                return;
            }

            // The record it follows got a secret of its own: the two share it.
            if ($dataHandler instanceof DataHandler && $taken !== '' && $taken !== $existingIdentifier) {
                $this->replacedSecretCleanup->collect($dataHandler, $table, RecordId::uidOf($id), $flexFieldName, $existingIdentifier, true);
                $fieldData['vDEF'] = $taken;

                return;
            }

            $vaultIdentifier = $isNewSecret ? IdentifierValidator::generateUuid() : $existingIdentifier;

            $this->queueSecret($dataHandler, $table, $id, $isNewSecret
                ? FlexFormPendingSecret::createNew(
                    $flexFieldName,
                    $sheetName,
                    $fieldPath,
                    $secretValue,
                    $vaultIdentifier,
                    $replacedIdentifier,
                )
                : FlexFormPendingSecret::createUpdate(
                    $flexFieldName,
                    $sheetName,
                    $fieldPath,
                    $secretValue,
                    $vaultIdentifier,
                    $originalChecksum,
                ));

            $fieldData['vDEF'] = $vaultIdentifier;

            return;
        }

        // Empty value with the checksum still present: the field was left
        // untouched (the plaintext is never rendered into the form), so keep the
        // stored secret and collapse the submitted array back to its identifier
        // (issue #223 — a plain re-save must not wipe the key).
        if ($originalChecksum !== '') {
            $fieldData['vDEF'] = $existingIdentifier;

            return;
        }

        // Empty value and no checksum: the clear control blanked the checksum. An
        // identifier still present means the user explicitly cleared the field,
        // so delete the stored secret.
        if ($existingIdentifier !== '') {
            if ($this->refusesWorkspaceChange($fieldData, $table, $id, $flexFieldName, $fieldPath, $existingIdentifier, $storedIdentifier, $liveIdentifier, $dataHandler)) {
                return;
            }

            $this->queueSecret($dataHandler, $table, $id, new FlexFormPendingSecret(
                $flexFieldName,
                $sheetName,
                $fieldPath,
                '',
                $sharesSecret ? '' : $existingIdentifier,
                '',
                false,
                $sharesSecret ? $existingIdentifier : '',
            ));

            $fieldData['vDEF'] = '';
        }
    }

    /**
     * Queue a secret for processDatamap_afterDatabaseOperations() of the same
     * DataHandler. Core always passes one. A direct call without it queues
     * nothing: no run would ever store the secret, and its plaintext would stay
     * in this hook.
     */
    private function queueSecret(?DataHandler $dataHandler, string $table, string|int $id, FlexFormPendingSecret $secret): void
    {
        if (!$dataHandler instanceof DataHandler) {
            return;
        }

        $this->pendingFlexSecrets[$dataHandler] ??= [];
        $this->pendingFlexSecrets[$dataHandler][$table][$id][] = $secret;
    }

    /**
     * Process section container fields to find vault secret fields in repeating elements.
     *
     * @param array<mixed, mixed>                                                                                          $fieldData
     * @param array<mixed, mixed>                                                                                          $sheetConfig
     * @param list<string>                                                                                                 $keyPath     Array keys from the FlexForm value to `$fieldData`
     * @param callable(array<mixed, mixed> &$fieldData, string $sheetName, string $fieldPath, list<string> $keyPath): void $visitor
     */
    private function processSectionContainerFields(
        array &$fieldData,
        array $sheetConfig,
        string $sheetName,
        string $fieldPath,
        array $keyPath,
        callable $visitor,
    ): void {
        if (!isset($fieldData['el']) || !is_array($fieldData['el'])) {
            return;
        }

        foreach ($fieldData['el'] as $sectionIndex => &$sectionItem) {
            if (!is_array($sectionItem)) {
                continue;
            }

            foreach ($sectionItem as $containerType => &$containerData) {
                if (!is_array($containerData)) {
                    continue;
                }

                if (!isset($containerData['el'])) {
                    continue;
                }

                if (!is_array($containerData['el'])) {
                    continue;
                }

                foreach ($containerData['el'] as $innerFieldName => &$innerFieldData) {
                    if (!is_array($innerFieldData)) {
                        continue;
                    }

                    $elementConfig    = $this->getSectionElementConfig($sheetConfig, $fieldPath, (string) $containerType, (string) $innerFieldName);
                    $innerConfigArray = $elementConfig['config'] ?? [];
                    $renderType       = is_array($innerConfigArray) ? ($innerConfigArray['renderType'] ?? '') : '';
                    if (!is_string($renderType)) {
                        continue;
                    }

                    if ($renderType !== 'vaultSecret') {
                        continue;
                    }

                    $visitor(
                        $innerFieldData,
                        $sheetName,
                        $fieldPath . '/' . $innerFieldName,
                        [...$keyPath, 'el', (string) $sectionIndex, (string) $containerType, 'el', (string) $innerFieldName],
                    );
                }

                unset($innerFieldData);
            }

            unset($containerData);
        }

        unset($sectionItem);
    }

    /**
     * Is this write, made in a workspace, a change of a secret the live record
     * holds at this position? That is the case when the identifier the write
     * submits, or the one the version stores there, is the live identifier.
     * Then the position keeps what the record stores, and the refusal is
     * logged as an error on the DataHandler, which the editor sees: an
     * existing secret can only be changed in the live workspace. A secret
     * only the version holds stays changeable, also when the live record got
     * another one meanwhile. A live record that cannot be read refuses the
     * write too.
     *
     * @param array<mixed, mixed> $fieldData
     * @param Closure(): ?string  $storedIdentifier
     * @param Closure(): ?string  $liveIdentifier
     */
    private function refusesWorkspaceChange(
        array &$fieldData,
        string $table,
        string|int $id,
        string $flexFieldName,
        string $fieldPath,
        string $submittedIdentifier,
        Closure $storedIdentifier,
        ?Closure $liveIdentifier,
        ?DataHandler $dataHandler,
    ): bool {
        if (!$dataHandler instanceof DataHandler || !$liveIdentifier instanceof Closure || $this->workspaceVersionLookup->workspaceOfWrite($table, $dataHandler) <= 0) {
            return false;
        }

        $live = $liveIdentifier();
        if ($live === '' || ($live !== null && $submittedIdentifier !== $live && $storedIdentifier() !== $live)) {
            return false;
        }

        $fieldData['vDEF'] = $storedIdentifier() ?? '';
        /** @phpstan-ignore method.internal */
        $dataHandler->log(
            $table,
            RecordId::uidOf($id),
            2,
            null,
            1,
            'Vault field "' . $fieldPath . '" of "' . $flexFieldName . '" was not saved: an existing secret can only be changed in the live workspace.'
            . ' The other fields of the record are saved as usual.',
        );

        return true;
    }

    /**
     * The FlexForm value of the live record of a write, as an array: the row
     * itself when it is live, the record a version belongs to otherwise. An
     * empty array where there is none (a record that exists only in a
     * workspace, or a new one). Null when the stored value cannot be read.
     *
     * @return array<array-key, mixed>|null
     */
    private function liveFlexArray(string $table, string|int $id, string $flexFieldName): ?array
    {
        if (RecordId::uidOf($id) === 0) {
            return [];
        }

        try {
            $uid       = (int) $id;
            $workspace = $this->translationSharedSecretResolver->readColumn($table, $uid, 't3ver_wsid');
            if (is_numeric($workspace) && (int) $workspace > 0) {
                $liveUid = $this->translationSharedSecretResolver->readColumn($table, $uid, 't3ver_oid');
                if (!is_numeric($liveUid)) {
                    return null;
                }

                $uid = (int) $liveUid;
            }

            $xml   = $uid > 0 ? $this->translationSharedSecretResolver->readColumn($table, $uid, $flexFieldName) : null;
            $array = $xml !== null && $xml !== '' ? GeneralUtility::xml2arrayProcess($xml) : [];

            return is_array($array) ? $array : null;
        } catch (Throwable) {
            return null;
        }
    }

    /**
     * Keep the live FlexForm secrets on a publish (`version` command, action
     * `swap` or `publish`, called with the live uid and `swapWith` the
     * version uid), as {@see DataHandlerHook} does for plain fields. Where
     * the live record holds a secret at a position and its version something
     * else, the version's position is set to the live identifier before core
     * copies the version onto the live row. A secret the version held there
     * is deleted by {@see settleFlexSecretsOfPublishedVersions()}. A version
     * secret at a position where the live record holds none is published as
     * it is: its record link names the live uid already. A live position the
     * version no longer has, or a version with another data structure, is not
     * written back.
     *
     * A failure is logged as an error on the DataHandler. It cannot stop the
     * publish: EXT:workspaces publishes in its own processCmdmap() hook.
     */
    private function keepLiveFlexSecretsOnPublish(string $table, string|int $id, mixed $value, DataHandler $dataHandler): void
    {
        $versionUid = RecordId::uidOfCommandValue(is_array($value) ? ($value['swapWith'] ?? null) : null);
        if (!is_array($value)
            || !in_array($value['action'] ?? null, ['swap', 'publish'], true)
            || $versionUid <= 0
            || RecordId::isNew($id)
            || $versionUid === (int) $id
            || !$this->tcaSchemaFactory->has($table)
            || !$this->workspaceVersionLookup->isWorkspaceAware($table)
        ) {
            return;
        }

        $schema         = $this->tcaSchemaFactory->get($table);
        $configurations = $this->getFlexFieldConfigurations($schema);
        if ($configurations === []) {
            return;
        }

        try {
            $rows    = $this->readRows($table, [(int) $id, $versionUid]);
            $live    = $rows[(int) $id] ?? null;
            $version = $rows[$versionUid] ?? null;
            $oid     = $version['t3ver_oid'] ?? null;
            if ($live === null || $version === null || !is_numeric($oid) || (int) $oid !== (int) $id) {
                return;
            }

            foreach ($configurations as $column => $configuration) {
                $this->keepLiveFlexColumn($table, $column, $configuration, $live, $version, $schema, $dataHandler);
            }
        } catch (Throwable $e) {
            $this->reportFlexWorkspaceFailure($dataHandler, $e, $table, (int) $id, '', '', 'flexform_publish_lookup');
        }
    }

    /**
     * @param array<string, mixed> $configuration
     * @param array<string, mixed> $live
     * @param array<string, mixed> $version
     */
    private function keepLiveFlexColumn(
        string $table,
        string $column,
        array $configuration,
        array $live,
        array $version,
        TcaSchema $schema,
        DataHandler $dataHandler,
    ): void {
        $liveXml   = $live[$column] ?? '';
        $storedXml = $version[$column] ?? '';
        if (!is_string($liveXml) || !is_string($storedXml)) {
            return;
        }

        $versionUid = is_numeric($version['uid'] ?? null) ? (int) $version['uid'] : 0;
        $versionXml = $this->preparedVersionRows->heldBy($table, $versionUid, $column, $storedXml);
        if ($liveXml === $versionXml || $this->extractVaultIdentifiersFromXml($liveXml) === []) {
            return;
        }

        $dataStructure = $this->getFlexFormDataStructure(['config' => $configuration], $table, $column, $live, $schema);
        $liveData      = GeneralUtility::xml2arrayProcess($liveXml);
        // A version that holds nothing in the column has no node to keep the
        // live identifier in: the position is created.
        $versionData = $versionXml === '' ? [] : GeneralUtility::xml2arrayProcess($versionXml);
        if ($dataStructure === null || !is_array($liveData) || !is_array($versionData)) {
            throw new VaultException(sprintf('The FlexForm values of %s.%s could not be compared with the live record.', $table, $column), 1792483203);
        }

        // The live positions are written into a version only where its XML has
        // them too, under the same data structure. A section item the editor
        // removed, or a record type that selects another structure, is the
        // editor's removal: the live identifier stays out of the version, and
        // the secret is left to the settle step, which deletes it when no row
        // holds it after the publish.
        $versionIsEmpty = $versionXml === '';
        $sameStructure  = $versionIsEmpty;
        if (!$versionIsEmpty) {
            $versionStructure = $this->getFlexFormDataStructure(['config' => $configuration], $table, $column, $version, $schema);
            if ($versionStructure === null) {
                throw new VaultException(sprintf('The FlexForm values of %s.%s could not be compared with the live record.', $table, $column), 1792483204);
            }

            $sameStructure = $versionStructure === $dataStructure;
        }

        /** @var array<string, mixed> $liveData */
        $displaced = [];
        $replaced  = [];
        $written   = false;
        foreach ($this->collectVaultSecretPositions($liveData, $dataStructure) as $position) {
            $current = $this->valueAtPath($versionData, $position['path']);
            if ($current === $position['identifier']) {
                continue;
            }

            if (!$versionIsEmpty && (!$sameStructure || !$this->hasPath($versionData, $position['path']))) {
                $displaced[] = $position['identifier'];

                continue;
            }

            $this->setValueAtPath($versionData, $position['path'], $position['identifier'], createMissing: $versionIsEmpty);
            if ($this->valueAtPath($versionData, $position['path']) !== $position['identifier']) {
                continue;
            }

            $written = true;
            if (IdentifierValidator::looksLikeVaultIdentifier($current)) {
                $displaced[] = $current;
                $replaced[]  = $current;
            }
        }

        // The version's XML is rewritten only when a position was written: the
        // round trip through the array may reformat it otherwise.
        /** @phpstan-ignore method.internal */
        $newXml = $written ? $this->flexFormTools->flexArray2Xml($versionData) : $versionXml;
        if ($newXml === $versionXml && $displaced === []) {
            return;
        }

        if ($newXml !== $versionXml
            && !$this->preparedVersionRows->write($dataHandler, $table, $versionUid, is_numeric($live['uid'] ?? null) ? (int) $live['uid'] : 0, is_numeric($version['t3ver_wsid'] ?? null) ? (int) $version['t3ver_wsid'] : 0, $column, $versionXml, $replaced, $newXml, $storedXml)
        ) {
            /** @phpstan-ignore method.internal */
            $dataHandler->log($table, $versionUid, 2, null, 1, 'FlexForm field "' . $column . '" of the version was changed while it was published. Check the secrets of this field in the live record.');

            return;
        }

        $this->keptLiveFlexSecrets[$dataHandler] ??= [];
        $this->keptLiveFlexSecrets[$dataHandler][$table][$versionUid][$column] = ['displaced' => $displaced, 'live' => is_numeric($live['uid'] ?? null) ? (int) $live['uid'] : 0];
    }

    /**
     * Settle the FlexForm secrets of the commands of this DataHandler: a
     * version core did not publish gets its XML back, the secrets a publish
     * displaced and those of discarded versions are deleted unless a row
     * still holds them.
     */
    private function settleFlexSecretsOfPublishedVersions(DataHandler $dataHandler): void
    {
        $kept      = $this->keptLiveFlexSecrets[$dataHandler] ?? [];
        $discarded = $this->discardedFlexSecrets[$dataHandler] ?? [];
        unset($this->keptLiveFlexSecrets[$dataHandler], $this->discardedFlexSecrets[$dataHandler]);

        foreach ($kept as $table => $versions) {
            foreach ($versions as $versionUid => $columns) {
                foreach ($columns as $column => $entry) {
                    try {
                        if ($this->workspaceVersionLookup->rowExists($table, $versionUid)) {
                            $this->preparedVersionRows->takeBack($table, $versionUid, $column);

                            continue;
                        }

                        $this->preparedVersionRows->forget($table, $versionUid, $column);
                    } catch (Throwable $e) {
                        $this->reportFlexWorkspaceFailure($dataHandler, $e, $table, $versionUid, $column, '', 'flexform_publish_settle');

                        continue;
                    }

                    foreach ($entry['displaced'] as $identifier) {
                        $this->deleteUnlessEmbedded($dataHandler, $table, $versionUid, [$entry['live'], $versionUid], $column, $identifier, 'Workspace version published over a live secret');
                    }
                }
            }
        }

        foreach ($discarded as $table => $versions) {
            foreach ($versions as $versionUid => $columns) {
                foreach ($columns as $column => $collected) {
                    foreach ($collected['identifiers'] as $identifier) {
                        $this->deleteUnlessEmbedded($dataHandler, $table, $versionUid, $collected['uids'], $column, $identifier, 'Workspace version discarded');
                    }
                }
            }
        }
    }

    /**
     * Delete the secret of a version that was published over a live secret or
     * discarded, unless a row of the table still holds it in the same column:
     * the live record shares it, or core refused to remove the version. A
     * lookup that fails keeps the secret.
     *
     * A second guard beside the foreign-identifier refusal at save (#672): the
     * secret is deleted only when its stored record link names this table, this
     * FlexForm column and one of $linkedUids, so an identifier that reached the
     * XML some other way never deletes another record's secret.
     *
     * @param list<int> $linkedUids the version uid, and the live uid a secret of a version is linked to
     */
    private function deleteUnlessEmbedded(DataHandler $dataHandler, string $table, int $versionUid, array $linkedUids, string $column, string $identifier, string $reason): void
    {
        try {
            if (!$this->isLinkedTo($identifier, $table, $column, $linkedUids)) {
                /** @phpstan-ignore method.internal */
                $dataHandler->log($table, $versionUid, 2, null, 4, 'The secret of FlexForm field "' . $column . '" was kept: its record link names another record or field.');

                return;
            }

            if ($this->translationSharedSecretResolver->isIdentifierEmbeddedInAnyRow($table, $column, $identifier)) {
                return;
            }

            $this->failureReporter->runChange(fn () => $this->vaultService->delete($identifier, $reason), $dataHandler, $table, $versionUid, $column);
        } catch (SecretNotFoundException) {
            return;
        } catch (Throwable $e) {
            $this->reportFlexWorkspaceFailure($dataHandler, $e, $table, $versionUid, $column, $identifier, 'flexform_workspace_delete');
        }
    }

    /**
     * @param list<int> $linkedUids
     */
    private function isLinkedTo(string $identifier, string $table, string $column, array $linkedUids): bool
    {
        $link = $this->vaultService->getMetadata($identifier)->metadata;
        $uid  = $link['uid'] ?? null;

        return ($link['source'] ?? null) === SecretRecordLink::SOURCE_FLEXFORM_FIELD
            && ($link['table'] ?? null) === $table
            && ($link['flexField'] ?? null) === $column
            && is_numeric($uid)
            && in_array((int) $uid, $linkedUids, true);
    }

    private function reportFlexWorkspaceFailure(DataHandler $dataHandler, Throwable $e, string $table, int $uid, string $column, string $identifier, string $operation): void
    {
        $userMessage = $this->failureReporter->report($e, [
            'table'      => $table,
            'flexField'  => $column,
            'uid'        => $uid,
            'identifier' => $identifier,
            'operation'  => $operation,
        ]);

        /** @phpstan-ignore method.internal */
        $dataHandler->log($table, $uid, 2, null, 1, 'Vault error for a workspace FlexForm secret: ' . $userMessage);
    }

    /**
     * Store a FlexForm vault secret.
     */
    private function storeFlexFormSecret(
        FlexFormPendingSecret $pending,
        string $table,
        int $uid,
        DataHandler $dataHandler,
    ): void {
        try {
            if ($pending->value === '') {
                // The identifier — not the checksum, which the clear control
                // blanks — is the reliable "a secret existed" signal (issue #223).
                if ($pending->identifier !== '') {
                    try {
                        $this->failureReporter->runChange(fn () => $this->vaultService->delete($pending->identifier, 'FlexForm field cleared'), $dataHandler, $table, $uid, $pending->flexField);
                    } catch (SecretNotFoundException) {
                        // A translation shares the default record's secret and core
                        // pushes the same clear to it after the default record deleted it.
                    }

                    $this->collectClear($dataHandler, $table, $pending->flexField, $pending->identifier, $uid);
                    $this->liveClears[$dataHandler] ??= [];
                    $this->liveClears[$dataHandler][] = ['table' => $table, 'uid' => $uid, 'column' => $pending->flexField, 'identifier' => $pending->identifier, 'isShared' => false];
                } elseif ($pending->replacedIdentifier !== '') {
                    $this->replacedSecretCleanup->collect($dataHandler, $table, $uid, $pending->flexField, $pending->replacedIdentifier, true);
                    $this->liveClears[$dataHandler] ??= [];
                    $this->liveClears[$dataHandler][] = ['table' => $table, 'uid' => $uid, 'column' => $pending->flexField, 'identifier' => $pending->replacedIdentifier, 'isShared' => true];
                }
            } elseif ($pending->isNew) {
                $options = [
                    'metadata' => $this->recordLinkFactory->forFlexField(
                        SecretRecordLink::SOURCE_FLEXFORM_FIELD,
                        $table,
                        $pending->flexField,
                        $uid,
                        ['sheet' => $pending->sheet, 'fieldPath' => $pending->fieldPath],
                    ),
                ];
                $this->failureReporter->runChange(fn () => $this->vaultService->store($pending->identifier, $pending->value, $options), $dataHandler, $table, $uid, $pending->flexField);
                if ($pending->replacedIdentifier !== '') {
                    $this->replacedSecretCleanup->collect($dataHandler, $table, $uid, $pending->flexField, $pending->replacedIdentifier, true);
                }
            } else {
                $this->failureReporter->runChange(fn () => $this->vaultService->rotate($pending->identifier, $pending->value, 'FlexForm field updated'), $dataHandler, $table, $uid, $pending->flexField);
            }
        } catch (Throwable $e) {
            if ($pending->isNew) {
                $this->takeBackNewIdentifier($table, $uid, $pending);
            }

            // One report for both channels: the flash message AND the
            // DataHandler log detail are replayed to the editor, so both must
            // carry the same correlation reference and neither the cause.
            $userMessage = $this->failureReporter->report($e, [
                'table'      => $table,
                'flexField'  => $pending->flexField,
                'fieldPath'  => $pending->fieldPath,
                'uid'        => $uid,
                'identifier' => $pending->identifier,
                'operation'  => 'flexform_field',
            ]);

            /** @phpstan-ignore method.internal */
            $dataHandler->log(
                $table,
                $uid,
                2,
                null,
                1,
                'Vault error for FlexForm field "' . $pending->fieldPath . '": ' . $userMessage,
            );

            $this->addFlashMessage(
                sprintf(
                    'Vault storage failed for FlexForm field "%s" on %s:%d: %s',
                    $pending->fieldPath,
                    $table,
                    $uid,
                    $userMessage,
                ),
                'Vault Error',
                ContextualFeedbackSeverity::ERROR,
            );
        }
    }

    /**
     * A new secret was not stored: its element names again what it held before.
     * Only the XML that was read is replaced, so a later write stays.
     */
    private function takeBackNewIdentifier(string $table, int $uid, FlexFormPendingSecret $pending): void
    {
        try {
            $xml = $this->translationSharedSecretResolver->readColumn($table, $uid, $pending->flexField) ?? '';
            $this->connectionPool->getConnectionForTable($table)->update(
                $table,
                [$pending->flexField => TranslationSharedSecretResolver::replaceEmbeddedIdentifier($xml, $pending->identifier, $pending->replacedIdentifier)],
                ['uid' => $uid, $pending->flexField => $xml],
            );
        } catch (Throwable) {
            // The caller reports that the value was not stored.
        }
    }

    /**
     * Hand a clear on to the translations that still hold the deleted secret.
     */
    private function collectClear(DataHandler $dataHandler, string $table, string $column, string $identifier, int $uid): void
    {
        $workspace = $this->workspaceVersionLookup->workspaceOfWrite($table, $dataHandler);
        $live      = $workspace > 0 ? $this->translationSharedSecretResolver->readColumn($table, $uid, 't3ver_oid') : null;
        $this->clearedTranslationCleanup?->collect($dataHandler, $table, $column, $identifier, is_numeric($live) && (int) $live > 0 ? (int) $live : $uid, $workspace, true);
    }

    /**
     * Add a flash message visible to the backend user.
     */
    private function addFlashMessage(
        string $message,
        string $title,
        ContextualFeedbackSeverity $severity,
    ): void {
        try {
            $flashMessage = new FlashMessage($message, $title, $severity, true);
            $this->flashMessageService
                ->getMessageQueueByIdentifier()
                ->addMessage($flashMessage);
        } catch (Exception) {
            // Flash message service may not be available in all contexts (e.g., CLI)
        }
    }

    /**
     * Get the FlexForm data structure.
     *
     * The table and field name identify the TCA column the data structure is
     * defined on, and the record row supplies the record type (CType /
     * list_type) that selects the concrete data structure. Passing empty
     * strings and the submitted FlexForm array instead makes the lookup fail on
     * every supported TYPO3 version, which used to silently disable the vault
     * handling below.
     *
     * @param array<string, mixed> $fieldConfig
     * @param array<string, mixed> $recordRow
     *
     * @return array<string, mixed>|null
     */
    private function getFlexFormDataStructure(
        array $fieldConfig,
        string $table,
        string $fieldName,
        array $recordRow,
        TcaSchema $schema,
    ): ?array {
        $schemaArguments = $this->dataStructureSchemaArguments($schema);

        try {
            $dataStructureIdentifier = $this->flexFormTools->getDataStructureIdentifier(
                $fieldConfig,
                $table,
                $fieldName,
                $recordRow,
                ...$schemaArguments,
            );

            /** @phpstan-ignore return.type */
            return $this->flexFormTools->parseDataStructureByIdentifier(
                $dataStructureIdentifier,
                ...$schemaArguments,
            );
        } catch (Exception) {
            return null;
        }
    }

    /**
     * Build the trailing schema argument for the FlexFormTools API.
     *
     * TYPO3 v14 requires a TcaSchema to resolve a data structure and throws
     * without it; the v13.4 signatures do not accept the argument at all. PHP
     * ignores surplus positional arguments, so it is only appended when the
     * running core knows about it.
     *
     * @return list<TcaSchema>
     */
    private function dataStructureSchemaArguments(TcaSchema $schema): array
    {
        return (new Typo3Version())->getMajorVersion() >= 14 ? [$schema] : [];
    }

    /**
     * The FlexForm value the record itself stores, as an array: in a
     * workspace its own version, or the live row where there is none. A
     * translation that shares the column with its default-language record
     * (`l10n_mode = exclude`) stores the default record's value: core pushes
     * that value into the translation's data map, so it is the default
     * record's identifier that is compared. An empty array for a record that
     * does not exist yet or holds no value. Null when the stored value cannot
     * be read, which refuses every identifier a form submits.
     *
     * @return array<array-key, mixed>|null
     */
    private function storedFlexArray(string $table, string|int $id, string $flexFieldName, ?DataHandler $dataHandler): ?array
    {
        if (RecordId::uidOf($id) === 0) {
            return [];
        }

        try {
            $uid       = (int) $id;
            $captureAt = null;
            if ($this->translationSharedSecretResolver->isSharedColumn($table, $flexFieldName)) {
                // The parent comes from the persisted row only: a submitted
                // pointer must not choose which record's XML is compared.
                /** @var array<string, array{ctrl?: array{languageField?: string}}> $tca */
                $tca           = $GLOBALS['TCA'] ?? [];
                $languageField = $tca[$table]['ctrl']['languageField'] ?? '';
                $language      = $languageField !== ''
                    ? $this->translationSharedSecretResolver->readColumn($table, $uid, $languageField)
                    : null;
                $parentUid = is_numeric($language) && (int) $language > 0
                    ? $this->translationSharedSecretResolver->resolveParentUid($table, $uid, [])
                    : 0;
                if ($parentUid > 0) {
                    $captured = $dataHandler instanceof DataHandler ? ($this->sharedBeforeWrite[$dataHandler][$table][$parentUid][$flexFieldName] ?? null) : null;
                    if (is_array($captured)) {
                        return $captured;
                    }

                    $uid = $parentUid;
                } elseif ($dataHandler instanceof DataHandler) {
                    // Keyed by the live uid: core pushes to the translation, whose
                    // pointer names the live default record, also when the default
                    // record was submitted by its workspace version.
                    // t3ver_oid exists only on a workspace-aware table.
                    $liveUid = $this->workspaceVersionLookup->isWorkspaceAware($table)
                        ? $this->translationSharedSecretResolver->readColumn($table, $uid, 't3ver_oid')
                        : null;
                    $captureAt = is_numeric($liveUid) && (int) $liveUid > 0 ? (int) $liveUid : $uid;
                }
            }

            $xml       = $this->translationSharedSecretResolver->readColumn($table, $uid, $flexFieldName);
            $workspace = $dataHandler instanceof DataHandler ? $this->workspaceVersionLookup->workspaceOfWrite($table, $dataHandler) : 0;
            if ($workspace > 0) {
                $versionXml = $this->workspaceVersionLookup->versionOf($table, $uid, $workspace)[$flexFieldName] ?? null;
                $xml        = is_string($versionXml) ? $versionXml : $xml;
            }

            $array = [];
            if ($xml !== null && $xml !== '') {
                // xml2arrayProcess() rather than xml2array(): the latter memoizes
                // through the runtime cache, which a hook must not depend on.
                $array = GeneralUtility::xml2arrayProcess($xml);
            }

            if (!is_array($array)) {
                return null;
            }

            if ($captureAt !== null && $dataHandler instanceof DataHandler) {
                $this->sharedBeforeWrite ??= new WeakMap();
                $this->sharedBeforeWrite[$dataHandler] ??= [];
                $this->sharedBeforeWrite[$dataHandler][$table][$captureAt][$flexFieldName] ??= $array;
            }

            return $array;
        } catch (Throwable) {
            return null;
        }
    }

    /**
     * Discard vault plaintext the data-structure driven pass did not convert
     * into a vault identifier.
     *
     * Without this, DataHandler serialises the submitted value verbatim into the
     * stored FlexForm XML — the secret would end up unencrypted in the record,
     * with no vault entry, no access control and no audit trail.
     *
     * @param array<string, mixed>              $data
     * @param Closure(list<array-key>): ?string $storedAt the identifier the record stores at a path of keys
     */
    private function discardUnprocessedVaultPlaintext(
        array &$data,
        string $table,
        string|int $id,
        string $flexFieldName,
        Closure $storedAt,
    ): void {
        if (!$this->stripVaultPlaintext($data, $storedAt)) {
            return;
        }

        $this->addFlashMessage(
            sprintf(
                'A vault secret submitted for FlexForm field "%s" on %s:%s was discarded because the'
                . ' field could not be resolved to a vault secret element. Storing it would have'
                . ' written the value unencrypted into the record.',
                $flexFieldName,
                $table,
                (string) $id,
            ),
            'Vault Error',
            ContextualFeedbackSeverity::ERROR,
        );
    }

    /**
     * Replace every submitted vault value that still carries plaintext with its
     * vault identifier, recursively. Values without plaintext are left as they
     * are.
     *
     * @template TKey of array-key
     *
     * @param array<TKey, mixed>                $node
     * @param Closure(list<array-key>): ?string $storedAt the identifier the record stores at a path of keys
     * @param list<array-key>                   $path     the keys from the FlexForm value to $node
     *
     * @param-out array<TKey, mixed> $node
     *
     * @return bool True if at least one plaintext value was removed
     */
    private function stripVaultPlaintext(array &$node, Closure $storedAt, array $path = []): bool
    {
        $stripped = false;

        foreach ($node as $key => &$value) {
            if (!is_array($value)) {
                continue;
            }

            if ($this->carriesVaultPlaintext($value)) {
                /** @var mixed $rawIdentifier */
                $rawIdentifier = $value['_vault_identifier'] ?? '';
                // The submitted identifier is written only where the stored XML
                // holds the same one: any other would put a foreign identifier
                // into this record. The stored identifier stays instead, as in
                // processVaultSecretValue(), so the discarded plaintext does not
                // drop the record's own reference.
                $stored = $storedAt([...$path, $key]);
                $value  = is_string($rawIdentifier) && IdentifierValidator::looksLikeVaultIdentifier($rawIdentifier) && $stored === $rawIdentifier
                    ? $rawIdentifier
                    : ($stored !== null && IdentifierValidator::looksLikeVaultIdentifier($stored) ? $stored : '');
                $stripped = true;

                continue;
            }

            if ($this->stripVaultPlaintext($value, $storedAt, [...$path, $key])) {
                $stripped = true;
            }
        }

        unset($value);

        return $stripped;
    }

    /**
     * Check whether a submitted value is a vault secret element submission that
     * still contains the plaintext.
     *
     * @param array<mixed, mixed> $value
     */
    private function carriesVaultPlaintext(array $value): bool
    {
        if (!array_key_exists('_vault_identifier', $value) && !array_key_exists('_vault_checksum', $value)) {
            return false;
        }

        /** @var mixed $rawSecretValue */
        $rawSecretValue = $value['value'] ?? $value[0] ?? '';

        return (is_string($rawSecretValue) || is_int($rawSecretValue)) && (string) $rawSecretValue !== '';
    }

    /**
     * Get FlexForm element configuration from sheet config.
     * Handles both flat fields and section container elements.
     *
     * @param array<mixed> $sheetConfig
     *
     * @return array<mixed>
     */
    private function getFlexFormElementConfig(array $sheetConfig, string $fieldPath): array
    {
        $root     = $sheetConfig['ROOT'] ?? [];
        $elements = is_array($root) ? ($root['el'] ?? []) : [];
        if (!is_array($elements)) {
            return [];
        }

        if (isset($elements[$fieldPath]) && is_array($elements[$fieldPath])) {
            return $elements[$fieldPath];
        }

        // Search in section container elements for repeating fields
        foreach ($elements as $element) {
            if (!is_array($element)) {
                continue;
            }

            /** @var mixed $elementConfig */
            $elementConfig = $element['config'] ?? [];
            $sectionFlag   = $element['section'] ?? (is_array($elementConfig) ? ($elementConfig['section'] ?? null) : null);
            if ($sectionFlag !== 1 && $sectionFlag !== '1') {
                continue;
            }

            $containerEl = $element['el'] ?? [];
            if (!is_array($containerEl)) {
                continue;
            }

            foreach ($containerEl as $container) {
                if (!is_array($container)) {
                    continue;
                }

                $innerEl = $container['el'] ?? [];
                if (!is_array($innerEl)) {
                    continue;
                }

                if (isset($innerEl[$fieldPath]) && is_array($innerEl[$fieldPath])) {
                    return $innerEl[$fieldPath];
                }
            }
        }

        return [];
    }

    /**
     * The configuration of an element in a container of a section. The name
     * alone does not identify an element: two containers can use it for
     * elements of different types. It decides only for a value whose place the
     * data structure does not configure, for example in a container that got a
     * new name, so that the secret there is still found.
     *
     * @param array<mixed> $sheetConfig
     *
     * @return array<mixed>
     */
    private function getSectionElementConfig(array $sheetConfig, string $sectionName, string $containerType, string $elementName): array
    {
        $section = $this->arrayAtPath($sheetConfig, ['ROOT', 'el', $sectionName]);
        /** @var mixed $config */
        $config      = $section['config'] ?? [];
        $sectionFlag = $section['section'] ?? (is_array($config) ? ($config['section'] ?? null) : null);
        $element     = $sectionFlag === 1 || $sectionFlag === '1'
            ? $this->arrayAtPath($section, ['el', $containerType, 'el', $elementName])
            : [];
        if ($element !== []) {
            return $element;
        }

        /** @var array{ROOT?: array{el?: array<string, mixed>}} $sheetConfig */
        return $this->getFlexFormElementConfig($sheetConfig, $elementName);
    }

    /**
     * The array a path points at, or an empty one when the path does not lead
     * to an array.
     *
     * @param array<mixed> $node
     * @param list<string> $path
     *
     * @return array<mixed>
     */
    private function arrayAtPath(array $node, array $path): array
    {
        foreach ($path as $key) {
            $node = $node[$key] ?? [];
            if (!is_array($node)) {
                return [];
            }
        }

        return $node;
    }

    /**
     * The vault identifiers a stored FlexForm value holds at positions its data
     * structure configures with renderType `vaultSecret`, unique, in document
     * order.
     *
     * A UUID in any other element is ordinary content and never a delete
     * candidate. The cheap syntax scan runs first, so a value without any
     * identifier-shaped string never needs its data structure. Once such a
     * string exists, a data structure or XML that cannot be resolved throws:
     * "could not locate the vault positions" must cancel the delete rather
     * than read as "this column has no vault positions".
     *
     * @param array<string, mixed> $fieldConfig
     * @param array<string, mixed> $recordRow
     *
     * @return list<string>
     */
    private function collectFlexVaultSecretIdentifiers(
        string $xml,
        string $table,
        string $flexFieldName,
        array $fieldConfig,
        array $recordRow,
        TcaSchema $schema,
    ): array {
        if ($this->extractVaultIdentifiersFromXml($xml) === []) {
            return [];
        }

        $dataStructure = $this->getFlexFormDataStructure(
            ['config' => $fieldConfig],
            $table,
            $flexFieldName,
            $recordRow,
            $schema,
        );
        if ($dataStructure === null) {
            throw new VaultException(
                sprintf(
                    'The FlexForm data structure of %s.%s could not be resolved, so its vault secret positions cannot be located.',
                    $table,
                    $flexFieldName,
                ),
                1792483201,
            );
        }

        // xml2arrayProcess() rather than xml2array(): the latter memoizes
        // through the runtime cache, which a hook must not depend on.
        $flexData = GeneralUtility::xml2arrayProcess($xml);
        if (!is_array($flexData)) {
            throw new VaultException(
                sprintf(
                    'The FlexForm value of %s.%s could not be parsed, so its vault secret positions cannot be located.',
                    $table,
                    $flexFieldName,
                ),
                1792483202,
            );
        }

        /** @var list<string> $identifiers */
        $identifiers = [];
        /** @var array<string, mixed> $flexData */
        $this->walkVaultSecretElements(
            $flexData,
            $dataStructure,
            static function (array &$fieldData) use (&$identifiers): void {
                $value = $fieldData['vDEF'] ?? null;
                if (!is_string($value) || !IdentifierValidator::looksLikeVaultIdentifier($value)) {
                    return;
                }

                if (!in_array($value, $identifiers, true)) {
                    $identifiers[] = $value;
                }
            },
        );

        return $identifiers;
    }

    /**
     * Extract unique UUID candidates using the existing syntax recognition.
     * Only a gate: it decides whether a stored value needs its data structure.
     *
     * @return list<string>
     */
    private function extractVaultIdentifiersFromXml(string $xml): array
    {
        $identifiers = [];

        // Match any UUID format (v1-v7), not just v7
        if (preg_match_all(
            '/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i',
            $xml,
            $matches,
        )) {
            foreach ($matches[0] as $match) {
                if (IdentifierValidator::looksLikeVaultIdentifier($match)) {
                    $identifiers[] = $match;
                }
            }
        }

        return array_values(array_unique($identifiers));
    }

    /**
     * The FlexForm columns of a schema with their TCA configuration.
     *
     * @return array<string, array<string, mixed>>
     */
    private function getFlexFieldConfigurations(TcaSchema $schema): array
    {
        $flexFields = [];

        foreach ($schema->getFields() as $field) {
            /** @var array<string, mixed> $fieldConfig */
            $fieldConfig = $field->getConfiguration();
            $configType  = $fieldConfig['type'] ?? '';
            if (is_string($configType) && $configType === 'flex') {
                $flexFields[$field->getName()] = $fieldConfig;
            }
        }

        return $flexFields;
    }

    /**
     * Check if the current delete operation is a hard delete (not soft-delete).
     */
    private function isHardDelete(string $table): bool
    {
        /** @var array<string, array{ctrl?: array{delete?: string}}> $tca */
        $tca         = $GLOBALS['TCA'] ?? [];
        $deleteField = $tca[$table]['ctrl']['delete'] ?? null;

        return !is_string($deleteField) || $deleteField === '';
    }

    private function reportFlexDeleteFailure(
        Throwable $error,
        string $table,
        int $id,
        string $flexFieldName,
        ?string $identifier,
        bool $deletionsStarted,
        DataHandler $dataHandler,
    ): void {
        $userMessage = $this->failureReporter->report(
            $error,
            [
                'table'      => $table,
                'flexField'  => $flexFieldName,
                'uid'        => $id,
                'identifier' => $identifier,
                'operation'  => 'flexform_delete',
            ],
        );
        if ($deletionsStarted) {
            $userMessage .= ' Secrets may already have been deleted and cannot be restored automatically.';
        }

        /** @phpstan-ignore method.internal */
        $dataHandler->log(
            $table,
            $id,
            3,
            null,
            1,
            'Vault error during delete for FlexForm field: ' . $userMessage,
        );
    }
}
