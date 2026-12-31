<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Hook;

use Netresearch\NrVault\Exception\ConcurrentModificationException;
use Netresearch\NrVault\Exception\SecretNotFoundException;
use Netresearch\NrVault\Service\VaultService;
use Netresearch\NrVault\Service\VaultServiceInterface;
use Netresearch\NrVault\Utility\TranslationSharedSecretResolver;
use Netresearch\NrVault\Utility\VaultFieldResolver;
use Throwable;
use TYPO3\CMS\Core\DataHandling\DataHandler;
use WeakMap;
use WeakReference;

use function array_filter;
use function array_splice;
use function array_values;
use function count;
use function is_numeric;
use function is_string;

/**
 * Deletes the vault secrets of workspace versions core discards.
 *
 * Core reports a discard before it decides whether it removes the version, and
 * without the DataHandler. {@see DataHandlerHook} therefore announces every
 * command here, {@see collect()} notes what the version holds, and
 * {@see settle()} deletes it after the command unless a row still holds it.
 * The caller passes the vault fields of the table.
 */
final class WorkspaceDiscardCleanup
{
    /**
     * The DataHandlers whose command is in flight, innermost last. Core calls
     * processCmdmap_discardAction() without the DataHandler, so collect() takes
     * it, and the workspace it discards in, from here. Held weakly: a command
     * that threw is never ended, and its DataHandler must not stay alive for
     * that.
     *
     * @var list<WeakReference<DataHandler>>
     */
    private array $commandHandlers = [];

    /**
     * Vault fields of workspace versions a discard was asked for, collected in
     * processCmdmap_discardAction() and settled in processCmdmap_postProcess()
     * of the same DataHandler, once core has decided whether it removed the
     * version. Keyed by the DataHandler itself, so an entry a command that threw
     * left behind ends when PHP frees it.
     *
     * @var WeakMap<DataHandler, array<string, array<int, array<string, string>>>> table => version uid => field => identifier
     */
    private WeakMap $discardedVersionSecrets;

    public function __construct(
        private readonly VaultServiceInterface $vaultService,
        private readonly TranslationSharedSecretResolver $translationSharedSecretResolver,
        private readonly WorkspaceVersionLookup $workspaceVersionLookup,
        private readonly VaultFailureReporter $failureReporter,
        private readonly VaultFieldResolver $vaultFieldResolver,
    ) {
        $this->discardedVersionSecrets = new WeakMap();
    }

    /**
     * A command of this DataHandler starts; {@see endCommand()} ends it.
     */
    public function beginCommand(DataHandler $dataHandler): void
    {
        $this->commandHandlers[] = WeakReference::create($dataHandler);
    }

    /**
     * Forget the innermost command of this DataHandler.
     */
    public function endCommand(DataHandler $dataHandler): void
    {
        for ($i = count($this->commandHandlers) - 1; $i >= 0; --$i) {
            if ($this->commandHandlers[$i]->get() === $dataHandler) {
                array_splice($this->commandHandlers, $i, 1);

                return;
            }
        }
    }

    /**
     * Drop what a command that threw left behind for this DataHandler: its
     * entries on the stack and its candidates, whose secrets are kept. Entries
     * whose DataHandler is gone are dropped with them.
     */
    public function reset(DataHandler $dataHandler): void
    {
        $this->commandHandlers = array_values(array_filter(
            $this->commandHandlers,
            static fn (WeakReference $reference): bool => $reference->get() !== null && $reference->get() !== $dataHandler,
        ));
        unset($this->discardedVersionSecrets[$dataHandler]);
    }

    /**
     * Note the vault fields of a version core is asked to discard.
     *
     * Core calls processCmdmap_discardAction() before its own checks (workspace support, edit and
     * delete access), with the live row when it is asked to discard by a live
     * uid; it then discards that row's version in the DataHandler user's
     * workspace without calling the hook again, so the version is looked up
     * here. Nothing is deleted here: the vault fields of a version row are
     * only collected, and processCmdmap_postProcess() of the same DataHandler
     * deletes a secret once no row of the table holds the identifier in the
     * same field any more, the version row included. A version that shares the
     * live record's secret therefore leaves it alone, and so does a discard
     * core refused.
     *
     * A discard while no DataHandler command map is being processed is not
     * collected: no processCmdmap_postProcess() would settle it, and its
     * secret stays. Core's `cleanup:versions` command calls deleteAction()
     * this way. A deleteAction() inside a command, as version_swap makes, is
     * collected.
     *
     * @param array<string, mixed> $record
     * @param list<string>         $vaultFields
     */
    public function collect(string $table, int $uid, array $record, array $vaultFields): void
    {
        $dataHandler = $this->innermostCommandHandler();
        if ($vaultFields === [] || !$dataHandler instanceof DataHandler || !$this->workspaceVersionLookup->isWorkspaceAware($table)) {
            return;
        }

        $record = $this->versionRowToDiscard($uid, $table, $record, $dataHandler);
        if ($record === null) {
            return;
        }

        $versionUid = $record['uid'] ?? null;
        if (!is_numeric($versionUid)) {
            return;
        }

        foreach ($vaultFields as $fieldName) {
            $identifier = $record[$fieldName] ?? '';
            if (is_string($identifier) && $identifier !== '') {
                $this->discardedVersionSecrets[$dataHandler] ??= [];
                $this->discardedVersionSecrets[$dataHandler][$table][(int) $versionUid][$fieldName] = $identifier;
            }
        }
    }

    /**
     * The version core discards for this call of the discard hook: its live
     * record and workspace. Null where there is none, or no command is running.
     *
     * @param array<string, mixed> $record
     *
     * @return array{uid: int, live: int, workspace: int}|null
     */
    public function versionToDiscard(string $table, int $uid, array $record): ?array
    {
        $dataHandler = $this->innermostCommandHandler();
        if (!$dataHandler instanceof DataHandler || !$this->workspaceVersionLookup->isWorkspaceAware($table)) {
            return null;
        }

        $version = $this->versionRowToDiscard($uid, $table, $record, $dataHandler);
        $live    = $version['t3ver_oid'] ?? 0;
        $ws      = $version['t3ver_wsid'] ?? 0;
        $uid     = $version['uid'] ?? 0;

        return is_numeric($live) && (int) $live > 0 && is_numeric($ws) && (int) $ws > 0 && is_numeric($uid) && (int) $uid > 0 ? ['uid' => (int) $uid, 'live' => (int) $live, 'workspace' => (int) $ws] : null;
    }

    /**
     * The secrets a delete of this live record takes with the version core
     * discards for it. Core does that when the record's version in the user's
     * workspace is already a placeholder (a delete or move placeholder); only
     * secrets no other row holds are named.
     *
     * Yielded one at a time, so the caller can refuse the command at the
     * first secret without looking up the holders of the next one.
     *
     * @param array<string, mixed> $record
     * @param list<string>         $vaultFields
     *
     * @return iterable<string, string> field => identifier
     */
    public function secretsOfDiscardedPlaceholder(string $table, array $record, array $vaultFields, DataHandler $dataHandler): iterable
    {
        $liveUid         = $record['uid'] ?? null;
        $recordWorkspace = $record['t3ver_wsid'] ?? 0;
        $version         = is_numeric($liveUid) && is_numeric($recordWorkspace) && (int) $recordWorkspace === 0
            ? $this->workspaceVersionLookup->versionOf($table, (int) $liveUid, $this->workspaceVersionLookup->workspaceOf($dataHandler))
            : null;
        $state = $version['t3ver_state'] ?? 0;
        if ($version === null || !is_numeric($state) || (int) $state === 0 || !is_numeric($version['uid'] ?? null)) {
            return;
        }

        foreach ($vaultFields as $fieldName) {
            $identifier = $version[$fieldName] ?? '';
            if (!is_string($identifier) || $identifier === '' || $identifier === ($record[$fieldName] ?? null)
                || $this->translationSharedSecretResolver->isValueReferencedElsewhere($table, $fieldName, $identifier, (int) $version['uid'])
            ) {
                continue;
            }

            yield $fieldName => $identifier;
        }
    }

    /**
     * The secrets of the inline children core discards with the version this
     * delete discards: the version of a live record that is a placeholder, or
     * a workspace row that is not turned into a placeholder. Core runs only
     * the discard hook for a child, which cannot refuse; the caller asserts
     * each secret's delete gate before the command, as for the version's own
     * secrets. Only secrets no other row holds are named, as for those; the
     * rows this discard reaches do not count as holders. A localization
     * overlay that core discards with a row is neither walked nor left out of
     * the holders.
     *
     * Yielded one at a time, so the caller can refuse the command at the
     * first secret.
     *
     * @param array<string, mixed> $record the row the delete command names
     *
     * @return iterable<string, string> field => identifier
     */
    public function secretsOfDiscardedChildren(string $table, array $record, DataHandler $dataHandler): iterable
    {
        $workspace       = $this->workspaceVersionLookup->workspaceOf($dataHandler);
        $recordWorkspace = $record['t3ver_wsid'] ?? 0;
        if ($workspace <= 0 || !$this->workspaceVersionLookup->isWorkspaceAware($table) || !is_numeric($recordWorkspace) || !is_numeric($record['uid'] ?? null)) {
            return;
        }

        if ((int) $recordWorkspace === 0) {
            $version = $this->workspaceVersionLookup->versionOf($table, (int) $record['uid'], $workspace);
            $state   = $version['t3ver_state'] ?? 0;
            if ($version === null || !is_numeric($state) || (int) $state === 0) {
                return;
            }
        } elseif ((int) $recordWorkspace === $workspace && !$this->workspaceVersionLookup->deleteMakesAPlaceholder($table, $record, $dataHandler)) {
            $version = $record;
        } else {
            return;
        }

        // The rows this discard removes do not hold a secret for the others: a
        // secret only they hold ends up without a row.
        $children = $this->discardedInlineChildren($table, $version, $workspace);
        /** @var array<string, list<int>> $reached table => uids */
        $reached = [];
        foreach ([['table' => $table, 'row' => $version], ...$children] as ['table' => $reachedTable, 'row' => $reachedRow]) {
            if (is_numeric($reachedRow['uid'] ?? null)) {
                $reached[$reachedTable][] = (int) $reachedRow['uid'];
            }
        }

        foreach ($children as ['table' => $childTable, 'row' => $child]) {
            $childUid = $child['uid'] ?? null;
            if (!is_numeric($childUid)) {
                continue;
            }

            foreach ($this->vaultFieldResolver->getVaultFieldsForTable($childTable) as $fieldName) {
                $identifier = $child[$fieldName] ?? '';
                if (is_string($identifier) && $identifier !== ''
                    && !$this->translationSharedSecretResolver->isValueHeldByAnyRow($childTable, $fieldName, $identifier, $reached[$childTable] ?? [])
                ) {
                    yield $fieldName => $identifier;
                }
            }
        }
    }

    /**
     * Whether a table has an inline relation, followed as a discard of its
     * workspace version follows it, that leads to a table with vault fields.
     * A table without one needs no look at its children.
     *
     * @param array<string, true> $seen
     */
    public function hasVaultInlineChildren(string $table, array $seen = []): bool
    {
        if (isset($seen[$table])) {
            return false;
        }

        $seen[$table] = true;
        foreach ($this->workspaceVersionLookup->cascadingInlineRelations($table) as $relation) {
            if ($this->vaultFieldResolver->getVaultFieldsForTable($relation['table']) !== [] || $this->hasVaultInlineChildren($relation['table'], $seen)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Delete the secrets of discarded workspace versions that nothing else
     * holds. A version row that still exists (core refused the discard)
     * holds its identifier itself, so its secret is kept.
     */
    public function settle(DataHandler $dataHandler): void
    {
        $candidates = $this->discardedVersionSecrets[$dataHandler] ?? [];
        unset($this->discardedVersionSecrets[$dataHandler]);

        foreach ($candidates as $table => $versions) {
            foreach ($versions as $versionUid => $fields) {
                foreach ($fields as $fieldName => $identifier) {
                    $this->deleteUnlessHeld($dataHandler, $table, $versionUid, $fieldName, $identifier, 'Workspace version discarded');
                }
            }
        }
    }

    /**
     * Delete one discarded version's secret, or one a publish did not hand to
     * the live record, unless a row still holds it. A failure is reported and
     * logged on the DataHandler. True when the secret is gone. $excluding names
     * the uids of rows that do not count as holders. With $expectedRevision only
     * a secret that has this revision is deleted; another one is left to the
     * caller.
     *
     * @param list<int> $excluding
     *
     * @throws ConcurrentModificationException when the secret has another revision than $expectedRevision
     */
    public function deleteUnlessHeld(
        DataHandler $dataHandler,
        string $table,
        int $versionUid,
        string $fieldName,
        string $identifier,
        string $reason,
        array $excluding = [],
        ?int $expectedRevision = null,
    ): bool {
        try {
            if ($this->translationSharedSecretResolver->isValueHeldByAnyRow($table, $fieldName, $identifier, $excluding)) {
                return false;
            }
        } catch (Throwable $e) {
            // A lookup that fails proves nothing: the secret is kept.
            $this->logFailure($dataHandler, $e, $table, $versionUid, $fieldName, $identifier, lookupFailed: true);

            return false;
        }

        try {
            $delete = $expectedRevision !== null && $this->vaultService instanceof VaultService
                ? fn () => $this->vaultService->delete($identifier, $reason, null, $expectedRevision)
                : fn () => $this->vaultService->delete($identifier, $reason);
            $this->failureReporter->runChange($delete, $dataHandler, $table, $versionUid, $fieldName);
        } catch (SecretNotFoundException) {
            return true;
        } catch (Throwable $e) {
            if ($expectedRevision !== null && $e instanceof ConcurrentModificationException) {
                throw $e;
            }

            $this->logFailure($dataHandler, $e, $table, $versionUid, $fieldName, $identifier, lookupFailed: false);

            return false;
        }

        return true;
    }

    /**
     * Report a failed holder lookup, which keeps the secret, or a failed
     * delete, and log it as an error on the DataHandler.
     */
    public function logFailure(
        DataHandler $dataHandler,
        Throwable $e,
        string $table,
        int $versionUid,
        string $fieldName,
        string $identifier,
        bool $lookupFailed,
    ): void {
        try {
            $userMessage = $this->failureReporter->report($e, [
                'table'      => $table,
                'field'      => $fieldName,
                'uid'        => $versionUid,
                'identifier' => $identifier,
                'operation'  => $lookupFailed ? 'discard_lookup' : 'discard',
            ]);
            $outcome = $lookupFailed ? 'kept, its holders could not be checked' : 'could not be deleted';

            /** @phpstan-ignore method.internal */
            $dataHandler->log(
                $table,
                $versionUid,
                3,
                null,
                1,
                'Vault secret of field "' . $fieldName . '" ' . $outcome . ': ' . $userMessage,
            );
        } catch (Throwable) {
            // Reporting must not stop the remaining candidates or the
            // duplication clone step that follows in postProcess.
        }
    }

    /**
     * The DataHandler whose command runs right now, for the discard hook, which
     * core calls without it.
     */
    public function innermostCommandHandler(): ?DataHandler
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
     * The rows core discards with a version. A method of its own, because the
     * lookup is a generator with parameters: see
     * {@see DataHandlerHook::preflightDiscardedChildren()}.
     *
     * @param array<string, mixed> $version
     *
     * @return array<array{table: string, row: array<string, mixed>}>
     */
    private function discardedInlineChildren(string $table, array $version, int $workspace): array
    {
        return [...$this->workspaceVersionLookup->discardedInlineChildren($table, $version, $workspace)];
    }

    /**
     * The row core discards: the record when it is a version already, else
     * the version of the DataHandler user's workspace. Core looks the latter
     * up after the hook; it is looked up the same way here, and without a
     * workspace there is nothing to discard.
     *
     * @param array<string, mixed> $record
     *
     * @return array<string, mixed>|null
     */
    private function versionRowToDiscard(int $uid, string $table, array $record, DataHandler $dataHandler): ?array
    {
        $workspace = $record['t3ver_wsid'] ?? 0;
        if (is_numeric($workspace) && (int) $workspace > 0) {
            return $record;
        }

        return $this->workspaceVersionLookup->versionOf($table, $uid, $this->workspaceVersionLookup->workspaceOf($dataHandler));
    }
}
