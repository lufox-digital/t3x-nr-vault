<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Hook;

use Closure;
use Netresearch\NrVault\Audit\AuditAction;
use Netresearch\NrVault\Audit\AuditLogService;
use Netresearch\NrVault\Audit\AuditLogServiceInterface;
use Netresearch\NrVault\Audit\VaultMutationTransaction;
use Netresearch\NrVault\Domain\Model\Secret;
use Netresearch\NrVault\Domain\Repository\SecretRepository;
use Netresearch\NrVault\Domain\Repository\SecretRepositoryInterface;
use Netresearch\NrVault\Exception\AccessDeniedException;
use Netresearch\NrVault\Exception\AuditWriteException;
use Netresearch\NrVault\Exception\ConcurrentModificationException;
use Netresearch\NrVault\Exception\SecretNotFoundException;
use Netresearch\NrVault\Security\AccessControlServiceInterface;
use Netresearch\NrVault\Security\VaultPermission;
use Netresearch\NrVault\Security\WorkspacePublishScope;
use Netresearch\NrVault\Service\VaultService;
use Netresearch\NrVault\Service\VaultServiceInterface;
use Throwable;
use TYPO3\CMS\Core\Database\Connection;
use TYPO3\CMS\Core\Database\ConnectionPool;

use function is_numeric;
use function is_string;
use function sodium_memzero;
use function time;

/**
 * The secret changes editors staged in a workspace (#614).
 *
 * A workspace write over a secret the live record holds stores a draft secret
 * for the version and records the field here. Publishing the version applies
 * only a recorded field. The rows are keyed by the LIVE record, the field and
 * the workspace, and name the draft secret; a row with an empty identifier
 * records that the workspace cleared the field.
 *
 * A row is a claim about one version: it is applied only while the version's
 * field still holds exactly what the row names (see DataHandlerHook), so a row
 * a failed or refused command left behind never reaches a later version.
 */
final readonly class WorkspaceSecretDrafts
{
    public const TABLE = 'tx_nrvault_workspace_draft';

    private const APPLY_REASON = 'Workspace version published with a staged secret change';

    private const DELETE_DRAFT_REASON = 'Workspace draft applied';

    public function __construct(
        private ConnectionPool $connectionPool,
        private VaultServiceInterface $vaultService,
        private WorkspacePublishScope $publishScope,
        private SecretRepositoryInterface $secretRepository,
        private AccessControlServiceInterface $accessControlService,
        private AuditLogServiceInterface $auditLogService,
        private VaultMutationTransaction $mutationTransaction,
    ) {}

    /**
     * What the workspace recorded for the field: the draft secret's
     * identifier, '' where it cleared the field, null where it recorded
     * nothing. A failing lookup throws.
     */
    public function recorded(string $table, int $liveUid, string $fieldName, int $workspace, ?int $versionUid = null): ?string
    {
        $row = $this->rowOf($table, $liveUid, $fieldName, $workspace);
        if ($row === null || ($versionUid !== null && $row['version'] !== $versionUid)) {
            return null;
        }

        return $row['identifier'];
    }

    /**
     * What the workspace recorded for the field, for the version being
     * published. A row that names another version belongs to a change this
     * version never made, and a row staged over another live secret than the
     * one the live row holds now, or over another version of it, is stale: all are ignored and deleted, and
     * $droppedBecause names the reason.
     */
    public function recordedForVersion(string $table, int $liveUid, string $fieldName, int $workspace, int $versionUid, string $liveIdentifier, int $liveVersion, string &$droppedBecause = ''): ?string
    {
        $row = $this->rowOf($table, $liveUid, $fieldName, $workspace);
        if ($row === null) {
            return null;
        }

        if ($row['version'] !== $versionUid) {
            $droppedBecause = 'it names another version';
        } elseif ($row['live'] !== $liveIdentifier) {
            $droppedBecause = 'the live secret was replaced after the change was staged';
        } elseif ($row['liveVersion'] !== $liveVersion) {
            $droppedBecause = 'the live secret was rotated after the change was staged';
        } else {
            return $row['identifier'];
        }

        $this->forget($table, $liveUid, $workspace, $fieldName, $row['version']);

        return null;
    }

    /**
     * Record that the workspace changed the field: $identifier is the draft
     * secret, '' a cleared field. $versionUid is the workspace version that
     * holds the change, $liveIdentifier the live secret it was staged
     * over and $liveVersion that secret's version number. Replaces what was recorded before.
     */
    public function record(string $table, int $liveUid, string $fieldName, int $workspace, string $identifier, int $versionUid, string $liveIdentifier, int $liveVersion): void
    {
        $connection = $this->connectionPool->getConnectionForTable(self::TABLE);
        $key        = ['tablename' => $table, 'record_uid' => $liveUid, 'fieldname' => $fieldName, 'workspace' => $workspace];

        if ($connection->count('uid', self::TABLE, $key) > 0) {
            $connection->update(self::TABLE, ['draft_identifier' => $identifier, 'version_uid' => $versionUid, 'live_identifier' => $liveIdentifier, 'live_version' => $liveVersion, 'tstamp' => time()], $key);

            return;
        }

        $connection->insert(self::TABLE, $key + ['draft_identifier' => $identifier, 'version_uid' => $versionUid, 'live_identifier' => $liveIdentifier, 'live_version' => $liveVersion, 'crdate' => time(), 'tstamp' => time()]);
    }

    /**
     * Record that the workspace cleared the field, before the draft it held is
     * deleted. Returns what puts the earlier record back when that delete
     * fails: it changes the row only while it still holds a clear of this
     * version, and names the earlier draft only while that exists. Another
     * request that clears the field too may have deleted it.
     *
     * @return Closure(): void
     */
    public function recordClear(string $table, int $liveUid, string $fieldName, int $workspace, int $versionUid, string $liveIdentifier, int $liveVersion): Closure
    {
        $earlier = $this->rowOf($table, $liveUid, $fieldName, $workspace);
        $this->record($table, $liveUid, $fieldName, $workspace, '', $versionUid, $liveIdentifier, $liveVersion);

        return function () use ($earlier, $table, $liveUid, $fieldName, $workspace, $versionUid): void {
            $connection = $this->connectionPool->getConnectionForTable(self::TABLE);
            $clear      = ['tablename' => $table, 'record_uid' => $liveUid, 'fieldname' => $fieldName, 'workspace' => $workspace, 'draft_identifier' => '', 'version_uid' => $versionUid];
            if ($earlier === null) {
                $connection->delete(self::TABLE, $clear);

                return;
            }

            if ($earlier['identifier'] !== '' && !$this->secretRepository->findByIdentifierIncludingDisabled($earlier['identifier']) instanceof Secret) {
                return;
            }

            $connection->update(self::TABLE, ['draft_identifier' => $earlier['identifier'], 'version_uid' => $earlier['version'], 'live_identifier' => $earlier['live'], 'live_version' => $earlier['liveVersion'], 'tstamp' => time()], $clear);
        };
    }

    /**
     * Drop what the workspace recorded for the record: for one field, or for
     * all of them. With $versionUid only rows that name that version go, so a
     * newer version of the record that staged meanwhile keeps its row.
     */
    public function forget(string $table, int $liveUid, int $workspace, ?string $fieldName = null, ?int $versionUid = null): void
    {
        $key = ['tablename' => $table, 'record_uid' => $liveUid, 'workspace' => $workspace];
        if ($fieldName !== null) {
            $key['fieldname'] = $fieldName;
        }

        if ($versionUid !== null) {
            $key['version_uid'] = $versionUid;
        }

        $this->connectionPool->getConnectionForTable(self::TABLE)->delete(self::TABLE, $key);
    }

    /**
     * May the editor stage a change of this live secret? Publishing applies it
     * with system rights, so the right to rotate (or, for a cleared field,
     * to delete) the live secret is checked where the change is staged.
     *
     * @throws AccessDeniedException
     */
    public function assertMayStage(string $liveIdentifier, bool $clear): void
    {
        if ($clear) {
            $this->vaultService->assertDeletable($liveIdentifier);

            return;
        }

        $secret = $this->secretRepository->findByIdentifierIncludingDisabled($liveIdentifier);
        if (!$secret instanceof Secret) {
            throw SecretNotFoundException::forIdentifier($liveIdentifier);
        }

        if (!$this->accessControlService->canWrite($secret) || !$this->accessControlService->isGranted(VaultPermission::SecretRotate)) {
            throw AccessDeniedException::forIdentifier($liveIdentifier, 'rotate permission denied');
        }
    }

    /**
     * Run $fn, which stores the new draft secret $identifier of a change that
     * passed assertMayStage(), with the publish scope open for exactly that
     * identifier. Creating the draft then needs the right to rotate (or
     * delete) the live secret, which assertMayStage() checked, and no
     * separate right to create secrets.
     *
     * @template T
     *
     * @param callable(): T $fn
     *
     * @return T
     */
    public function stageScope(string $identifier, callable $fn): mixed
    {
        return $this->publishScope->run([$identifier], $fn);
    }

    /**
     * The draft staged over a live secret that has been cleared in live since:
     * the identifier of the recorded draft of exactly this version, or null
     * where the row is not a draft staged over a live secret. A failing
     * lookup throws.
     */
    public function draftOverClearedLive(string $table, int $liveUid, string $fieldName, int $workspace, int $versionUid): ?string
    {
        $row = $this->rowOf($table, $liveUid, $fieldName, $workspace);
        if ($row === null || $row['version'] !== $versionUid || $row['live'] === '' || $row['identifier'] === '') {
            return null;
        }

        return $row['identifier'];
    }

    /**
     * Give a draft the access of the live secret it was staged over: owner,
     * read and write groups and the frontend flag. A second editor of the
     * workspace who may change the live secret may then change or clear the
     * draft, and a frontend-accessible secret resolves in the workspace
     * preview. The access and its audit entry are saved together: a failure
     * throws and leaves the draft as it was.
     */
    public function copyAccess(string $liveIdentifier, string $draftIdentifier): void
    {
        try {
            $this->saveAccess($liveIdentifier, $draftIdentifier);
        } catch (Throwable $e) {
            try {
                $this->auditLogService->log($draftIdentifier, AuditAction::MetadataUpdate->value, false, 'The access of the live secret could not be copied to the workspace draft', 'Workspace draft');
            } catch (AuditWriteException) {
                // The copy failed and changed nothing; its cause is what counts.
            }

            throw $e;
        }
    }

    /**
     * Run $rotate, which rotates the draft under the draft's own access, and
     * give the draft the access of the live secret in the same transaction:
     * its earlier value is never readable with that access, and a failure of
     * either part leaves both as they were. $accessCopied stays false where
     * there is no shared transaction (a custom adapter or audit service); the
     * caller copies the access afterwards.
     *
     * @template T
     *
     * @param callable(): T $rotate
     *
     * @return T
     */
    public function rotateTakingAccess(string $liveIdentifier, string $draftIdentifier, callable $rotate, bool &$accessCopied): mixed
    {
        return $this->mutationTransaction->withLastStep(
            function () use ($liveIdentifier, $draftIdentifier, &$accessCopied): void {
                $this->saveAccess($liveIdentifier, $draftIdentifier);
                $accessCopied = true;
            },
            $rotate,
        );
    }

    /**
     * The version number of the live secret, which a rotation raises. A
     * missing secret or a failing lookup throws.
     */
    public function liveVersionOf(string $liveIdentifier): int
    {
        return $this->liveSecretOf($liveIdentifier)->version;
    }

    /**
     * The live secret as it is now: a publish compares its version number and
     * applies the staged change only to the revision read here. A missing
     * secret or a failing lookup throws.
     */
    public function liveSecretOf(string $liveIdentifier): Secret
    {
        $secret = $this->secretRepository->findByIdentifierIncludingDisabled($liveIdentifier);
        if (!$secret instanceof Secret) {
            throw SecretNotFoundException::forIdentifier($liveIdentifier);
        }

        return $secret;
    }

    /**
     * Whether the draft recorded for this field holds the value the live
     * secret has now. Both are read under the publish scope, as for applying
     * the draft; the vault keeps nothing else that tells two equal values.
     */
    public function draftEqualsLive(string $table, int $liveUid, string $fieldName, int $workspace, int $versionUid, string $liveIdentifier, string $draftIdentifier): bool
    {
        if (!$this->isRecordedAs($table, $liveUid, $fieldName, $workspace, $versionUid, $liveIdentifier, $draftIdentifier)) {
            return false;
        }

        return $this->publishScope->run([$liveIdentifier, $draftIdentifier], function () use ($liveIdentifier, $draftIdentifier): bool {
            $live  = null;
            $draft = null;

            try {
                $live  = $this->vaultService->retrieve($liveIdentifier);
                $draft = $this->vaultService->retrieve($draftIdentifier);

                return $live !== null && $draft !== null && hash_equals($live, $draft);
            } finally {
                foreach ([&$live, &$draft] as &$value) {
                    if ($value !== null) {
                        sodium_memzero($value);
                    }
                }
            }
        });
    }

    /**
     * Rotate the live secret in place to the draft's value. Identifier,
     * owner, groups, expiry, description and record link stay. The draft is
     * left in place: it is deleted once the versions that held it are
     * repointed.
     *
     * Only the two identifiers of a recorded change enter the publish scope:
     * $draftIdentifier has to be what the workspace recorded for this field
     * of this live record, and $liveIdentifier what the live row holds.
     *
     * @param int|null $liveRevision rotate only a live secret that has this revision
     *
     * @throws AccessDeniedException           when the change is not recorded as given
     * @throws ConcurrentModificationException when another write changed the live secret; the draft is left as it is
     */
    public function rotateLiveToDraft(string $table, int $liveUid, string $fieldName, int $workspace, int $versionUid, string $liveIdentifier, string $draftIdentifier, ?int $liveRevision = null): void
    {
        if (!$this->isRecordedAs($table, $liveUid, $fieldName, $workspace, $versionUid, $liveIdentifier, $draftIdentifier)) {
            throw AccessDeniedException::forIdentifier($liveIdentifier, 'no staged change recorded for this field');
        }

        $this->publishScope->run([$liveIdentifier, $draftIdentifier], function () use ($liveIdentifier, $draftIdentifier, $liveRevision): void {
            $value = $this->vaultService->retrieve($draftIdentifier);
            if ($value === null) {
                throw SecretNotFoundException::forIdentifier($draftIdentifier);
            }

            try {
                if ($liveRevision !== null && $this->vaultService instanceof VaultService) {
                    $this->vaultService->rotate($liveIdentifier, $value, self::APPLY_REASON, $liveRevision);
                } else {
                    $this->vaultService->rotate($liveIdentifier, $value, self::APPLY_REASON);
                }
            } finally {
                sodium_memzero($value);
            }
        });
    }

    /**
     * Delete the draft secret of a recorded change.
     *
     * @throws AccessDeniedException when the change is not recorded as given
     */
    public function deleteDraft(string $table, int $liveUid, string $fieldName, int $workspace, int $versionUid, string $draftIdentifier): void
    {
        if ($draftIdentifier === '' || $this->recorded($table, $liveUid, $fieldName, $workspace, $versionUid) !== $draftIdentifier) {
            throw AccessDeniedException::forIdentifier($draftIdentifier, 'no staged change recorded for this field');
        }

        $this->publishScope->run([$draftIdentifier], function () use ($draftIdentifier): void {
            $this->vaultService->delete($draftIdentifier, self::DELETE_DRAFT_REASON);
        });
    }

    /**
     * Run $fn, which removes the live secret of a field the workspace
     * cleared, with the publish scope open for that identifier.
     *
     * @template T
     *
     * @param callable(): T $fn
     *
     * @return T
     *
     * @throws AccessDeniedException when the workspace did not record a clear
     */
    public function underClearScope(string $table, int $liveUid, string $fieldName, int $workspace, int $versionUid, string $liveIdentifier, callable $fn): mixed
    {
        if ($liveIdentifier === '' || $this->recorded($table, $liveUid, $fieldName, $workspace, $versionUid) !== '' || $this->stagedOver($table, $liveUid, $fieldName, $workspace) !== $liveIdentifier) {
            throw AccessDeniedException::forIdentifier($liveIdentifier, 'no cleared field recorded');
        }

        return $this->publishScope->run([$liveIdentifier], $fn);
    }

    /**
     * Whether the secret's record link names this field of this live record.
     * A missing secret or a failing lookup throws.
     */
    public function isLinkedTo(string $identifier, string $table, int $liveUid, string $fieldName): bool
    {
        $secret = $this->secretRepository->findByIdentifierIncludingDisabled($identifier);
        if (!$secret instanceof Secret) {
            throw SecretNotFoundException::forIdentifier($identifier);
        }

        $link = $secret->metadata;

        return ($link['table'] ?? null) === $table
            && ($link['field'] ?? null) === $fieldName
            && is_numeric($link['uid'] ?? null)
            && (int) $link['uid'] === $liveUid;
    }

    /**
     * Save the draft with the access of the live secret, together with the
     * audit entry.
     */
    private function saveAccess(string $liveIdentifier, string $draftIdentifier): void
    {
        $live  = $this->secretRepository->findByIdentifierIncludingDisabled($liveIdentifier);
        $draft = $this->secretRepository->findByIdentifierIncludingDisabled($draftIdentifier);
        if (!$live instanceof Secret || !$draft instanceof Secret) {
            throw SecretNotFoundException::forIdentifier($live instanceof Secret ? $draftIdentifier : $liveIdentifier);
        }

        $saved = $draft;
        $save  = function () use (&$saved, $draft, $live, $draftIdentifier): void {
            $saved = $this->secretRepository->save($draft->withAccess($live->getOwnerUid(), $live->getAllowedGroups(), $live->getWriteGroups(), $live->isFrontendAccessible()));
            $this->auditLogService->log($draftIdentifier, AuditAction::MetadataUpdate->value, true, null, 'Workspace draft takes the access of the live secret');
        };

        if ($this->mutationTransaction->isActive()) {
            $save();

            return;
        }

        if ($this->sharesOneTransaction()) {
            $this->mutationTransaction->run($save);

            return;
        }

        try {
            $save();
        } catch (AuditWriteException $e) {
            // Without a shared transaction the saved access is taken back.
            $this->secretRepository->save($saved->withAccess($draft->getOwnerUid(), $draft->getAllowedGroups(), $draft->getWriteGroups(), $draft->isFrontendAccessible()));

            throw $e;
        }
    }

    /**
     * Do the secret, its group tiers and the audit log share one connection and
     * the coordinator of {@see VaultMutationTransaction}? Not with a
     * replaced repository or audit service, or with split tables.
     */
    private function sharesOneTransaction(): bool
    {
        if (!$this->secretRepository instanceof SecretRepository || !$this->auditLogService instanceof AuditLogService || !$this->auditLogService->usesMutationTransaction($this->mutationTransaction)) {
            return false;
        }

        try {
            $connection = $this->mutationTransaction->sharedConnection();
        } catch (AuditWriteException) {
            return false;
        }

        return $this->secretRepository->sharesConnection($connection) && $this->auditLogService->sharesConnection($connection);
    }

    /**
     * Did the workspace record exactly this draft for the field of this
     * version, over the live secret the live row still holds?
     */
    private function isRecordedAs(string $table, int $liveUid, string $fieldName, int $workspace, int $versionUid, string $liveIdentifier, string $draftIdentifier): bool
    {
        return $draftIdentifier !== ''
            && $this->recorded($table, $liveUid, $fieldName, $workspace, $versionUid) === $draftIdentifier
            && $this->stagedOver($table, $liveUid, $fieldName, $workspace) === $liveIdentifier
            && $this->liveValueOf($table, $liveUid, $fieldName) === $liveIdentifier;
    }

    /**
     * The live secret the recorded change was staged over.
     */
    private function stagedOver(string $table, int $liveUid, string $fieldName, int $workspace): ?string
    {
        return $this->rowOf($table, $liveUid, $fieldName, $workspace)['live'] ?? null;
    }

    /**
     * @return array{identifier: string, version: int, live: string, liveVersion: int}|null
     */
    private function rowOf(string $table, int $liveUid, string $fieldName, int $workspace): ?array
    {
        $queryBuilder = $this->connectionPool->getQueryBuilderForTable(self::TABLE);
        $row          = $queryBuilder
            ->select('draft_identifier', 'version_uid', 'live_identifier', 'live_version')
            ->from(self::TABLE)
            ->where(
                $queryBuilder->expr()->eq('tablename', $queryBuilder->createNamedParameter($table)),
                $queryBuilder->expr()->eq('record_uid', $queryBuilder->createNamedParameter($liveUid, Connection::PARAM_INT)),
                $queryBuilder->expr()->eq('fieldname', $queryBuilder->createNamedParameter($fieldName)),
                $queryBuilder->expr()->eq('workspace', $queryBuilder->createNamedParameter($workspace, Connection::PARAM_INT)),
            )
            ->executeQuery()
            ->fetchAssociative();

        if (!is_array($row) || !is_string($row['draft_identifier'] ?? null)) {
            return null;
        }

        return [
            'identifier'  => $row['draft_identifier'],
            'version'     => is_numeric($row['version_uid'] ?? null) ? (int) $row['version_uid'] : 0,
            'live'        => is_string($row['live_identifier'] ?? null) ? $row['live_identifier'] : '',
            'liveVersion' => is_numeric($row['live_version'] ?? null) ? (int) $row['live_version'] : 0,
        ];
    }

    /**
     * What the live row holds in the field. A failing lookup throws.
     */
    private function liveValueOf(string $table, int $liveUid, string $fieldName): string
    {
        $queryBuilder = $this->connectionPool->getQueryBuilderForTable($table);
        $queryBuilder->getRestrictions()->removeAll();
        $value = $queryBuilder
            ->select($fieldName)
            ->from($table)
            ->where($queryBuilder->expr()->eq('uid', $queryBuilder->createNamedParameter($liveUid, Connection::PARAM_INT)))
            ->executeQuery()
            ->fetchOne();

        return is_string($value) ? $value : '';
    }
}
