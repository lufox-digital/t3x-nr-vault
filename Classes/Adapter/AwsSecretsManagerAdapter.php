<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Adapter;

use Netresearch\NrVault\Configuration\ExtensionConfigurationInterface;
use Netresearch\NrVault\Domain\Dto\SecretFilters;
use Netresearch\NrVault\Domain\Model\Secret;
use Netresearch\NrVault\Exception\AwsSecretsManagerException;
use Netresearch\NrVault\Exception\ConcurrentModificationException;
use Netresearch\NrVault\Exception\ConfigurationException;
use Netresearch\NrVault\Exception\SecretNotFoundException;
use Netresearch\NrVault\Storage\Aws\AwsRestoreOutcome;
use Netresearch\NrVault\Storage\Aws\AwsSecretsEndpoint;
use Netresearch\NrVault\Storage\Aws\AwsSecretStoreInterface;
use Netresearch\NrVault\Storage\Aws\AwsVersionedSecretStoreInterface;
use Netresearch\NrVault\Storage\ExternalEnvelopeCodec;
use Netresearch\NrVault\Storage\ExternalStoreJournal;
use Netresearch\NrVault\Storage\InstallationMarker;
use Psr\Log\LoggerInterface;
use SensitiveParameter;
use Throwable;
use TYPO3\CMS\Core\Database\Connection;

use function array_key_exists;
use function in_array;
use function is_string;

/**
 * Stores the encryption envelope of a secret in AWS Secrets Manager.
 *
 * Same design as {@see HashiCorpAdapter} (ADR-053), applied to a second store
 * (ADR-054). The registry row in the TYPO3 database stays: it carries the owner,
 * the group tiers, the metadata, the counters and a pointer to the AWS secret,
 * so listing, access control, expiry and the audit trail work exactly as for a
 * local secret. What moves is the envelope: encrypted value, wrapped data key,
 * nonces and checksum. The value is still encrypted by nr-vault before it leaves
 * the process; AWS holds ciphertext it cannot read, and a stolen database holds
 * no envelope at all.
 *
 * Each row routes by its own `adapter` column. A secret stored locally before
 * the setting changed stays local and keeps working; only a secret that does not
 * exist yet (or exists without a value, the FormEngine creation path) goes to
 * AWS. A row bound to a different external adapter is refused rather than
 * rebound: moving it would leave the other store's object behind.
 *
 * With a standalone registry transaction, save the pointer and ACLs before
 * publishing the envelope and commit only after AWS accepts it. Otherwise
 * compensate an unsuccessful registry write as described in ADR-054.
 * A delete removes the AWS secret first so it can be repeated.
 */
final readonly class AwsSecretsManagerAdapter implements CreateCompensatingAdapterInterface, CreateOnlyAdapterInterface, RevisionAwareDeleteInterface, VaultAdapterInterface
{
    public const IDENTIFIER = 'aws';

    private const FORMAT = ExternalEnvelopeCodec::FORMAT;

    private const CLAIM_ATTEMPTS = 3;

    public function __construct(
        private LocalEncryptionAdapter $registry,
        private AwsSecretStoreInterface $store,
        private ExtensionConfigurationInterface $configuration,
        private InstallationMarker $installation,
        private ExternalStoreJournal $journal,
        private LoggerInterface $logger,
    ) {}

    public function getIdentifier(): string
    {
        return self::IDENTIFIER;
    }

    public function isAvailable(): bool
    {
        if (!$this->store->isSdkInstalled()) {
            return false;
        }

        try {
            AwsSecretsEndpoint::fromConfig($this->configuration->getAwsConfig());
        } catch (AwsSecretsManagerException) {
            return false;
        }

        return true;
    }

    public function store(Secret $secret, bool $persistGroupRelations = true): Secret
    {
        $identifier = $secret->getIdentifier();
        $existing   = $this->registry->retrieveIncludingDisabled($identifier);

        $this->assertNotBoundElsewhere($existing);
        $this->assertNotBoundElsewhere($secret);

        if (($secret->getEncryptedValue() ?? '') === '') {
            return $this->storeWithoutValue($secret, $existing, $persistGroupRelations);
        }

        if (!$this->belongsInAws($existing)) {
            return $this->registry->store($secret, $persistGroupRelations);
        }

        return $this->storeInAws($secret, $existing, $persistGroupRelations);
    }

    /**
     * The row is inserted before AWS is written, also without a standalone
     * registry transaction: while this call holds the identifier, a document
     * of this installation under the name is the leftover of a crash and not
     * the value of another secret.
     */
    public function create(Secret $secret): Secret
    {
        $this->assertNotBoundElsewhere($secret);

        if (($secret->getEncryptedValue() ?? '') === '') {
            return $this->registry->create($secret);
        }

        $identifier = $secret->getIdentifier();
        $payload    = ExternalEnvelopeCodec::encode($secret, $this->installation->value());
        $published  = null;

        try {
            $saved = $this->registry->createThenPublish(
                $secret->withExternalStorage(self::IDENTIFIER, $this->store->reference($identifier)),
                function () use ($identifier, $payload, &$published): void {
                    [$previous, $published] = $this->createOrAdopt($identifier, $payload);
                    $this->journal->remember(self::IDENTIFIER, $identifier, $previous['data'] ?? null, $published);
                },
            );
        } catch (Throwable $e) {
            $this->reportUnsettledWrite($identifier, $published, $e);

            throw $e;
        }

        return $saved->withEnvelope(...ExternalEnvelopeCodec::envelopeOf($secret));
    }

    public function compensateCreate(string $identifier): void
    {
        $entry = $this->journal->take(self::IDENTIFIER, $identifier);
        if ($entry === null) {
            $this->logger->warning(
                'nr-vault: no store of this secret was recorded in this request, so the create was compensated by deleting it.',
                ['secret' => $identifier],
            );
            $this->delete($identifier);

            return;
        }

        $this->undoAuditWrite($identifier, $entry);
        $this->registry->delete($identifier);
    }

    public function releaseStore(string $identifier): void
    {
        $this->journal->forget(self::IDENTIFIER, $identifier);
    }

    public function retrieve(string $identifier): ?Secret
    {
        $row = $this->registry->retrieve($identifier);
        $this->assertNotBoundElsewhere($row);

        return $this->withBackingEnvelope($row, true);
    }

    public function retrieveIncludingDisabled(string $identifier): ?Secret
    {
        return $this->withBackingEnvelope($this->registry->retrieveIncludingDisabled($identifier), false);
    }

    public function setHidden(int $uid, bool $hidden): void
    {
        $this->registry->setHidden($uid, $hidden);
    }

    public function delete(string $identifier): void
    {
        $this->removeAtRevision($identifier, null);
    }

    /**
     * @param int|null $expectedUid the row the caller read: a secret created again under the identifier starts at revision 0 too
     */
    public function deleteAtRevision(string $identifier, int $expectedRevision, ?int $expectedUid = null): void
    {
        $this->removeAtRevision($identifier, $expectedRevision, $expectedUid);
    }

    public function exists(string $identifier): bool
    {
        return $this->registry->exists($identifier);
    }

    public function list(?SecretFilters $filters = null): array
    {
        return $this->registry->list($filters);
    }

    public function listSecrets(?SecretFilters $filters = null): array
    {
        return $this->registry->listSecrets($filters);
    }

    public function getMetadata(string $identifier): ?array
    {
        return $this->registry->getMetadata($identifier);
    }

    public function updateMetadata(string $identifier, array $metadata): void
    {
        $this->registry->updateMetadata($identifier, $metadata);
    }

    public function incrementReadCount(int $uid): void
    {
        $this->registry->incrementReadCount($uid);
    }

    private function removeAtRevision(string $identifier, ?int $expectedRevision, ?int $expectedUid = null): void
    {
        $row = $this->registry->retrieveIncludingDisabled($identifier);
        $this->assertNotBoundElsewhere($row);

        // Before anything in AWS is touched. The row delete below compares the
        // revision read here, so the check holds until the row is written.
        $expectedRevision = $this->assertRevisionRead($identifier, $row, $expectedRevision, $expectedUid);

        $previous = null;
        $kept     = false;
        if ($row instanceof Secret && $row->getAdapter() === self::IDENTIFIER) {
            $this->assertOwnsLocation($row);
            [$previous, $kept] = $this->destroyOwnedValue($identifier);
        }

        $this->deleteRowRestoring($identifier, $expectedRevision, $previous, $row instanceof Secret ? $row->getUid() : null);

        if ($kept) {
            $this->logger->warning(
                'nr-vault: the AWS secret under this name is not an nr-vault secret, so it was kept; only the registry row was deleted.',
                ['secret' => $identifier],
            );
        }
    }

    /**
     * A missing row (the lookup skips soft-deleted rows) is the `already gone`
     * case, and so is another row under the identifier; a row at another
     * revision is a stale read.
     *
     * @return int|null The revision the row delete compares: the expected one, or the row's own
     *
     * @throws SecretNotFoundException
     * @throws ConcurrentModificationException
     */
    private function assertRevisionRead(string $identifier, ?Secret $row, ?int $expectedRevision, ?int $expectedUid): ?int
    {
        if ($expectedRevision === null) {
            return $row instanceof Secret ? $row->getRevision() : null;
        }

        if (!$row instanceof Secret || ($expectedUid !== null && $row->getUid() !== $expectedUid)) {
            throw SecretNotFoundException::forIdentifier($identifier);
        }

        if ($row->getRevision() !== $expectedRevision) {
            throw ConcurrentModificationException::forIdentifier($identifier);
        }

        return $expectedRevision;
    }

    /**
     * @return array{0: array<string, mixed>|null, 1: bool} The previous document and whether the
     *                                                      secret was kept because it is not one of ours
     *
     * @throws AwsSecretsManagerException
     */
    private function destroyOwnedValue(string $identifier): array
    {
        try {
            $previous = $this->readOwned($identifier);
        } catch (AwsSecretsManagerException $e) {
            // nr-vault writes JSON objects only, so a value that is none was
            // not written by this installation: it must not make the row
            // undeletable, and it must not be destroyed either.
            if ($e->getCode() !== 1794500008) {
                throw $e;
            }

            return [null, true];
        }

        $this->store->destroy($identifier);

        return [$previous, false];
    }

    /**
     * @param array<string, mixed>|null $previous
     */
    private function deleteRowRestoring(string $identifier, ?int $expectedRevision, #[SensitiveParameter] ?array $previous, ?int $uid): void
    {
        try {
            if ($expectedRevision === null) {
                $this->registry->delete($identifier);
            } else {
                $this->registry->deleteAtRevision($identifier, $expectedRevision, $uid);
            }
        } catch (Throwable $e) {
            // The row stays, so the value it points at must stay too.
            if ($previous !== null) {
                $this->restore($identifier, $previous, $uid);
            }

            throw $e;
        }
    }

    private function storeInAws(Secret $secret, ?Secret $existing, bool $persistGroupRelations): Secret
    {
        $identifier = $secret->getIdentifier();
        $payload    = ExternalEnvelopeCodec::encode($secret, $this->installation->value());
        $bound      = $existing instanceof Secret && $existing->getAdapter() === self::IDENTIFIER;

        // A row bound to AWS owns its secret. For any other row the name may
        // belong to somebody else: the secret is created, never overwritten,
        // unless it is an earlier write of nr-vault for this very identifier
        // (an unreferenced one left by a crash). Every write reports the
        // version id it created; taking a write back is applied only while the
        // secret is still at that version, and no payload is compared. The
        // checks and their remaining windows are described in ADR-054.
        // The previous document and its version id come from one read, so a
        // failed row write can move AWSCURRENT back to exactly that version
        // (#567).
        $read = null;
        if ($bound) {
            $this->assertOwnsLocation($existing);
            $read = $this->readOwnedWithVersion($identifier);
        }

        $row        = $secret->withExternalStorage(self::IDENTIFIER, $this->store->reference($identifier));
        $connection = $this->registry->standaloneWriteConnection();
        if ($connection instanceof Connection) {
            // Reject a bad row or ACL before publishing any AWS version. A
            // refused AWS write rolls the entire registry change back (#587).
            $published = null;

            try {
                $saved = $connection->transactional(function () use ($row, $persistGroupRelations, $identifier, $read, $payload, &$published): Secret {
                    $saved                  = $this->registry->store($row, $persistGroupRelations);
                    [$previous, $published] = $this->publish($identifier, $payload, $read);
                    $this->journal->remember(self::IDENTIFIER, $identifier, $previous['data'] ?? null, $published);

                    return $saved;
                });
            } catch (Throwable $e) {
                if ($published !== null) {
                    // A lost COMMIT response can mean the row actually landed.
                    // Reverting AWS here could corrupt a committed update.
                    // SQLite may still hold the native transaction even if
                    // DBAL reset its nesting level after a failed commit.
                    $connection->close();
                }

                $this->reportUnsettledWrite($identifier, $published, $e);

                throw $e;
            }

            return $saved->withEnvelope(...ExternalEnvelopeCodec::envelopeOf($secret));
        }

        // Custom repositories, split connections and caller-owned transactions
        // have no commit boundary we can control.
        $this->assertRowNotOvertaken($secret);
        [$read, $version] = $this->publish($identifier, $payload, $read);
        $previous         = $read['data'] ?? null;
        $this->journal->remember(self::IDENTIFIER, $identifier, $previous, $version);

        try {
            return $this->registry->store($row, $persistGroupRelations)->withEnvelope(...ExternalEnvelopeCodec::envelopeOf($secret));
        } catch (Throwable $e) {
            $this->journal->forget(self::IDENTIFIER, $identifier);
            $this->undoRegistryWrite($identifier, $previous, $version, $read['versionId'] ?? null);

            throw $e;
        }
    }

    /**
     * The fallback writes AWS before the row, so a writer that was overtaken
     * would overwrite the winner's value there and only learn of it when the
     * row write is refused; the take-back that follows cannot tell what the
     * winner wrote. The row is therefore compared again immediately before the
     * external write, and a stale one is refused before anything is changed.
     * The window between this check and the write remains, and the take-back
     * stays conditional on the version this call wrote (ADR-054).
     *
     * @throws ConcurrentModificationException
     */
    private function assertRowNotOvertaken(Secret $secret): void
    {
        if ($secret->getUid() === null) {
            return;
        }

        // By uid, read with a lock where the platform has one, so a caller-owned
        // REPEATABLE READ transaction does not answer from an older snapshot.
        if ($this->registry->currentRevision($secret->getUid()) !== $secret->getRevision()) {
            throw ConcurrentModificationException::forIdentifier($secret->getIdentifier());
        }
    }

    /**
     * A failed registry transaction around an AWS write: name the version when
     * only the commit failed, and the open question when AWS did not answer.
     */
    private function reportUnsettledWrite(string $identifier, ?string $published, Throwable $e): void
    {
        if ($published !== null) {
            $this->journal->forget(self::IDENTIFIER, $identifier);
            $this->logger->critical(
                'nr-vault: registry commit uncertain after an AWS write. Reconcile the row and AWS version before retrying.',
                ['secret' => $identifier, 'publishedVersionId' => $published],
            );
        } elseif ($e instanceof AwsSecretsManagerException && in_array($e->getCode(), [1794500007, 1794500008], true)) {
            $this->logger->critical(
                'nr-vault: AWS write outcome uncertain. Check the registry and AWS version before retrying.',
                ['secret' => $identifier],
            );
        }
    }

    /**
     * An audit compensation may need to take back a value that completed a
     * formerly empty record. Keep the pointer if a newer writer owns it.
     */
    private function storeWithoutValue(Secret $secret, ?Secret $existing, bool $persistGroupRelations): Secret
    {
        $identifier = $secret->getIdentifier();
        $boundToAws = $secret->getAdapter() === self::IDENTIFIER
            || ($existing instanceof Secret && $existing->getAdapter() === self::IDENTIFIER);
        if (!$boundToAws) {
            return $this->registry->store($secret, $persistGroupRelations);
        }

        $previous = null;
        $this->assertOwnsLocation($existing instanceof Secret && $existing->getAdapter() === self::IDENTIFIER ? $existing : $secret);
        // Before the journal is taken and the secret is destroyed.
        $this->assertRowNotOvertaken($secret);
        // This is also the compensation of a failed audit write on the
        // FormEngine completion path. A store recorded in this request is
        // taken back exactly: a secret it created is destroyed, one it
        // took over is put back.
        $entry = $this->journal->take(self::IDENTIFIER, $identifier);
        if ($entry !== null) {
            $this->undoAuditWrite($identifier, $entry);
        } else {
            try {
                $previous = $this->readOwned($identifier);
            } catch (AwsSecretsManagerException $e) {
                // A value that is not a JSON object was not written by
                // nr-vault, and delete() kept it: put back only the row,
                // as when delete() cannot be audited.
                if ($e->getCode() !== 1794500008) {
                    throw $e;
                }

                return $this->registry->store($secret, $persistGroupRelations);
            }

            $this->store->destroy($identifier);
        }

        try {
            return $this->registry->store($secret, $persistGroupRelations);
        } catch (Throwable $e) {
            if ($previous !== null) {
                $this->restore($identifier, $previous, $secret->getUid());
            }

            throw $e;
        }
    }

    /**
     * @param array<string, mixed>                                           $payload
     * @param array{data: array<string, mixed>, versionId: string|null}|null $read
     *
     * @return array{0: array{data: array<string, mixed>, versionId: string|null}|null, 1: string}
     */
    private function publish(string $identifier, #[SensitiveParameter] array $payload, #[SensitiveParameter] ?array $read): array
    {
        if ($read === null) {
            return $this->createOrAdopt($identifier, $payload);
        }

        return [$read, $this->store->write($identifier, $payload)];
    }

    /**
     * A stale read and a newer writer can both prevent compensation. Keep
     * the pointer in either case and let VaultService report the failure.
     *
     * @param array{previous: array<string, mixed>|null, version: int|string|null} $entry
     */
    private function undoAuditWrite(string $identifier, #[SensitiveParameter] array $entry): void
    {
        $version = $entry['version'];
        if (!is_string($version) || $version === '') {
            throw AwsSecretsManagerException::malformedResponse('rollback', 'the journal contains no AWS version id');
        }

        $applied = $entry['previous'] === null
            ? $this->store->destroyIfCurrent($identifier, $version)
            : $this->store->restoreIfCurrent($identifier, $entry['previous'], $version);
        if (!$applied) {
            throw AwsSecretsManagerException::rollbackUnconfirmed();
        }
    }

    /**
     * A failed registry write has an earlier error to preserve. Only remove
     * a new secret if a concurrent create has not already claimed the row.
     * For updates, prefer a conditional move to the version we read (#567).
     *
     * @param array<string, mixed>|null $previous
     */
    private function undoRegistryWrite(string $identifier, #[SensitiveParameter] ?array $previous, string $version, ?string $previousVersion): void
    {
        try {
            $outcome = null;
            if ($previous !== null && $previousVersion !== null && $this->store instanceof AwsVersionedSecretStoreInterface) {
                $outcome = $this->store->restoreToVersionIfCurrent($identifier, $previous, $version, $previousVersion);
                $applied = $outcome === AwsRestoreOutcome::Applied;
            } elseif ($previous !== null) {
                $applied = $this->store->restoreIfCurrent($identifier, $previous, $version);
            } elseif (!$this->registry->exists($identifier)) {
                $applied = $this->store->destroyIfCurrent($identifier, $version);
            } else {
                return;
            }

            if ($outcome === AwsRestoreOutcome::NotApplied || $outcome === AwsRestoreOutcome::Unconfirmed) {
                $this->logger->critical($this->skippedRollbackMessage($outcome), [
                    'secret'            => $identifier,
                    'failedVersionId'   => $version,
                    'previousVersionId' => $previousVersion,
                ]);
            } elseif (!$applied) {
                $this->logger->warning($this->skippedRollbackMessage($outcome), ['secret' => $identifier]);
            }
        } catch (Throwable $e) {
            $this->warnRollbackFailed($identifier, $e);
        }
    }

    /**
     * One message per skipped rollback, matching what the store reported.
     */
    private function skippedRollbackMessage(?AwsRestoreOutcome $outcome): string
    {
        return match ($outcome) {
            AwsRestoreOutcome::NotApplied  => 'nr-vault: the rollback of an AWS Secrets Manager write was not acknowledged: UpdateSecretVersionStage failed twice, after a read that showed the version this call wrote. Reads can lag. Manual reconciliation required.',
            AwsRestoreOutcome::Unconfirmed => 'nr-vault: the outcome of the rollback of an AWS Secrets Manager write is unconfirmed: UpdateSecretVersionStage failed twice, and a read of the previous version may be stale. Manual reconciliation required.',
            default                        => 'nr-vault: the rollback of an AWS Secrets Manager write was skipped because the secret is not at the version this call wrote (somebody wrote since, or the read was stale). The secret was left as it is.',
        };
    }

    private function warnRollbackFailed(string $identifier, Throwable $e): void
    {
        $this->logger->warning(
            'nr-vault: restoring an AWS Secrets Manager write failed; check the secret. ' . $e::class . ': ' . $e->getMessage(),
            ['secret' => $identifier],
        );
    }

    /**
     * True only when the row was read and is gone, soft-deleted, or another row
     * than the one the call read (deleted and created again under the same
     * identifier: a new owner of the name). A failed read says nothing about the
     * row (the database is what failed), so the value is put back as it was
     * before the row was read again.
     */
    private function rowIsGone(string $identifier, ?int $uid): bool
    {
        try {
            $row = $this->registry->retrieveIncludingDisabled($identifier);

            return !$row instanceof Secret || ($uid !== null && $row->getUid() !== $uid);
        } catch (Throwable) {
            return false;
        }
    }

    /**
     * Put a value back that this call destroyed a moment ago. It is a create,
     * not a write: AWS deletes asynchronously, and the store's create waits out
     * that deletion (#539). A name that exists again is not written into: it
     * belongs to another writer, or AWS answered the deletion window with
     * ResourceExistsException instead of the assumed InvalidRequestException.
     *
     * @param array<string, mixed> $payload
     */
    private function restore(string $identifier, #[SensitiveParameter] array $payload, ?int $uid): void
    {
        try {
            // The row is read again: a row that is gone or soft-deleted means
            // another delete finished while this one was refused, and the value
            // must stay destroyed, not be created again with no row (#576).
            if ($this->rowIsGone($identifier, $uid)) {
                $this->logger->info(
                    'nr-vault: the previous AWS Secrets Manager value was not put back because the row is gone or was replaced (another delete finished).',
                    ['secret' => $identifier],
                );

                return;
            }

            $this->store->create($identifier, $payload);
        } catch (AwsSecretsManagerException $e) {
            // The original failure is the one to report.
            if ($e->getCode() === 1794500012) {
                $this->logger->warning(
                    'nr-vault: the AWS Secrets Manager value destroyed by this call was not put back, because a secret of that name exists (another writer, or AWS has not finished the deletion). Check the secret and its row.',
                    ['secret' => $identifier],
                );

                return;
            }

            $this->warnRollbackFailed($identifier, $e);
        } catch (Throwable $e) {
            $this->warnRollbackFailed($identifier, $e);
        }
    }

    /**
     * @param array<string, mixed> $payload
     *
     * @return array{0: array{data: array<string, mixed>, versionId: string|null}|null, 1: string} The adopted
     *                                                                                             earlier write
     *                                                                                             and its version
     *                                                                                             id (null when the
     *                                                                                             secret was
     *                                                                                             created now) and
     *                                                                                             the version id
     *                                                                                             written
     *
     * @throws AwsSecretsManagerException When the name belongs to something else
     */
    private function createOrAdopt(string $identifier, #[SensitiveParameter] array $payload): array
    {
        // A secret that vanishes between the refused create and the read is
        // not written over: the create is tried again, so whoever creates it in
        // that window meets the existence check and the ownership check too.
        for ($attempt = 1; $attempt <= self::CLAIM_ATTEMPTS; ++$attempt) {
            try {
                return [null, $this->store->create($identifier, $payload)];
            } catch (AwsSecretsManagerException $e) {
                if ($e->getCode() !== 1794500012) {
                    throw $e;
                }
            }

            try {
                $existing = $this->readCurrent($identifier);
            } catch (AwsSecretsManagerException $e) {
                // Present, but not a JSON object: not ours either.
                throw $e->getCode() === 1794500008 ? AwsSecretsManagerException::nameTaken($identifier) : $e;
            }

            if ($existing === null) {
                continue;
            }

            $document = $existing['data'];
            if (($document['identifier'] ?? null) !== $identifier || ($document['format'] ?? null) !== self::FORMAT || ($document['installation'] ?? null) !== $this->installation->value()) {
                throw AwsSecretsManagerException::nameTaken($identifier);
            }

            return [$existing, $this->store->write($identifier, $payload)];
        }

        throw AwsSecretsManagerException::claimUnstable($identifier);
    }

    /**
     * The row's stored location must be the one the current configuration
     * resolves to. After the region or the prefix changed, or on a database copy
     * run with other settings, the same identifier names an unrelated secret,
     * which a write would overwrite and a delete would destroy.
     *
     * @throws AwsSecretsManagerException
     */
    private function assertOwnsLocation(Secret $row): void
    {
        if ($row->getExternalReference() !== $this->store->reference($row->getIdentifier())) {
            throw AwsSecretsManagerException::pathMismatch($row->getIdentifier());
        }
    }

    /**
     * Read the secret of a row that is bound to it. What is there must be an
     * nr-vault write for this identifier; anything else is somebody else's. A
     * write that carries another installation's marker is refused. One without a
     * marker was written by an earlier version: a row bound to AWS holds no
     * envelope to compare it with, so it is accepted on identifier, format and
     * the row's recorded location, and the next write stamps the marker.
     *
     * @return array<string, mixed>|null
     *
     * @throws AwsSecretsManagerException
     */
    private function readOwned(string $identifier): ?array
    {
        $payload = $this->store->read($identifier);
        $this->assertOwnDocument($identifier, $payload);

        return $payload;
    }

    /**
     * {@see readOwned()}, with the version id from the same response when the
     * store can move back to a version (null otherwise).
     *
     * @return array{data: array<string, mixed>, versionId: string|null}|null
     *
     * @throws AwsSecretsManagerException
     */
    private function readOwnedWithVersion(string $identifier): ?array
    {
        $read = $this->readCurrent($identifier);
        $this->assertOwnDocument($identifier, $read['data'] ?? null);

        return $read;
    }

    /**
     * @param array<string, mixed>|null $payload
     *
     * @throws AwsSecretsManagerException
     */
    private function assertOwnDocument(string $identifier, ?array $payload): void
    {
        if ($payload !== null && (($payload['identifier'] ?? null) !== $identifier || ($payload['format'] ?? null) !== self::FORMAT || (array_key_exists('installation', $payload) && $payload['installation'] !== $this->installation->value()))) {
            throw AwsSecretsManagerException::nameTaken($identifier);
        }
    }

    /**
     * The document and, from the same response, its version id when the store
     * can move back to a version (null otherwise).
     *
     * @return array{data: array<string, mixed>, versionId: string|null}|null
     *
     * @throws AwsSecretsManagerException
     */
    private function readCurrent(string $identifier): ?array
    {
        if ($this->store instanceof AwsVersionedSecretStoreInterface) {
            return $this->store->readWithVersion($identifier);
        }

        $data = $this->store->read($identifier);

        return $data === null ? null : ['data' => $data, 'versionId' => null];
    }

    /**
     * A row that another external adapter owns stays with it. Rebinding it here
     * would write a second copy of the envelope and orphan the first; deleting
     * it would orphan that copy and leave a secret nothing refers to.
     *
     * @throws ConfigurationException
     */
    private function assertNotBoundElsewhere(?Secret $secret): void
    {
        if (!$secret instanceof Secret) {
            return;
        }

        $boundTo = $secret->getAdapter();
        if (!in_array($boundTo, ['local', self::IDENTIFIER], true)) {
            throw ConfigurationException::secretBoundToAnotherAdapter($secret->getIdentifier(), $boundTo, self::IDENTIFIER);
        }
    }

    /**
     * A new secret, or a row that exists but holds no value yet, goes to AWS; a
     * row already bound to AWS stays there; a row that was stored locally stays
     * local.
     */
    private function belongsInAws(?Secret $existing): bool
    {
        if (!$existing instanceof Secret) {
            return true;
        }

        if ($existing->getAdapter() === self::IDENTIFIER) {
            return true;
        }

        return ($existing->getEncryptedValue() ?? '') === '';
    }

    /**
     * @param bool $requireValue A missing AWS secret is an error on the path
     *                           that returns plaintext. On the administrative
     *                           lookup it is not: the row comes back without an
     *                           envelope, so the operator can still delete it
     *                           and a rotation can write a new value to AWS.
     */
    private function withBackingEnvelope(?Secret $row, bool $requireValue): ?Secret
    {
        if (!$row instanceof Secret || $row->getAdapter() !== self::IDENTIFIER) {
            return $row;
        }

        $identifier = $row->getIdentifier();
        if ($row->getExternalReference() !== $this->store->reference($identifier)) {
            if ($requireValue) {
                throw AwsSecretsManagerException::pathMismatch($identifier);
            }

            return $row;
        }

        try {
            $payload = $this->store->read($identifier);
            if ($payload === null) {
                if ($requireValue) {
                    throw AwsSecretsManagerException::backingObjectMissing($identifier);
                }

                return $row;
            }

            return ExternalEnvelopeCodec::decode($row, $payload, AwsSecretsManagerException::backingObjectMismatch(...));
        } catch (AwsSecretsManagerException $e) {
            // The administrative lookup must not fail on an unreadable or foreign
            // object: the row comes back bare, and delete() or a rotation decides
            // what may touch that secret (they refuse a foreign identifier).
            if ($requireValue || !in_array($e->getCode(), [1794500008, 1794500010], true)) {
                throw $e;
            }

            return $row;
        }
    }
}
