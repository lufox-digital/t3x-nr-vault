<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Adapter;

use Netresearch\NrVault\Domain\Dto\SecretFilters;
use Netresearch\NrVault\Domain\Model\Secret;
use Netresearch\NrVault\Domain\Repository\SecretRepository;
use Netresearch\NrVault\Domain\Repository\SecretRepositoryInterface;
use Netresearch\NrVault\Exception\SecretAlreadyExistsException;
use Netresearch\NrVault\Exception\SecretNotFoundException;
use Netresearch\NrVault\Exception\VaultException;
use Throwable;
use TYPO3\CMS\Core\Database\Connection;

use function sprintf;

/**
 * Local database adapter with envelope encryption.
 */
final readonly class LocalEncryptionAdapter implements CreateOnlyAdapterInterface, RevisionAwareDeleteInterface, VaultAdapterInterface
{
    public function __construct(
        private SecretRepositoryInterface $secretRepository,
    ) {}

    public function getIdentifier(): string
    {
        return 'local';
    }

    public function isAvailable(): bool
    {
        // Local adapter is always available
        return true;
    }

    public function store(Secret $secret, bool $persistGroupRelations = true): Secret
    {
        return $this->secretRepository->save($secret, $persistGroupRelations);
    }

    /**
     * With the stock repository a secret without a UID is written with an
     * INSERT, and the unique key over `identifier` and `deleted` decides it.
     * A violation from the group relation rows is not a taken identifier and
     * is passed on as it is.
     *
     * A custom repository's save() makes no such promise: its create looks
     * the identifier up first, and a secret created between the lookup and
     * the write is up to that save().
     */
    public function create(Secret $secret): Secret
    {
        if ($secret->getUid() !== null) {
            throw SecretAlreadyExistsException::forIdentifier($secret->getIdentifier());
        }

        if (!$this->secretRepository instanceof SecretRepository) {
            if ($this->secretRepository->findByIdentifierIncludingDisabled($secret->getIdentifier()) instanceof Secret) {
                throw SecretAlreadyExistsException::forIdentifier($secret->getIdentifier());
            }

            return $this->secretRepository->save($secret);
        }

        return $this->secretRepository->saveNew($secret);
    }

    /**
     * Create the registry row of an externally stored secret, then publish its
     * value. An identifier that is taken fails at the insert, before the
     * external store is touched. When publishing fails, the row does not stay.
     *
     * Without a transaction this adapter can own (a custom repository, split
     * connections, a caller-owned transaction) the row is removed again, with
     * its group rows; a custom repository soft-deletes it through delete().
     *
     * @internal
     *
     * @param callable():void $publish
     */
    public function createThenPublish(Secret $row, callable $publish): Secret
    {
        $connection = $this->standaloneWriteConnection();
        if ($connection instanceof Connection) {
            $published = false;

            try {
                return $connection->transactional(function () use ($row, $publish, &$published): Secret {
                    $saved = $this->create($row);
                    $publish();
                    $published = true;

                    return $saved;
                });
            } catch (Throwable $e) {
                if ($published) {
                    // The outcome of the commit is unknown, and SQLite may
                    // still hold the native transaction although DBAL reset
                    // its nesting level.
                    $connection->close();
                }

                throw $e;
            }
        }

        $saved = $this->create($row);

        try {
            $publish();
        } catch (Throwable $e) {
            try {
                $this->discard($saved);
            } catch (Throwable $deleteFailure) {
                throw new VaultException(
                    sprintf('The value of secret "%s" was not stored, and its record could not be removed (%s). Delete the secret before creating it again.', $row->getIdentifier(), $deleteFailure->getMessage()),
                    1797544802,
                    $e,
                );
            }

            throw $e;
        }

        return $saved;
    }

    public function retrieve(string $identifier): ?Secret
    {
        return $this->secretRepository->findByIdentifier($identifier);
    }

    public function retrieveIncludingDisabled(string $identifier): ?Secret
    {
        return $this->secretRepository->findByIdentifierIncludingDisabled($identifier);
    }

    public function setHidden(int $uid, bool $hidden): void
    {
        $this->secretRepository->setHidden($uid, $hidden);
    }

    /**
     * Deleting resolves the record through the disabled-visible lookup: a
     * disabled secret is still a secret, and its owner must be able to remove
     * it. Using the restricted lookup here would make the delete a silent
     * no-op for exactly the records an operator most likely wants gone.
     */
    public function delete(string $identifier): void
    {
        $secret = $this->secretRepository->findByIdentifierIncludingDisabled($identifier);
        if ($secret instanceof Secret) {
            $this->secretRepository->delete($secret);
        }
    }

    /**
     * @param int|null $expectedUid the row the caller read: a secret created again under the identifier starts at revision 0 too
     */
    public function deleteAtRevision(string $identifier, int $expectedRevision, ?int $expectedUid = null): void
    {
        // The lookup skips soft-deleted rows: a null here means the row is gone
        // or another process deleted it since the caller read it, and a delete
        // that did nothing must not be audited as one.
        $secret = $this->secretRepository->findByIdentifierIncludingDisabled($identifier);
        if (!$secret instanceof Secret || ($expectedUid !== null && $secret->getUid() !== $expectedUid)) {
            throw SecretNotFoundException::forIdentifier($identifier);
        }

        $this->secretRepository->delete($secret->withRevision($expectedRevision));
    }

    /**
     * The revision the row has now, a disabled or soft-deleted row included.
     */
    public function currentRevision(int $uid): ?int
    {
        return $this->secretRepository->findRevisionByUid($uid);
    }

    public function exists(string $identifier): bool
    {
        return $this->secretRepository->exists($identifier);
    }

    public function list(?SecretFilters $filters = null): array
    {
        return $this->secretRepository->findIdentifiers($filters);
    }

    public function listSecrets(?SecretFilters $filters = null): array
    {
        return $this->secretRepository->findAllWithFilters($filters);
    }

    /**
     * @return array<string, mixed>|null
     */
    public function getMetadata(string $identifier): ?array
    {
        $secret = $this->secretRepository->findByIdentifier($identifier);
        if (!$secret instanceof Secret) {
            return null;
        }

        return [
            'identifier'    => $secret->getIdentifier(),
            'description'   => $secret->getDescription(),
            'owner'         => $secret->getOwnerUid(),
            'groups'        => $secret->getAllowedGroups(),
            'context'       => $secret->getContext(),
            'version'       => $secret->getVersion(),
            'createdAt'     => $secret->getCrdate(),
            'updatedAt'     => $secret->getTstamp(),
            'expiresAt'     => $secret->getExpiresAt() ?: null,
            'lastRotatedAt' => $secret->getLastRotatedAt() ?: null,
            'metadata'      => $secret->getMetadata(),
            'adapter'       => $secret->getAdapter(),
        ];
    }

    public function incrementReadCount(int $uid): void
    {
        $this->secretRepository->incrementReadCount($uid);
    }

    /**
     * The merge is read-then-write, so the resolved record supplies both the
     * base metadata and the UID the write is addressed to. Only the `metadata`
     * column is written: saving the whole entity back would restore the
     * envelope, version and read counters as they stood at the read above,
     * discarding a `retrieve()` or `rotate()` that committed in between — the
     * exact exposure `setHidden()` avoids, on a method whose contract is
     * "without changing the secret value".
     *
     * @param array<string, mixed> $metadata
     */
    public function updateMetadata(string $identifier, array $metadata): void
    {
        $secret = $this->secretRepository->findByIdentifier($identifier);
        $uid    = $secret?->getUid();
        if (!$secret instanceof Secret || $uid === null) {
            return;
        }

        $this->secretRepository->setMetadata($uid, array_merge($secret->getMetadata(), $metadata));
    }

    /**
     * Whether this adapter uses the stock transactional database repository.
     */
    public function usesLocalRepository(): bool
    {
        return $this->secretRepository instanceof SecretRepository;
    }

    /**
     * @internal see SecretRepository::lockRows()
     */
    public function lockRows(string $identifier): void
    {
        if ($this->secretRepository instanceof SecretRepository) {
            $this->secretRepository->lockRows($identifier);
        }
    }

    /**
     * @internal a registry write whose commit the external adapter can own
     */
    public function standaloneWriteConnection(): ?Connection
    {
        return $this->secretRepository instanceof SecretRepository ? $this->secretRepository->standaloneWriteConnection() : null;
    }

    /**
     * The stock repository must write on the transaction owner's connection.
     */
    public function sharesConnection(Connection $connection): bool
    {
        return $this->secretRepository instanceof SecretRepository && $this->secretRepository->sharesConnection($connection);
    }

    /**
     * The stock repository removes the row and its group rows outright; a
     * custom repository has only its own delete().
     */
    private function discard(Secret $saved): void
    {
        if ($this->secretRepository instanceof SecretRepository) {
            $this->secretRepository->discardNew($saved);

            return;
        }

        $this->secretRepository->delete($saved);
    }
}
