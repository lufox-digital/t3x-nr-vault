<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Functional\Fixtures;

use Netresearch\NrVault\Domain\Dto\SecretFilters;
use Netresearch\NrVault\Domain\Model\Secret;
use Netresearch\NrVault\Domain\Repository\SecretRepositoryInterface;

/**
 * A repository that is not the stock one, so the registry reports no
 * standalone write connection and the external adapters take the path for
 * custom repositories, split connections and caller-owned transactions
 * (external store first, row second). Every call goes to the real repository.
 */
final readonly class DelegatingSecretRepository implements SecretRepositoryInterface
{
    public function __construct(
        private SecretRepositoryInterface $inner,
    ) {}

    public function findByIdentifier(string $identifier): ?Secret
    {
        return $this->inner->findByIdentifier($identifier);
    }

    public function findByIdentifierIncludingDisabled(string $identifier): ?Secret
    {
        return $this->inner->findByIdentifierIncludingDisabled($identifier);
    }

    public function findByUid(int $uid): ?Secret
    {
        return $this->inner->findByUid($uid);
    }

    public function findByUidIncludingDisabled(int $uid): ?Secret
    {
        return $this->inner->findByUidIncludingDisabled($uid);
    }

    public function exists(string $identifier): bool
    {
        return $this->inner->exists($identifier);
    }

    public function findRevisionByUid(int $uid): ?int
    {
        return $this->inner->findRevisionByUid($uid);
    }

    public function save(Secret $secret, bool $persistGroupRelations = true): Secret
    {
        return $this->inner->save($secret, $persistGroupRelations);
    }

    public function setHidden(int $uid, bool $hidden): void
    {
        $this->inner->setHidden($uid, $hidden);
    }

    public function setMetadata(int $uid, array $metadata): void
    {
        $this->inner->setMetadata($uid, $metadata);
    }

    public function delete(Secret $secret): void
    {
        $this->inner->delete($secret);
    }

    public function findIdentifiers(?SecretFilters $filters = null): array
    {
        return $this->inner->findIdentifiers($filters);
    }

    public function findAllWithFilters(?SecretFilters $filters = null): array
    {
        return $this->inner->findAllWithFilters($filters);
    }

    public function findPaginatedAfterUid(int $afterUid, int $limit): array
    {
        return $this->inner->findPaginatedAfterUid($afterUid, $limit);
    }

    public function findByGroups(array $groupUids): array
    {
        return $this->inner->findByGroups($groupUids);
    }

    public function findExpired(): array
    {
        return $this->inner->findExpired();
    }

    public function findExpiringSoon(int $days): array
    {
        return $this->inner->findExpiringSoon($days);
    }

    public function countAll(): int
    {
        return $this->inner->countAll();
    }

    public function incrementReadCount(int $uid): void
    {
        $this->inner->incrementReadCount($uid);
    }
}
