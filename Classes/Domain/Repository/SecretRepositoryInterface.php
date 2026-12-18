<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Domain\Repository;

use Netresearch\NrVault\Domain\Dto\SecretFilters;
use Netresearch\NrVault\Domain\Model\Secret;

/**
 * Interface for secret repository operations.
 *
 * Revision contract (#576): every row has a `revision` that counts its writes.
 * {@see save()} of an existing row writes it only if the row still has the
 * revision of the entity handed in, advances it by exactly one, returns the
 * entity with the advanced revision, and throws
 * {@see \Netresearch\NrVault\Exception\ConcurrentModificationException} when
 * the row has another revision. {@see delete()} does the same: it soft-deletes
 * only the revision of the entity handed in, advances it by one and throws the
 * same exception when the row has another one. {@see setHidden()} and
 * {@see setMetadata()} advance it by one without comparing. Reading the
 * counters does not touch it. {@see findRevisionByUid()} reports it, also for a
 * soft-deleted row. The entity {@see save()} returns carries the revision the
 * write produced, so a repository that advances by more than one step still
 * works for a save. For {@see delete()}, which returns nothing, the service
 * assumes one step.
 */
interface SecretRepositoryInterface
{
    public function findByIdentifier(string $identifier): ?Secret;

    /**
     * Resolve a secret by identifier INCLUDING one that is disabled
     * (`hidden = 1`), which {@see findByIdentifier()} deliberately cannot see.
     *
     * Reserved for administrative operations that must still reach a disabled
     * record — re-enabling, rotation, deletion, metadata display. Soft-deleted
     * records stay invisible here; only the enable columns are given up. Never
     * use this on a path that returns plaintext: disabling a secret revokes
     * access precisely because the enable-column restriction removes it from
     * the read path's query.
     */
    public function findByIdentifierIncludingDisabled(string $identifier): ?Secret;

    public function findByUid(int $uid): ?Secret;

    /**
     * Resolve a secret by UID INCLUDING one that is disabled (`hidden = 1`),
     * which {@see findByUid()} deliberately cannot see.
     *
     * Reserved for the write-path guards that must judge a record they are
     * about to change or remove — `SecretTcaHook` resolves its DataHandler
     * target through this method, because a guard blind to a disabled record
     * does not refuse the operation, it lets core perform it ungated.
     * Soft-deleted records stay invisible here; only the enable columns are
     * given up. Never use this on a path that returns plaintext: disabling a
     * secret revokes access precisely because the enable-column restriction
     * removes it from the read path's query.
     */
    public function findByUidIncludingDisabled(int $uid): ?Secret;

    public function exists(string $identifier): bool;

    /**
     * The revision a row currently has, by UID, INCLUDING a disabled row and a
     * soft-deleted one; null when no such row exists at all.
     *
     * Soft-deleted rows are visible here because the compensation of a failed
     * delete audit restores exactly such a row, and a write that checks the
     * revision before it touches an external store must be able to tell "the
     * row was deleted and is being restored" from "somebody else changed it".
     * Never use this to read a secret.
     *
     * It is a locking read where the platform has one (FOR UPDATE on MySQL,
     * MariaDB and PostgreSQL): inside a caller-owned REPEATABLE READ
     * transaction a plain SELECT would answer from the snapshot, and the check
     * would pass for a row changed since.
     */
    public function findRevisionByUid(int $uid): ?int;

    /**
     * Persist the Secret. Returns the (possibly new) Secret instance.
     * On INSERT, the returned instance carries the freshly-assigned
     * UID; on UPDATE, it is the entity at the advanced revision. Callers must
     * use the return value if they need the populated UID — the input
     * is readonly and cannot be mutated in place.
     *
     * `$persistGroupRelations` declares whether the entity's two group
     * tiers are authoritative for this write. With `false` the record
     * keeps the tiers it already has: neither the MM relation rows nor the
     * `allowed_groups`/`write_groups` columns mirroring their count are
     * touched. Callers pass `false` when the tiers were only round-tripped
     * from a read that may not have seen the record's complete relations.
     */
    public function save(Secret $secret, bool $persistGroupRelations = true): Secret;

    /**
     * Set a record's availability (the `hidden` column) without round-tripping
     * the entity: one targeted UPDATE of that column plus `tstamp`, addressed
     * by UID.
     *
     * Deliberately not expressed as {@see save()} of a Secret whose flag was
     * flipped. That writes every scalar column from an entity read moments
     * earlier, so a value rotation or read-count increment committed in
     * between would be silently restored to its stale state by a call that
     * only changes availability.
     */
    public function setHidden(int $uid, bool $hidden): void;

    /**
     * Set a record's metadata (the `metadata` column) without round-tripping
     * the entity: one targeted UPDATE of that column plus `tstamp`, addressed
     * by UID. Absolute, not merging — the caller decides what the column ends
     * up holding.
     *
     * The sibling of {@see setHidden()}, and for the same reason: routing a
     * metadata change through {@see save()} would write the envelope, the
     * version and the read counters back from an entity read moments earlier,
     * discarding whatever committed in between.
     *
     * @param array<string, mixed> $metadata
     */
    public function setMetadata(int $uid, array $metadata): void;

    public function delete(Secret $secret): void;

    /**
     * @return list<string>
     */
    public function findIdentifiers(?SecretFilters $filters = null): array;

    /**
     * Find all secrets matching filters with groups batch-loaded.
     *
     * @return Secret[]
     */
    public function findAllWithFilters(?SecretFilters $filters = null): array;

    /**
     * Find a window of active secrets ordered by UID, for memory-bounded
     * batch processing. Returns up to `$limit` secrets whose UID is
     * strictly greater than `$afterUid`. An empty result signals the end
     * of the table.
     *
     * @return Secret[]
     */
    public function findPaginatedAfterUid(int $afterUid, int $limit): array;

    /**
     * Find all secrets accessible by specific groups.
     *
     * @param int[] $groupUids
     *
     * @return Secret[]
     */
    public function findByGroups(array $groupUids): array;

    /**
     * Find expired secrets.
     *
     * @return Secret[]
     */
    public function findExpired(): array;

    /**
     * Find secrets expiring within given days.
     *
     * @return Secret[]
     */
    public function findExpiringSoon(int $days): array;

    /**
     * Count all active secrets.
     */
    public function countAll(): int;

    /**
     * Increment read count and update last_read_at atomically.
     */
    public function incrementReadCount(int $uid): void;
}
