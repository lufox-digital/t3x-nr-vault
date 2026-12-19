<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Adapter;

use Netresearch\NrVault\Attribute\ExtensionPoint;
use Netresearch\NrVault\Domain\Dto\SecretFilters;
use Netresearch\NrVault\Domain\Model\Secret;
use Netresearch\NrVault\Exception\ConcurrentModificationException;

/**
 * Interface for vault storage adapters.
 *
 * Revision contract (#576): the secret row carries a `revision`. {@see store()}
 * of an existing secret writes only if the row still has the revision of the
 * entity handed in, advances it by one, returns the entity at the advanced
 * revision and throws {@see ConcurrentModificationException} when the row has
 * another revision. An external adapter checks the revision before it writes to
 * the external store, so a write that was overtaken changes nothing there. An
 * adapter that cannot report the revision of its own write may return the
 * entity it was given: the service then takes it that the write advanced by
 * exactly one, and the adapter must have done so. {@see delete()} given an
 * expected revision deletes only a secret that still has it, throws
 * {@see ConcurrentModificationException} otherwise, before it changes anything
 * in an external store, and advances the revision by exactly one, so the service
 * takes a failed delete audit entry back at the revision plus one.
 */
#[ExtensionPoint]
interface VaultAdapterInterface
{
    /**
     * Get the adapter identifier.
     *
     * @return string e.g., "local", "hashicorp", "aws"
     */
    public function getIdentifier(): string;

    /**
     * Check if the adapter is available and configured.
     */
    public function isAvailable(): bool;

    /**
     * Store a secret. Returns the persisted instance; on INSERT this
     * carries the newly-assigned UID (the input has uid=null), on
     * UPDATE it is the entity at the advanced revision. Callers that dispatch
     * events about the just-stored secret MUST use the return value so
     * downstream consumers see the populated UID.
     *
     * `$persistGroupRelations` declares whether the group tiers carried by
     * `$secret` are authoritative for this write. Pass `false` when they
     * were merely round-tripped from a read that may not have seen the
     * record's complete relations — the stored tiers are then left exactly
     * as they are instead of being replaced with an incomplete list.
     */
    public function store(Secret $secret, bool $persistGroupRelations = true): Secret;

    /**
     * Retrieve a secret by identifier.
     *
     * Honours the storage backend's availability flag: a disabled secret is
     * NOT returned here, which is how disabling revokes access to the value
     * everywhere at once.
     */
    public function retrieve(string $identifier): ?Secret;

    /**
     * Retrieve a secret by identifier INCLUDING a disabled one.
     *
     * The administrative counterpart of {@see retrieve()}, for the operations
     * that must still reach a disabled secret — re-enabling, rotating,
     * deleting it, showing its metadata. A secret removed for good (soft
     * delete) stays invisible.
     *
     * Callers on a path that returns plaintext MUST use `retrieve()`: the
     * whole effect of disabling a secret is that this lookup and that one give
     * different answers.
     */
    public function retrieveIncludingDisabled(string $identifier): ?Secret;

    /**
     * Set a secret's availability, addressed by UID.
     *
     * The targeted counterpart of {@see store()} for the availability flag
     * alone: the backend writes that flag (and its record timestamp), nothing
     * else. The distinction is not cosmetic — `store()` persists every scalar
     * field of the entity handed to it, so a value or read-count update that
     * committed since that entity was read would be overwritten with the stale
     * copy. An availability change must not do that: it changes nothing but
     * whether the secret is in service.
     */
    public function setHidden(int $uid, bool $hidden): void;

    /**
     * Delete a secret.
     *
     * @param int|null $expectedRevision The revision the caller read; null deletes whatever the row holds now
     *
     * @throws ConcurrentModificationException When the secret has another revision
     */
    public function delete(string $identifier, ?int $expectedRevision = null): void;

    /**
     * Check if secret exists.
     */
    public function exists(string $identifier): bool;

    /**
     * List all secret identifiers.
     *
     * @return string[]
     */
    public function list(?SecretFilters $filters = null): array;

    /**
     * List all secrets matching filters with groups batch-loaded.
     *
     * @return Secret[]
     */
    public function listSecrets(?SecretFilters $filters = null): array;

    /**
     * Get metadata for a secret without decrypting value.
     *
     * @return array<string, mixed>|null
     */
    public function getMetadata(string $identifier): ?array;

    /**
     * Merge into a secret's metadata without changing the secret value.
     *
     * "Without changing the value" is a requirement on the write, not just a
     * description of the arguments: an implementation that persists a whole
     * entity to change one column restores the envelope, version and read
     * counters from the read it started with, undoing anything that committed
     * in between. Write the metadata alone — see {@see setHidden()} for the
     * same rule on the availability flag.
     *
     * @param array<string, mixed> $metadata
     */
    public function updateMetadata(string $identifier, array $metadata): void;

    /**
     * Increment read count and update last_read_at atomically.
     */
    public function incrementReadCount(int $uid): void;
}
