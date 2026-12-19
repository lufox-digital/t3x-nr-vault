<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Adapter;

use Netresearch\NrVault\Exception\ConcurrentModificationException;
use Netresearch\NrVault\Exception\SecretNotFoundException;

/**
 * An adapter that can refuse a delete of a secret that changed since the caller
 * read it (#576).
 *
 * {@see \Netresearch\NrVault\Service\VaultService} calls it with the revision it
 * read, in place of `delete()`, for an adapter that implements it. An adapter
 * that does not implement it keeps working: `delete()` deletes whatever the row
 * holds.
 */
interface RevisionAwareDeleteInterface
{
    /**
     * Delete the secret only if it still has the given revision. The adapter
     * compares the revision it reads before anything in an external store is
     * changed, and the delete advances the revision by exactly one, so that the
     * service can restore a failed delete audit entry at the revision plus one.
     * A conflict that only the registry's own conditional delete detects comes
     * after an external adapter destroyed the backing value: the adapter then
     * puts the value back where the row is still the one it read, and a caller
     * may have to verify the backing state.
     *
     * @throws SecretNotFoundException         When the secret is gone or soft-deleted: another process deleted it
     * @throws ConcurrentModificationException When the secret has another revision
     */
    public function deleteAtRevision(string $identifier, int $expectedRevision): void;
}
