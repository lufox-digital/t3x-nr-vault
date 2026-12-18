<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Adapter;

/**
 * An adapter that can say which revision a secret's row has right now.
 *
 * {@see \Netresearch\NrVault\Service\VaultService} reads it after a write to
 * learn the revision that write left, so the compensation of a failed audit
 * entry restores at the revision the row really has: a repository may advance
 * it by more than the one step the contract names. An adapter without it keeps
 * the contract's one step.
 */
interface RevisionAwareAdapterInterface
{
    /**
     * The revision of the row with this UID, a disabled or soft-deleted row
     * included; null when no such row exists.
     */
    public function currentRevision(int $uid): ?int;
}
