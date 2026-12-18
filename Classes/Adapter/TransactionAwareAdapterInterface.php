<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Adapter;

/**
 * An adapter that can tell whether a database transaction was already open on
 * the connection of the secret registry when it was called.
 *
 * {@see \Netresearch\NrVault\Service\VaultService} repeats an overtaken
 * write once with a fresh read. Inside a caller-owned transaction that repeat
 * would read the same snapshot (REPEATABLE READ) and be overtaken again, so
 * it throws at once there. An adapter that does not implement this interface
 * is taken to own its transaction.
 */
interface TransactionAwareAdapterInterface
{
    /**
     * True while a transaction that this adapter did not open is active on the
     * registry connection.
     */
    public function isRegistryTransactionActive(): bool;
}
