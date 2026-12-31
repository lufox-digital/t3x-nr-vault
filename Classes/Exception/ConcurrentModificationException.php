<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Exception;

use Throwable;

use function sprintf;

/**
 * Thrown when a write is based on a state of the secret that another write has
 * replaced since it was read: a store, rotation or other update of a secret
 * that changed, was disabled or was deleted in between.
 *
 * Nothing of the refused write was applied. Reading the secret again and
 * repeating the write is safe.
 *
 * Inside a transaction of the caller, the database can have ended that
 * transaction with everything the caller wrote in it. The caller then has to
 * roll back and repeat the whole transaction, not the single call.
 */
final class ConcurrentModificationException extends VaultException
{
    public static function forIdentifier(string $identifier, ?Throwable $previous = null): self
    {
        return new self(
            sprintf('The secret "%s" was changed by another write since it was read; nothing was written. Read it again and repeat the write.', $identifier),
            1797544803,
            $previous,
        );
    }
}
