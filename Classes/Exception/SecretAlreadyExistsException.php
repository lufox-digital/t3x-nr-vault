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
 * Thrown by a create-only write when a secret already holds the identifier.
 */
final class SecretAlreadyExistsException extends VaultException
{
    public static function forIdentifier(string $identifier, ?Throwable $previous = null): self
    {
        return new self(
            sprintf('A secret with identifier "%s" already exists', $identifier),
            1797544801,
            $previous,
        );
    }
}
