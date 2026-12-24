<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Exception;

use RuntimeException;
use Throwable;

/**
 * A change of the vault is saved and audited, but a listener of its event
 * threw. The previous exception is the listener's. Its message is not part of
 * this one, which reaches editors: it can hold details of another extension.
 *
 * Not a {@see VaultException}: a caller that catches those treats the change as
 * failed, and repeating or undoing a saved change would be wrong.
 */
final class MutationNotificationException extends RuntimeException
{
    public static function forListenerFailure(Throwable $cause): self
    {
        return new self(
            'The vault change was saved, but a listener of its event failed. The log names the exception.',
            1798052401,
            $cause,
        );
    }
}
