<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Functional\Fixtures;

use Closure;

/**
 * Runs a callback once between the vault hooks' look at a submitted record and
 * the write of that record, so a test can make a later step fail.
 */
final class CallbackDataHandlerHook
{
    /** @var (Closure(): void)|null */
    public static ?Closure $beforeWrite = null;

    public function processDatamap_postProcessFieldArray(): void // NOSONAR: TYPO3 DataHandler hook method name (fixed API contract)
    {
        $callback          = self::$beforeWrite;
        self::$beforeWrite = null;
        if ($callback instanceof Closure) {
            $callback();
        }
    }
}
