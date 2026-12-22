<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Functional\Hook\Fixtures;

use LogicException;

/**
 * A DataHandler hook of another extension that refuses every record update
 * and throws inside every command.
 */
final class RefusingHook
{
    public const THROWN_CODE = 1797976301;

    public function checkRecordUpdateAccess(): bool
    {
        return false;
    }

    public function processCmdmap(): never
    {
        throw new LogicException('Synthetic failure of another hook', self::THROWN_CODE);
    }
}
