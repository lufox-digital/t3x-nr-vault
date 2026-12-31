<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Service;

/**
 * What a scan could not check. A scan that reports nothing is only clean when
 * this is empty too.
 *
 * @internal consumed by VaultScanCommand and MigrationController
 */
interface UncheckedColumnsInterface
{
    /**
     * The tables ("table") and columns ("table.column") the last database
     * scan could not read, or "database" when it could not list the tables.
     * The log names the reason.
     *
     * @return list<string>
     */
    public function getUncheckedColumns(): array;
}
