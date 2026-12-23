<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Utility;

/**
 * Identifiers that a row may get back although its table does not show them:
 * the row was changed for a step that is not finished.
 *
 * @internal
 */
interface PreparedValuesInterface
{
    /**
     * Whether a row of the table may get this identifier back in this column.
     *
     * @param list<int> $excluding uids that do not count
     */
    public function holds(string $table, string $column, string $identifier, array $excluding = []): bool;
}
