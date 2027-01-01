<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Unit\Hook;

/**
 * One query on {@see RecordTables}.
 */
final class RecordQuery
{
    public const COUNT = 'COUNT(*)';

    public string $table = '';

    /** @var list<string> */
    public array $columns = [];

    /** @var list<string> names of conditions that all have to hold */
    public array $conditions = [];

    /** @var list<string> a row with one of these columns set is left out, as by the default restrictions */
    public array $leavesOut = ['deleted', 'hidden'];

    public bool $newestFirst = false;
}
