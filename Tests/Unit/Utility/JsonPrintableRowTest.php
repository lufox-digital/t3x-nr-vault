<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Unit\Utility;

use Netresearch\NrVault\Tests\Unit\TestCase;
use Netresearch\NrVault\Utility\JsonPrintableRow;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;

/**
 * Most databases refuse text that is not UTF-8, so the functional tests meet it
 * on SQLite only. Here it is tested for every run.
 */
#[CoversClass(JsonPrintableRow::class)]
final class JsonPrintableRowTest extends TestCase
{
    /**
     * @return iterable<string, array{mixed, mixed, list<string>}>
     */
    public static function valueProvider(): iterable
    {
        yield 'plain text' => ["caf\u{E9}", "caf\u{E9}", []];
        yield 'nothing' => [null, null, []];
        yield 'nested values' => [['a' => [1, 2.5]], ['a' => [1, 2.5]], []];
        yield 'text that is not UTF-8' => ["caf\xe9", "caf\u{FFFD}", ['value']];
        yield 'nested text that is not UTF-8' => [['a' => "caf\xe9"], ['a' => "caf\u{FFFD}"], ['value']];
        yield 'infinite number' => [['weight' => INF], null, ['value']];
    }

    /**
     * @param list<string> $changed
     */
    #[Test]
    #[DataProvider('valueProvider')]
    public function namesEachValueThatItChanged(mixed $value, mixed $printed, array $changed): void
    {
        self::assertSame(
            [['before' => 1, 'value' => $printed, 'after' => 'x'], $changed],
            JsonPrintableRow::from(['before' => 1, 'value' => $value, 'after' => 'x']),
        );
    }
}
