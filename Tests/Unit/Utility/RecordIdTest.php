<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Unit\Utility;

use Netresearch\NrVault\Tests\Unit\TestCase;
use Netresearch\NrVault\Utility\RecordId;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use TYPO3\CMS\Core\DataHandling\DataHandler;

#[CoversClass(RecordId::class)]
final class RecordIdTest extends TestCase
{
    #[Test]
    #[DataProvider('ids')]
    public function readsAnIdAsCoreDoes(string|int $id, bool $isNew, int $uid): void
    {
        self::assertSame($isNew, RecordId::isNew($id));
        self::assertSame($uid, RecordId::uidOf($id));
    }

    /**
     * @return iterable<string, array{string|int, bool, int}>
     */
    public static function ids(): iterable
    {
        yield 'a uid' => [5, false, 5];
        yield 'a uid as a string' => ['5', false, 5];
        yield 'zero' => [0, false, 0];
        yield 'a negative number' => [-5, false, 0];
        yield 'a new record' => ['NEW5', true, 0];
        yield 'a word' => ['5th', true, 0];
        yield 'a decimal' => ['5.0', true, 0];
        yield 'an exponent' => ['5e0', true, 0];
        yield 'a leading zero' => ['05', true, 0];
        yield 'a space before' => [' 5', true, 0];
        yield 'a space behind' => ['5 ', true, 0];
        yield 'a sign' => ['+5', true, 0];
        yield 'empty' => ['', true, 0];
    }

    /**
     * @param array<string, int>    $uids
     * @param array<string, string> $tables
     */
    #[Test]
    #[DataProvider('writes')]
    public function namesOnlyARecordCoreHasWritten(string $status, string|int $id, array $uids, array $tables, int $expected): void
    {
        $dataHandler                  = self::createStub(DataHandler::class);
        $dataHandler->substNEWwithIDs = $uids;
        /** @phpstan-ignore property.internal */
        $dataHandler->substNEWwithIDs_table = $tables;

        self::assertSame($expected, RecordId::writtenUid($status, 'tx_test', $id, $dataHandler));
    }

    /**
     * @return iterable<string, array{string, string|int, array<string, int>, array<string, string>, int}>
     */
    public static function writes(): iterable
    {
        yield 'an update' => ['update', 5, [], [], 5];
        yield 'a new record' => ['new', 'NEW1', ['NEW1' => 7], ['NEW1' => 'tx_test'], 7];
        yield 'a new record core has not created' => ['new', 'NEW1', [], [], 0];
        yield 'one with a number in its id' => ['new', '5.0', [], [], 0];
        yield 'a record of another table' => ['new', 'NEW1', ['NEW1' => 7], ['NEW1' => 'pages'], 0];
    }

    #[Test]
    #[DataProvider('commandValues')]
    public function castsAUidInACommandAsCoreDoes(mixed $value, int $uid): void
    {
        self::assertSame($uid, RecordId::uidOfCommandValue($value));
    }

    /**
     * @return iterable<string, array{mixed, int}>
     */
    public static function commandValues(): iterable
    {
        yield 'a uid' => [5, 5];
        yield 'a string' => ['5', 5];
        yield 'with letters behind' => ['5x', 5];
        yield 'a decimal' => ['5.7', 5];
        yield 'nothing' => [null, 0];
        yield 'an empty array' => [[], 0];
        yield 'an array' => [[5], 1];
    }
}
