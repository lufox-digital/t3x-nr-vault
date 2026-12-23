<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Unit\Utility;

use FilesystemIterator;
use Netresearch\NrVault\Tests\Unit\TestCase;
use Netresearch\NrVault\Utility\RecordId;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use RecursiveDirectoryIterator;
use RecursiveIteratorIterator;
use SplFileInfo;
use TYPO3\CMS\Core\DataHandling\DataHandler;

#[CoversClass(RecordId::class)]
final class RecordIdTest extends TestCase
{
    /** Code that decides itself what an id or a submitted pointer means. */
    private const OWN_READING = '/(?:is_numeric|is_int|ctype_digit|intval)\((?:\(string\) )?\$(?:id|submitted)\)|str_starts_with\(\(string\) \$id|canBeInterpretedAsInteger|= [^;]*substNEWwithIDs\[/';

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
    #[DataProvider('pointers')]
    public function readsAPointerAsCoreDoes(mixed $value, int $uid): void
    {
        self::assertSame($uid, RecordId::uidOfPointer($value));
    }

    /**
     * @return iterable<string, array{mixed, int}>
     */
    public static function pointers(): iterable
    {
        yield 'a uid' => [5, 5];
        yield 'a string' => ['5', 5];
        yield 'with a table' => ['tx_my_table_5', 5];
        yield 'a new record' => ['NEW5', 0];
        yield 'a new record with an underscore' => ['NEW_5', 0];
        yield 'a decimal' => ['5.0', 0];
        yield 'zero' => ['0', 0];
        yield 'empty' => ['', 0];
        yield 'nothing' => [null, 0];
        yield 'an array' => [[5], 0];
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

    /**
     * A hook that reads an id on its own can mean another record than core.
     */
    #[Test]
    public function noOtherClassReadsAnIdOnItsOwn(): void
    {
        $found = [];
        $files = new RecursiveIteratorIterator(new RecursiveDirectoryIterator(dirname(__DIR__, 3) . '/Classes', FilesystemIterator::SKIP_DOTS));
        /** @var SplFileInfo $file */
        foreach ($files as $file) {
            if ($file->getExtension() !== 'php' || $file->getFilename() === 'RecordId.php') {
                continue;
            }

            $lines = file($file->getPathname());
            self::assertIsArray($lines);
            foreach ($lines as $number => $line) {
                if (preg_match(self::OWN_READING, $line) === 1) {
                    $found[] = $file->getFilename() . ':' . ($number + 1) . ' ' . trim($line);
                }
            }
        }

        self::assertSame([], $found, 'Use RecordId instead');
    }

    #[Test]
    #[DataProvider('ownReadings')]
    public function theSearchFindsAnOwnReading(string $line, bool $isFound): void
    {
        self::assertSame($isFound ? 1 : 0, preg_match(self::OWN_READING, $line));
    }

    /**
     * @return iterable<string, array{string, bool}>
     */
    public static function ownReadings(): iterable
    {
        yield 'numeric' => ['if (!is_numeric($id)) {', true];
        yield 'numeric, cast first' => ['is_numeric((string) $id)', true];
        yield 'a prefix' => ['str_starts_with((string) $id, "NEW")', true];
        yield 'core reading' => ['MathUtility::canBeInterpretedAsInteger($id)', true];
        yield 'digits' => ['ctype_digit($id)', true];
        yield 'a new uid' => ['$uid = $dataHandler->substNEWwithIDs[$id] ?? $id;', true];
        yield 'a submitted pointer' => ['is_numeric($submitted)', true];
        yield 'the nested copy of core, whose ids core makes' => ['&& str_starts_with($id, "NEW")', false];
        yield 'a column of a row' => ['is_numeric($row["uid"] ?? null)', false];
        yield 'the shared class' => ['RecordId::uidOf($id)', false];
        yield 'forgetting an id' => ['unset($dataHandler->substNEWwithIDs[$id]);', false];
    }
}
