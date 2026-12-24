<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Unit\Hook;

use Netresearch\NrVault\Hook\NewRecordUidHook;
use Netresearch\NrVault\Tests\Unit\TestCase;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use TYPO3\CMS\Core\DataHandling\DataHandler;
use TYPO3\CMS\Core\Schema\TcaSchemaFactory;

#[CoversClass(NewRecordUidHook::class)]
final class NewRecordUidHookTest extends TestCase
{
    /**
     * The insert that follows sets the id again, or fails and leaves none.
     *
     * @param array<string, int> $expected
     */
    #[Test]
    #[DataProvider('writes')]
    public function forgetsTheRecordOfAnEarlierRunBeforeAnInsert(string $status, string $table, array $expected): void
    {
        $dataHandler                  = self::createStub(DataHandler::class);
        $dataHandler->substNEWwithIDs = ['NEW1' => 5, 'NEW2' => 6];

        (new NewRecordUidHook(self::createStub(TcaSchemaFactory::class)))->processDatamap_postProcessFieldArray($status, $table, 'NEW1', [], $dataHandler);

        self::assertSame($expected, $dataHandler->substNEWwithIDs);
    }

    /**
     * @return iterable<string, array{string, string, array<string, int>}>
     */
    public static function writes(): iterable
    {
        yield 'a new secret' => ['new', 'tx_nrvault_secret', ['NEW2' => 6]];
        yield 'an update' => ['update', 'tx_nrvault_secret', ['NEW1' => 5, 'NEW2' => 6]];
        yield 'a table without secrets' => ['new', 'tx_other', ['NEW1' => 5, 'NEW2' => 6]];
    }
}
