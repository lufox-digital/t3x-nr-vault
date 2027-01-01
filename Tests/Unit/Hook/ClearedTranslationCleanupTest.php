<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Unit\Hook;

use Doctrine\DBAL\Result;
use Netresearch\NrVault\Hook\ClearedTranslationCleanup;
use Netresearch\NrVault\Hook\PendingSecretPersister;
use Netresearch\NrVault\Hook\VaultFailureReporter;
use Netresearch\NrVault\Hook\WorkspaceVersionLookup;
use Netresearch\NrVault\Service\VaultServiceInterface;
use Netresearch\NrVault\Tests\Unit\TestCase;
use Netresearch\NrVault\Utility\TranslationSharedSecretResolver;
use Netresearch\NrVault\Utility\VaultFieldResolver;
use PHPUnit\Framework\Attributes\AllowMockObjectsWithoutExpectations;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use Psr\Log\LoggerInterface;
use TYPO3\CMS\Core\Database\Connection;
use TYPO3\CMS\Core\Database\ConnectionPool;
use TYPO3\CMS\Core\Database\Query\Expression\ExpressionBuilder;
use TYPO3\CMS\Core\Database\Query\QueryBuilder;
use TYPO3\CMS\Core\DataHandling\DataHandler;
use TYPO3\CMS\Core\Messaging\FlashMessageService;
use TYPO3\CMS\Core\Schema\TcaSchemaFactory;

/**
 * A save that runs beside the cleanup. What is emptied is covered against real
 * rows by FormerTranslationSecretTest and TranslationStateSecretTest.
 */
#[CoversClass(ClearedTranslationCleanup::class)]
#[AllowMockObjectsWithoutExpectations]
final class ClearedTranslationCleanupTest extends TestCase
{
    private const TABLE = 'tx_translated';

    private const LIVE = '01937b6e-4b6c-7abc-8def-0123456789ab';

    protected function setUp(): void
    {
        parent::setUp();

        $GLOBALS['TCA'][self::TABLE]['ctrl'] = ['versioningWS' => true, 'transOrigPointerField' => 'l10n_parent'];
    }

    protected function tearDown(): void
    {
        unset($GLOBALS['TCA'][self::TABLE]);

        parent::tearDown();
    }

    /**
     * @return iterable<string, array{int, list<array{int, int}>}>
     */
    public static function changedRows(): iterable
    {
        yield 'the version still holds the secret' => [1, [[7, 70]]];
        yield 'another save changed the version' => [0, []];
    }

    /**
     * @param list<array{int, int}> $expected live uid and version uid of each recorded clear
     */
    #[Test]
    #[DataProvider('changedRows')]
    public function aClearIsRecordedOnlyForAVersionThatWasEmptied(int $changed, array $expected): void
    {
        $result = self::createStub(Result::class);
        $result->method('fetchAllAssociative')->willReturn([['uid' => 70, 't3ver_oid' => 7, 'api_token' => self::LIVE]]);
        $result->method('fetchOne')->willReturn(self::LIVE);
        $queryBuilder = self::createStub(QueryBuilder::class);
        foreach (['select', 'from', 'where', 'andWhere', 'orderBy'] as $method) {
            $queryBuilder->method($method)->willReturnSelf();
        }

        $queryBuilder->method('expr')->willReturn(self::createStub(ExpressionBuilder::class));
        $queryBuilder->method('executeQuery')->willReturn($result);
        $connection = self::createStub(Connection::class);
        $connection->method('update')->willReturn($changed);
        $connection->method('transactional')->willReturnCallback(static fn (callable $work): mixed => $work($connection));
        $pool = self::createStub(ConnectionPool::class);
        $pool->method('getQueryBuilderForTable')->willReturn($queryBuilder);
        $pool->method('getConnectionForTable')->willReturn($connection);
        $vaultService = self::createStub(VaultServiceInterface::class);
        $logger       = self::createStub(LoggerInterface::class);
        $subject      = new ClearedTranslationCleanup(
            $pool,
            $vaultService,
            new TranslationSharedSecretResolver($pool, new VaultFieldResolver($vaultService, self::createStub(TcaSchemaFactory::class), $logger)),
            new WorkspaceVersionLookup($pool),
            new PendingSecretPersister($vaultService, self::createStub(FlashMessageService::class)),
            new VaultFailureReporter($logger),
        );
        $recorded    = [];
        $dataHandler = self::createStub(DataHandler::class);

        $subject->collect($dataHandler, self::TABLE, 'api_token', self::LIVE, 5, 1, false, [
            'live'   => self::LIVE,
            'record' => static function (int $liveUid, int $versionUid) use (&$recorded): void {
                $recorded[] = [$liveUid, $versionUid];
            },
        ]);
        $subject->settle($dataHandler);

        self::assertSame($expected, $recorded);
    }
}
