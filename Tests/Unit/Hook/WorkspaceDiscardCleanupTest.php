<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Unit\Hook;

use Doctrine\DBAL\Result;
use Generator;
use Netresearch\NrVault\Hook\VaultFailureReporter;
use Netresearch\NrVault\Hook\WorkspaceDiscardCleanup;
use Netresearch\NrVault\Hook\WorkspaceVersionLookup;
use Netresearch\NrVault\Service\VaultServiceInterface;
use Netresearch\NrVault\Tests\Unit\TestCase;
use Netresearch\NrVault\Tests\Unit\Traits\ReusedObjectIdTrait;
use Netresearch\NrVault\Utility\TranslationSharedSecretResolver;
use Netresearch\NrVault\Utility\VaultFieldResolver;
use PHPUnit\Framework\Attributes\AllowMockObjectsWithoutExpectations;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\MockObject\MockObject;
use Psr\Log\LoggerInterface;
use TYPO3\CMS\Core\Database\ConnectionPool;
use TYPO3\CMS\Core\Database\Query\QueryBuilder;
use TYPO3\CMS\Core\DataHandling\DataHandler;
use TYPO3\CMS\Core\Schema\TcaSchemaFactory;

/**
 * The contract the hooks rely on. The whole discard path, through
 * DataHandlerHook, is covered by DataHandlerHookTest and
 * WorkspaceDiscardVaultSecretTest.
 */
#[CoversClass(WorkspaceDiscardCleanup::class)]
#[AllowMockObjectsWithoutExpectations]
final class WorkspaceDiscardCleanupTest extends TestCase
{
    use ReusedObjectIdTrait;

    private const TABLE = 'tx_test';

    private const FIELDS = ['api_key', 'api_token'];

    private const EXISTING_UUID = '01937b6e-4b6c-7abc-8def-0123456789ab';

    private const SECOND_UUID = '01937b6e-4b6c-7abc-8def-0123456789ac';

    private const VERSION_ROW = ['uid' => 9, 't3ver_wsid' => 1, 'api_key' => self::EXISTING_UUID];

    private VaultServiceInterface&MockObject $vaultService;

    private ConnectionPool&MockObject $connectionPool;

    private DataHandler&MockObject $dataHandler;

    private WorkspaceDiscardCleanup $subject;

    /** Holder lookups made so far. */
    private int $holderLookups = 0;

    protected function setUp(): void
    {
        parent::setUp();

        $GLOBALS['TCA'][self::TABLE]['ctrl'] = ['versioningWS' => true];

        $this->vaultService         = $this->createMock(VaultServiceInterface::class);
        $this->connectionPool       = $this->createMock(ConnectionPool::class);
        $this->dataHandler          = $this->createMock(DataHandler::class);
        $this->dataHandler->BE_USER = $this->createMockBackendUser();

        $this->dataHandler->BE_USER->workspace = 1;

        $this->subject = new WorkspaceDiscardCleanup(
            $this->vaultService,
            new TranslationSharedSecretResolver(
                $this->connectionPool,
                new VaultFieldResolver(
                    $this->vaultService,
                    $this->createMock(TcaSchemaFactory::class),
                    $this->createMock(LoggerInterface::class),
                ),
            ),
            new WorkspaceVersionLookup($this->connectionPool),
            new VaultFailureReporter($this->createMock(LoggerInterface::class)),
            new VaultFieldResolver(
                $this->vaultService,
                $this->createMock(TcaSchemaFactory::class),
                $this->createMock(LoggerInterface::class),
            ),
        );
    }

    #[Test]
    public function settleDeletesACollectedSecretNoRowHoldsExactlyOnce(): void
    {
        $this->stubQueries(holders: 0);
        $this->vaultService->expects(self::once())->method('delete')->with(self::EXISTING_UUID, 'Workspace version discarded');

        $this->subject->beginCommand($this->dataHandler);
        $this->subject->collect(self::TABLE, 9, self::VERSION_ROW, self::FIELDS);
        $this->subject->endCommand($this->dataHandler);
        $this->subject->settle($this->dataHandler);
        $this->subject->settle($this->dataHandler);
    }

    #[Test]
    public function settleKeepsASecretARowStillHolds(): void
    {
        $this->stubQueries(holders: 1);
        $this->vaultService->expects(self::never())->method('delete');

        $this->subject->beginCommand($this->dataHandler);
        $this->subject->collect(self::TABLE, 9, self::VERSION_ROW, self::FIELDS);
        $this->subject->settle($this->dataHandler);

        self::assertSame(1, $this->holderLookups);
    }

    #[Test]
    public function aDiscardOutsideACommandIsNotCollected(): void
    {
        $this->stubQueries(holders: 0);
        $this->vaultService->expects(self::never())->method('delete');

        $this->subject->beginCommand($this->dataHandler);
        $this->subject->endCommand($this->dataHandler);
        $this->subject->collect(self::TABLE, 9, self::VERSION_ROW, self::FIELDS);
        $this->subject->settle($this->dataHandler);
    }

    #[Test]
    public function aTableWithoutVaultFieldsLooksUpNoVersion(): void
    {
        $this->connectionPool->expects(self::never())->method('getQueryBuilderForTable');

        $this->subject->beginCommand($this->dataHandler);
        $this->subject->collect(self::TABLE, 7, ['uid' => 7, 't3ver_wsid' => 0], []);
    }

    #[Test]
    public function resetDropsTheCandidatesOfThatDataHandlerOnly(): void
    {
        $this->stubQueries(holders: 0);
        $other = $this->createMock(DataHandler::class);
        $this->vaultService->expects(self::once())->method('delete')->with(self::SECOND_UUID);

        $this->subject->beginCommand($this->dataHandler);
        $this->subject->collect(self::TABLE, 9, self::VERSION_ROW, self::FIELDS);
        $this->subject->beginCommand($other);
        $this->subject->collect(self::TABLE, 10, ['uid' => 10, 't3ver_wsid' => 1, 'api_token' => self::SECOND_UUID], self::FIELDS);

        $this->subject->reset($this->dataHandler);
        $this->subject->settle($this->dataHandler);
        $this->subject->settle($other);
    }

    /**
     * A command that threw is never ended. A DataHandler that is gone leaves
     * no candidate to a later one with the same object id.
     */
    #[Test]
    public function aNewDataHandlerInheritsNoCandidateFromAFreedOneWithTheSameObjectId(): void
    {
        $this->stubQueries(holders: 0);
        $this->vaultService->expects(self::never())->method('delete');

        $reused = $this->dataHandlerWithTheObjectIdOfAFreedOne(function (DataHandler $freed): void {
            $this->subject->beginCommand($freed);
            $this->subject->collect(self::TABLE, 9, self::VERSION_ROW, self::FIELDS);
        }, $this->dataHandler->BE_USER);

        $this->subject->settle($reused);
    }

    /**
     * The nested command threw and its DataHandler is gone: a discard belongs
     * to the outer command, which still runs.
     */
    #[Test]
    public function aDiscardAfterANestedCommandThrewBelongsToTheOuterCommand(): void
    {
        $this->stubQueries(holders: 0);
        $this->vaultService->expects(self::once())->method('delete')->with(self::EXISTING_UUID);

        $this->subject->beginCommand($this->dataHandler);
        $this->dataHandlerWithTheObjectIdOfAFreedOne(function (DataHandler $freed): void {
            $this->subject->beginCommand($freed);
        }, $this->dataHandler->BE_USER);
        $this->subject->collect(self::TABLE, 9, self::VERSION_ROW, self::FIELDS);

        $this->subject->settle($this->dataHandler);
    }

    #[Test]
    public function secretsOfADiscardedPlaceholderAreLookedUpOneAtATime(): void
    {
        $this->stubQueries(holders: 0, version: [
            'uid'         => 9,
            't3ver_state' => 2,
            'api_key'     => self::EXISTING_UUID,
            'api_token'   => self::SECOND_UUID,
        ]);

        $secrets = $this->subject->secretsOfDiscardedPlaceholder(self::TABLE, ['uid' => 7], self::FIELDS, $this->dataHandler);
        self::assertInstanceOf(Generator::class, $secrets);

        self::assertSame(['api_key', self::EXISTING_UUID], [$secrets->key(), $secrets->current()]);
        self::assertSame(1, $this->holderLookups, 'A refusal at the first secret must not depend on the second lookup');

        $secrets->next();
        self::assertSame(['api_token', self::SECOND_UUID], [$secrets->key(), $secrets->current()]);
    }

    #[Test]
    public function aPlaceholderSharingTheLiveSecretNamesNothing(): void
    {
        $this->stubQueries(holders: 0, version: ['uid' => 9, 't3ver_state' => 2, 'api_key' => self::EXISTING_UUID]);

        $secrets = $this->subject->secretsOfDiscardedPlaceholder(
            self::TABLE,
            ['uid' => 7, 'api_key' => self::EXISTING_UUID],
            self::FIELDS,
            $this->dataHandler,
        );

        self::assertSame([], [...$secrets]);
    }

    /**
     * @param array<string, mixed>|null $version the row a version lookup returns
     */
    private function stubQueries(int $holders, ?array $version = null): void
    {
        $result = $this->createMock(Result::class);
        $result->method('fetchAssociative')->willReturn($version ?? false);
        $result->method('fetchOne')->willReturnCallback(function () use ($holders): int {
            ++$this->holderLookups;

            return $holders;
        });

        $queryBuilder = $this->createMock(QueryBuilder::class);
        foreach (['select', 'count', 'from', 'where', 'andWhere'] as $method) {
            $queryBuilder->method($method)->willReturnSelf();
        }

        $queryBuilder->method('executeQuery')->willReturn($result);

        $this->connectionPool->method('getQueryBuilderForTable')->willReturn($queryBuilder);
    }
}
