<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Unit\Hook;

use Doctrine\DBAL\Result;
use Netresearch\NrVault\Exception\SecretNotFoundException;
use Netresearch\NrVault\Exception\VaultException;
use Netresearch\NrVault\Hook\RecordDeleteCleanup;
use Netresearch\NrVault\Hook\VaultFailureReporter;
use Netresearch\NrVault\Service\VaultServiceInterface;
use Netresearch\NrVault\Tests\Unit\TestCase;
use Netresearch\NrVault\Utility\TranslationSharedSecretResolver;
use Netresearch\NrVault\Utility\VaultFieldResolver;
use PHPUnit\Framework\Attributes\AllowMockObjectsWithoutExpectations;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\MockObject\MockObject;
use Psr\Log\LoggerInterface;
use ReflectionClass;
use RuntimeException;
use TYPO3\CMS\Core\Database\ConnectionPool;
use TYPO3\CMS\Core\Database\Query\Expression\ExpressionBuilder;
use TYPO3\CMS\Core\Database\Query\QueryBuilder;
use TYPO3\CMS\Core\DataHandling\DataHandler;
use TYPO3\CMS\Core\Schema\TcaSchemaFactory;

use function array_shift;

/**
 * The contract the hooks rely on. The whole delete path, through core, is
 * covered by RecordDeleteRefusedByCoreTest.
 */
#[CoversClass(RecordDeleteCleanup::class)]
#[AllowMockObjectsWithoutExpectations]
final class RecordDeleteCleanupTest extends TestCase
{
    private const TABLE = 'tx_test';

    private const EXISTING_UUID = '01937b6e-4b6c-7abc-8def-0123456789ab';

    private const SECOND_UUID = '01937b6e-4b6c-7abc-8def-0123456789ac';

    private VaultServiceInterface&MockObject $vaultService;

    private DataHandler&MockObject $dataHandler;

    private RecordDeleteCleanup $subject;

    /**
     * The counts the queries return, in the order they run: first whether the
     * record is live, then one holder lookup per secret.
     *
     * @var list<mixed>
     */
    private array $counts = [];

    /** @var list<string> The comparisons the holder lookups used */
    private array $comparisons = [];

    protected function setUp(): void
    {
        parent::setUp();

        $GLOBALS['TCA'][self::TABLE]['ctrl'] = ['delete' => 'deleted'];

        $this->vaultService = $this->createMock(VaultServiceInterface::class);
        $this->dataHandler  = $this->createMock(DataHandler::class);

        $this->subject = new RecordDeleteCleanup(
            $this->vaultService,
            new TranslationSharedSecretResolver(
                $this->countingPool(),
                new VaultFieldResolver(
                    $this->vaultService,
                    $this->createMock(TcaSchemaFactory::class),
                    $this->createMock(LoggerInterface::class),
                ),
            ),
            new VaultFailureReporter($this->createMock(LoggerInterface::class)),
        );
    }

    protected function tearDown(): void
    {
        unset($GLOBALS['TCA'][self::TABLE]);
        parent::tearDown();
    }

    #[Test]
    public function aRecordCoreKeptKeepsItsSecrets(): void
    {
        $this->counts = [1];
        $this->vaultService->expects(self::never())->method('delete');

        $this->subject->collect($this->dataHandler, self::TABLE, 42, 'api_key', self::EXISTING_UUID, false);
        $this->subject->settle($this->dataHandler);

        self::assertSame([], $this->counts, 'Only the record lookup may run.');
    }

    #[Test]
    public function aCommandIsInProgressFromItsBeginUntilItsEndOrAReset(): void
    {
        $other = self::createStub(DataHandler::class);

        $states = [$this->subject->isCommandInProgress($this->dataHandler)];
        $this->subject->beginCommand($this->dataHandler);
        $this->subject->beginCommand($this->dataHandler);
        $states[] = $this->subject->isCommandInProgress($this->dataHandler);
        $states[] = $this->subject->isCommandInProgress($other);
        $this->subject->endCommand($this->dataHandler);
        $states[] = $this->subject->isCommandInProgress($this->dataHandler);
        $this->subject->endCommand($this->dataHandler);
        $states[] = $this->subject->isCommandInProgress($this->dataHandler);
        $this->subject->beginCommand($this->dataHandler);
        $this->subject->reset($this->dataHandler);
        $states[] = $this->subject->isCommandInProgress($this->dataHandler);

        self::assertSame([false, true, false, true, false, false], $states);
    }

    /**
     * A command that threw leaves its count and candidates behind. Once its
     * DataHandler is gone, a new DataHandler that PHP gives the same object id
     * must start with neither.
     */
    #[Test]
    public function aNewDataHandlerInheritsNothingFromADroppedOneWithTheSameObjectId(): void
    {
        $this->counts = [0, 0];
        $this->vaultService->expects(self::never())->method('delete');
        $factory = new ReflectionClass(DataHandler::class);
        gc_collect_cycles();

        $dropped = $factory->newInstanceWithoutConstructor();
        $this->subject->beginCommand($dropped);
        $this->subject->collect($dropped, self::TABLE, 42, 'api_key', self::EXISTING_UUID, false);
        $droppedId = spl_object_id($dropped);
        unset($dropped);
        gc_collect_cycles();

        $kept = [];
        do {
            $reused = $factory->newInstanceWithoutConstructor();
            $kept[] = $reused;
        } while (spl_object_id($reused) !== $droppedId && count($kept) < 10000);

        self::assertSame($droppedId, spl_object_id($reused), 'PHP did not reuse the object id; the test cannot run.');
        self::assertFalse($this->subject->isCommandInProgress($reused));
        $this->subject->settle($reused);
    }

    #[Test]
    public function aRecordLookupWithoutACountKeepsTheSecrets(): void
    {
        $this->counts = [null];
        $this->vaultService->expects(self::never())->method('delete');

        $this->subject->collect($this->dataHandler, self::TABLE, 42, 'api_key', self::EXISTING_UUID, false);
        $this->subject->settle($this->dataHandler);
    }

    #[Test]
    public function aDeletedRecordLosesTheSecretsNoOtherRecordHolds(): void
    {
        $this->counts = [0, 1, 0];
        $deleted      = [];
        $this->vaultService
            ->method('delete')
            ->willReturnCallback(static function (string $identifier, string $reason) use (&$deleted): void {
                $deleted[] = [$identifier, $reason];
            });

        $this->subject->collect($this->dataHandler, self::TABLE, 42, 'api_key', self::EXISTING_UUID, false);
        $this->subject->collect($this->dataHandler, self::TABLE, 42, 'settings', self::SECOND_UUID, true);
        $this->subject->settle($this->dataHandler);
        $this->subject->settle($this->dataHandler);

        self::assertSame([[self::SECOND_UUID, 'Record deleted']], $deleted);
        self::assertSame(['eq', 'like'], $this->comparisons, 'A FlexForm identifier is found inside the XML, a plain one as the whole value.');
    }

    #[Test]
    public function aRecordThatCannotBeCheckedKeepsItsSecretsAndIsLogged(): void
    {
        $this->counts = [new RuntimeException('synthetic lookup failure')];
        $this->vaultService->expects(self::never())->method('delete');
        $this->dataHandler
            ->expects(self::once())
            ->method('log')
            ->with(self::TABLE, 42, 3, null, 1, self::stringContains('kept, the record could not be checked'));

        $this->subject->collect($this->dataHandler, self::TABLE, 42, 'api_key', self::EXISTING_UUID, false);
        $this->subject->settle($this->dataHandler);
    }

    #[Test]
    public function aFailedDeleteIsLoggedAndTheNextSecretStillGoes(): void
    {
        $this->counts = [0, 0, 0];
        $deleted      = [];
        $this->vaultService
            ->method('delete')
            ->willReturnCallback(static function (string $identifier) use (&$deleted): void {
                if ($identifier === self::EXISTING_UUID) {
                    throw new VaultException('synthetic private cause', 6709299716);
                }

                $deleted[] = $identifier;
            });
        $this->dataHandler
            ->expects(self::once())
            ->method('log')
            ->with(
                self::TABLE,
                42,
                3,
                null,
                1,
                self::callback(static fn (string $message): bool => str_starts_with($message, 'Vault secret of field "api_key" of the deleted record could not be deleted: ')
                    && !str_contains($message, 'synthetic private cause')),
            );

        $this->subject->collect($this->dataHandler, self::TABLE, 42, 'api_key', self::EXISTING_UUID, false);
        $this->subject->collect($this->dataHandler, self::TABLE, 42, 'api_token', self::SECOND_UUID, false);
        $this->subject->settle($this->dataHandler);

        self::assertSame([self::SECOND_UUID], $deleted);
    }

    #[Test]
    public function anAlreadyMissingSecretIsNoFailure(): void
    {
        $this->counts = [0, 0];
        $this->vaultService
            ->expects(self::once())
            ->method('delete')
            ->willThrowException(SecretNotFoundException::forIdentifier(self::EXISTING_UUID));
        $this->dataHandler->expects(self::never())->method('log');

        $this->subject->collect($this->dataHandler, self::TABLE, 42, 'api_key', self::EXISTING_UUID, false);
        $this->subject->settle($this->dataHandler);
    }

    #[Test]
    public function resetAndSettleTouchOnlyTheirOwnDataHandler(): void
    {
        $this->counts = [0, 0];
        $other        = $this->createMock(DataHandler::class);
        $this->vaultService->expects(self::once())->method('delete')->with(self::SECOND_UUID, 'Record deleted');

        $this->subject->collect($this->dataHandler, self::TABLE, 42, 'api_key', self::EXISTING_UUID, false);
        $this->subject->collect($other, self::TABLE, 43, 'api_key', self::SECOND_UUID, false);
        $this->subject->reset($this->dataHandler);
        $this->subject->settle($this->dataHandler);
        $this->subject->settle($other);
    }

    private function countingPool(): ConnectionPool
    {
        $expr = $this->createMock(ExpressionBuilder::class);
        $expr->method('eq')->willReturnCallback(function (string $column): string {
            if ($column !== 'uid' && $column !== 'deleted') {
                $this->comparisons[] = 'eq';
            }

            return '';
        });
        $expr->method('like')->willReturnCallback(function (): string {
            $this->comparisons[] = 'like';

            return '';
        });

        $result = $this->createMock(Result::class);
        $result->method('fetchOne')->willReturnCallback(function (): mixed {
            $count = array_shift($this->counts);
            if ($count instanceof RuntimeException) {
                throw $count;
            }

            return $count;
        });

        $queryBuilder = $this->createMock(QueryBuilder::class);
        foreach (['count', 'from', 'where', 'andWhere'] as $method) {
            $queryBuilder->method($method)->willReturnSelf();
        }

        $queryBuilder->method('expr')->willReturn($expr);
        $queryBuilder->method('createNamedParameter')->willReturn('');
        $queryBuilder->method('escapeLikeWildcards')->willReturnArgument(0);
        $queryBuilder->method('executeQuery')->willReturn($result);

        $pool = $this->createMock(ConnectionPool::class);
        $pool->method('getQueryBuilderForTable')->willReturn($queryBuilder);

        return $pool;
    }
}
