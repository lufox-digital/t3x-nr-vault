<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Unit\Hook;

use Doctrine\DBAL\Result;
use Netresearch\NrVault\Exception\AccessDeniedException;
use Netresearch\NrVault\Exception\SecretNotFoundException;
use Netresearch\NrVault\Hook\ReplacedSecretCleanup;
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
use RuntimeException;
use Throwable;
use TYPO3\CMS\Core\Database\ConnectionPool;
use TYPO3\CMS\Core\Database\Query\QueryBuilder;
use TYPO3\CMS\Core\DataHandling\DataHandler;
use TYPO3\CMS\Core\Schema\TcaSchemaFactory;

use function array_shift;

/**
 * The failure paths. Who counts as a holder is covered against real rows by
 * RetypedSecretTest.
 */
#[CoversClass(ReplacedSecretCleanup::class)]
#[AllowMockObjectsWithoutExpectations]
final class ReplacedSecretCleanupTest extends TestCase
{
    private const FIRST = '01937b6e-4b6c-7abc-8def-0123456789ab';

    private const SECOND = '01937b6e-4b6c-7abc-8def-0123456789ac';

    private VaultServiceInterface&MockObject $vaultService;

    private DataHandler&MockObject $dataHandler;

    private ReplacedSecretCleanup $subject;

    /** @var list<int|Throwable|null> what the holder lookups answer, in the order they run */
    private array $holders = [];

    /** @var list<string> */
    private array $deleted = [];

    /** @var list<string> */
    private array $logged = [];

    protected function setUp(): void
    {
        parent::setUp();

        $result = self::createStub(Result::class);
        $result->method('fetchOne')->willReturnCallback(function (): ?int {
            $answer = array_shift($this->holders);
            if ($answer instanceof Throwable) {
                throw $answer;
            }

            return $answer;
        });
        $queryBuilder = self::createStub(QueryBuilder::class);
        foreach (['count', 'from', 'where', 'andWhere'] as $method) {
            $queryBuilder->method($method)->willReturnSelf();
        }

        $queryBuilder->method('executeQuery')->willReturn($result);
        $pool = self::createStub(ConnectionPool::class);
        $pool->method('getQueryBuilderForTable')->willReturn($queryBuilder);

        $this->vaultService = $this->createMock(VaultServiceInterface::class);
        $this->dataHandler  = $this->createMock(DataHandler::class);
        $this->dataHandler->method('log')->willReturnCallback(function (string $table, int $uid, int $action, mixed $pid, int $error, string $details): int {
            $this->logged[] = $details;

            return 0;
        });
        $logger        = self::createStub(LoggerInterface::class);
        $this->subject = new ReplacedSecretCleanup(
            $this->vaultService,
            new TranslationSharedSecretResolver($pool, new VaultFieldResolver($this->vaultService, self::createStub(TcaSchemaFactory::class), $logger)),
            new VaultFailureReporter($logger),
        );
    }

    #[Test]
    public function aHeldSecretIsKeptWithoutAMessage(): void
    {
        $this->holders = [1, 0];
        $this->deletesSucceed();

        $this->settleBoth();

        self::assertSame([self::SECOND], $this->deleted);
        self::assertSame([], $this->logged);
    }

    #[Test]
    public function aLookupWithoutACountKeepsTheSecret(): void
    {
        $this->holders = [null, null];
        $this->deletesSucceed();

        $this->settleBoth();

        self::assertSame([], $this->deleted);
    }

    #[Test]
    public function aFailingLookupKeepsTheSecretAndTheNextOneIsStillHandled(): void
    {
        $this->holders = [new RuntimeException('db down', 1798047701), 0];
        $this->deletesSucceed();

        $this->settleBoth();

        self::assertSame([self::SECOND], $this->deleted);
        self::assertCount(1, $this->logged);
        self::assertStringContainsString('still in the vault', $this->logged[0]);
    }

    #[Test]
    public function aRefusedDeleteIsLoggedAndTheNextOneIsStillHandled(): void
    {
        $this->holders = [0, 0];
        $this->vaultService->method('delete')->willReturnCallback(function (string $identifier): void {
            if ($identifier === self::FIRST) {
                throw AccessDeniedException::forIdentifier($identifier, 'no delete permission');
            }

            $this->deleted[] = $identifier;
        });

        $this->settleBoth();

        self::assertSame([self::SECOND], $this->deleted);
        self::assertCount(1, $this->logged);
        self::assertStringContainsString('new value of vault field "api_key" was saved', $this->logged[0]);
    }

    #[Test]
    public function aSecretThatIsGoneAlreadyIsNoFailure(): void
    {
        $this->holders = [0, 0];
        $this->vaultService->expects(self::exactly(2))->method('delete')->willThrowException(SecretNotFoundException::forIdentifier(self::FIRST));

        $this->settleBoth();

        self::assertSame([], $this->logged);
    }

    #[Test]
    public function anotherDataHandlerSettlesNothing(): void
    {
        $this->vaultService->expects(self::never())->method('delete');

        $this->subject->collect($this->dataHandler, 'tx_test', 42, 'api_key', self::FIRST, false);
        $this->subject->settle(self::createStub(DataHandler::class));
    }

    private function deletesSucceed(): void
    {
        $this->vaultService->method('delete')->willReturnCallback(function (string $identifier): void {
            $this->deleted[] = $identifier;
        });
    }

    private function settleBoth(): void
    {
        $this->subject->collect($this->dataHandler, 'tx_test', 42, 'api_key', self::FIRST, false);
        $this->subject->collect($this->dataHandler, 'tx_test', 43, 'settings', self::SECOND, true);
        $this->subject->settle($this->dataHandler);
    }
}
