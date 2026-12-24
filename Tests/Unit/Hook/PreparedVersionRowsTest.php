<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Unit\Hook;

use ArrayObject;
use Netresearch\NrVault\Domain\Repository\SecretRepositoryInterface;
use Netresearch\NrVault\Hook\PreparedVersionRows;
use Netresearch\NrVault\Tests\Unit\TestCase;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use Psr\Log\LoggerInterface;
use Psr\Log\LogLevel;
use RuntimeException;
use TYPO3\CMS\Core\Database\Connection;
use TYPO3\CMS\Core\Database\ConnectionPool;
use TYPO3\CMS\Core\DataHandling\DataHandler;

#[CoversClass(PreparedVersionRows::class)]
final class PreparedVersionRowsTest extends TestCase
{
    private const TABLE = 'tx_test';

    /**
     * One row that cannot be put back does not keep the others from it, also
     * when the failure cannot be logged, and it is tried again. Neither
     * identifier reaches the log.
     */
    #[Test]
    public function aRowThatCannotBePutBackIsLoggedAndTriedAgain(): void
    {
        /** @var ArrayObject<int, mixed> $putBack */
        $putBack    = new ArrayObject();
        $state      = new ArrayObject(['fails' => true]);
        $connection = self::createStub(Connection::class);
        $connection->method('update')->willReturnCallback(static function (string $table, array $data, array $criteria) use ($putBack, $state): int {
            if (!isset($criteria['t3ver_wsid'])) {
                return 1;
            }

            if ($state['fails'] === true && $criteria['uid'] === 8) {
                throw new RuntimeException('held-1 written', 1798052505);
            }

            $putBack[] = $criteria['uid'];

            return 1;
        });
        $pool = self::createStub(ConnectionPool::class);
        $pool->method('getConnectionForTable')->willReturn($connection);
        $logger = $this->createMock(LoggerInterface::class);
        $logger->expects(self::once())->method('log')->with(
            LogLevel::ERROR,
            self::stringContains('could not be put back'),
            ['table' => self::TABLE, 'uid' => 8, 'column' => 'api_key', 'exceptionClass' => RuntimeException::class],
        )->willThrowException(new RuntimeException('disk full', 1798052521));
        $subject     = new PreparedVersionRows($pool, $logger, self::createStub(SecretRepositoryInterface::class));
        $dataHandler = self::createStub(DataHandler::class);
        $subject->write($dataHandler, self::TABLE, 8, 7, 1, 'api_key', 'held-1', ['held-1'], 'written');
        $subject->write($dataHandler, self::TABLE, 9, 7, 1, 'api_key', 'held-2', ['held-2'], 'written');

        $subject->restoreLeftOver($dataHandler);
        self::assertSame([9], $putBack->getArrayCopy());

        $state['fails'] = false;
        $subject->restoreLeftOver($dataHandler);
        self::assertSame([9, 8], $putBack->getArrayCopy());
    }

    /**
     * A row whose publish removed the version is not written to later.
     */
    #[Test]
    public function aForgottenRowIsNotPutBack(): void
    {
        $connection = $this->createMock(Connection::class);
        $connection->expects(self::once())->method('update')->with(self::TABLE, ['api_key' => 'written'], ['uid' => 8]);
        $pool = self::createStub(ConnectionPool::class);
        $pool->method('getConnectionForTable')->willReturn($connection);
        $subject     = new PreparedVersionRows($pool, self::createStub(LoggerInterface::class), self::createStub(SecretRepositoryInterface::class));
        $dataHandler = self::createStub(DataHandler::class);
        $subject->write($dataHandler, self::TABLE, 8, 7, 1, 'api_key', 'held', ['held'], 'written');

        $subject->forget(self::TABLE, 8, 'api_key');
        $subject->restoreLeftOver($dataHandler);
    }
}
