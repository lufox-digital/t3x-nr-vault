<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Unit\Hook;

use ArrayObject;
use Doctrine\DBAL\Result;
use Netresearch\NrVault\Hook\PageSecretsHook;
use Netresearch\NrVault\Hook\VaultFailureReporter;
use Netresearch\NrVault\Service\VaultServiceInterface;
use Netresearch\NrVault\Tests\Unit\TestCase;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use Psr\Log\LoggerInterface;
use RuntimeException;
use TYPO3\CMS\Core\Authentication\BackendUserAuthentication;
use TYPO3\CMS\Core\Database\Connection;
use TYPO3\CMS\Core\Database\ConnectionPool;
use TYPO3\CMS\Core\Database\Query\QueryBuilder;
use TYPO3\CMS\Core\DataHandling\DataHandler;

#[CoversClass(PageSecretsHook::class)]
final class PageSecretsHookTest extends TestCase
{
    /**
     * A secret that cannot be put back does not keep the others from it, also
     * when neither the vault log nor the DataHandler can take the message.
     */
    #[Test]
    public function aFailureThatCannotBeLoggedKeepsNoOtherSecretAtTheRoot(): void
    {
        $result = self::createStub(Result::class);
        $result->method('fetchAllAssociative')->willReturn([['uid' => 1, 'pid' => 5, 'identifier' => 'first'], ['uid' => 2, 'pid' => 5, 'identifier' => 'second']]);
        $result->method('fetchAssociative')->willReturn(['uid' => 5, 'pid' => 0, 'deleted' => 0]);
        $queryBuilder = self::createStub(QueryBuilder::class);
        foreach (['select', 'from', 'where'] as $method) {
            $queryBuilder->method($method)->willReturnSelf();
        }

        $queryBuilder->method('executeQuery')->willReturn($result);
        /** @var ArrayObject<int, mixed> $putBack */
        $putBack    = new ArrayObject();
        $connection = self::createStub(Connection::class);
        $connection->method('update')->willReturnCallback(static function (string $table, array $data, array $criteria) use ($putBack): int {
            if ($data['pid'] === 5) {
                $putBack[] = $criteria['uid'];
                if ($criteria['uid'] === 1) {
                    throw new RuntimeException('connection lost', 1798052531);
                }
            }

            return 1;
        });
        $pool = self::createStub(ConnectionPool::class);
        $pool->method('getQueryBuilderForTable')->willReturn($queryBuilder);
        $pool->method('getConnectionForTable')->willReturn($connection);
        $logger = self::createStub(LoggerInterface::class);
        $logger->method('error')->willThrowException(new RuntimeException('disk full', 1798052532));
        $backendUser            = self::createStub(BackendUserAuthentication::class);
        $backendUser->workspace = 0;
        $backendUser->method('check')->willReturn(true);
        $dataHandler          = self::createStub(DataHandler::class);
        $dataHandler->BE_USER = $backendUser;
        $dataHandler->method('log')->willThrowException(new RuntimeException('connection lost', 1798052533));
        $subject = new PageSecretsHook($pool, self::createStub(VaultServiceInterface::class), new VaultFailureReporter($logger));
        $handled = false;

        $subject->processCmdmap_preProcess('delete', 'pages', 5, 1, $dataHandler);
        $subject->processCmdmap_deleteAction('pages', 5, ['uid' => 5], $handled, $dataHandler);
        $subject->processCmdmap_postProcess('delete', 'pages', 5, 1, $dataHandler);

        self::assertFalse($handled);
        self::assertSame([1, 2], $putBack->getArrayCopy());
    }
}
