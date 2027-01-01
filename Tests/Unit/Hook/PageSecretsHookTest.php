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
use Netresearch\NrVault\Tests\Support\SimulatedFailureException;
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
        /** @var ArrayObject<int, mixed> $putBack */
        $putBack    = new ArrayObject();
        $connection = self::createStub(Connection::class);
        $connection->method('update')->willReturnCallback(static function (string $table, array $data, array $criteria) use ($putBack): int {
            if ($data['pid'] === 5) {
                $putBack[] = $criteria['uid'];
                if ($criteria['uid'] === 1) {
                    throw new SimulatedFailureException('connection lost', 1798052531);
                }
            }

            return 1;
        });
        $logger = self::createStub(LoggerInterface::class);
        $logger->method('error')->willThrowException(new RuntimeException('disk full', 1798052532));
        $dataHandler = self::createStub(DataHandler::class);
        $dataHandler->method('log')->willThrowException(new RuntimeException('connection lost', 1798052533));

        $this->deletePageFive($connection, self::createStub(VaultServiceInterface::class), $logger, $dataHandler, pageIsGone: false);

        self::assertSame([1, 2], $putBack->getArrayCopy());
    }

    /**
     * A delete through the vault takes much longer than putting a secret back.
     */
    #[Test]
    public function allSecretsArePutBackBeforeTheFirstIsDeleted(): void
    {
        /** @var ArrayObject<int, mixed> $steps */
        $steps      = new ArrayObject();
        $connection = self::createStub(Connection::class);
        $connection->method('update')->willReturnCallback(static function (string $table, array $data) use ($steps): int {
            $steps[] = $data['pid'];

            return 1;
        });
        $vault = self::createStub(VaultServiceInterface::class);
        $vault->method('delete')->willReturnCallback(static function (string $identifier) use ($steps): void {
            $steps[] = $identifier;
        });

        $this->deletePageFive($connection, $vault, self::createStub(LoggerInterface::class), self::createStub(DataHandler::class), pageIsGone: true);

        self::assertSame([0, 0, 5, 5, 'first', 'second'], $steps->getArrayCopy());
    }

    /**
     * A listener of the first delete runs a command map of the same DataHandler
     * before the row of the secret is gone.
     */
    #[Test]
    public function aCommandMapInsideADeleteDeletesNoSecretTwice(): void
    {
        /** @var ArrayObject<int, string> $deleted */
        $deleted     = new ArrayObject();
        $connection  = self::createStub(Connection::class);
        $dataHandler = self::createStub(DataHandler::class);
        $vault       = self::createStub(VaultServiceInterface::class);
        /** @var ArrayObject<int, PageSecretsHook> $subjects */
        $subjects = new ArrayObject();
        $connection->method('update')->willReturn(1);
        $vault->method('delete')->willReturnCallback(static function (string $identifier) use ($deleted, $dataHandler, $subjects): void {
            $deleted[] = $identifier;
            if ($deleted->count() < 5) {
                $subjects[0]?->processCmdmap_beforeStart($dataHandler);
            }
        });

        $this->deletePageFive($connection, $vault, self::createStub(LoggerInterface::class), $dataHandler, pageIsGone: true, subjects: $subjects);

        self::assertSame(['first', 'second'], $deleted->getArrayCopy());
    }

    /**
     * Its owner deletes the secret after the first try failed. A secret with
     * the same identifier can be a new one by then.
     */
    #[Test]
    public function aSecretThatIsDeletedBeforeTheNextTryIsNotDeletedAgain(): void
    {
        /** @var ArrayObject<int, string> $deleted */
        $deleted     = new ArrayObject();
        $connection  = self::createStub(Connection::class);
        $dataHandler = self::createStub(DataHandler::class);
        $vault       = self::createStub(VaultServiceInterface::class);
        /** @var ArrayObject<int, PageSecretsHook> $subjects */
        $subjects = new ArrayObject();
        $connection->method('update')->willReturnCallback(static fn (): int => $deleted->count() === 0 ? 1 : 0);
        $vault->method('delete')->willReturnCallback(static function (string $identifier) use ($deleted): never {
            $deleted[] = $identifier;

            throw new SimulatedFailureException('vault unreachable', 1798225203);
        });
        $this->deletePageFive($connection, $vault, self::createStub(LoggerInterface::class), $dataHandler, pageIsGone: true, subjects: $subjects);

        $subjects[0]?->processCmdmap_beforeStart($dataHandler);

        self::assertSame(['first', 'second'], $deleted->getArrayCopy());
    }

    /**
     * Delete page 5, which holds the secrets "first" (uid 1) and "second" (2).
     *
     * @param ArrayObject<int, PageSecretsHook>|null $subjects receives the hook before the command ends
     */
    private function deletePageFive(Connection $connection, VaultServiceInterface $vault, LoggerInterface $logger, DataHandler $dataHandler, bool $pageIsGone, ?ArrayObject $subjects = null): void
    {
        // Every row that is read again: the page, and a secret that lies on it.
        /** @var ArrayObject<string, int> $page */
        $page   = new ArrayObject(['uid' => 5, 'pid' => 5, 'deleted' => 0]);
        $result = self::createStub(Result::class);
        $result->method('fetchAllAssociative')->willReturn([['uid' => 1, 'pid' => 5, 'identifier' => 'first'], ['uid' => 2, 'pid' => 5, 'identifier' => 'second']]);
        $result->method('fetchAssociative')->willReturnCallback(static fn (): array => $page->getArrayCopy());
        $queryBuilder = self::createStub(QueryBuilder::class);
        foreach (['select', 'from', 'where'] as $method) {
            $queryBuilder->method($method)->willReturnSelf();
        }

        $queryBuilder->method('executeQuery')->willReturn($result);
        $pool = self::createStub(ConnectionPool::class);
        $pool->method('getQueryBuilderForTable')->willReturn($queryBuilder);
        $pool->method('getConnectionForTable')->willReturn($connection);
        $backendUser            = self::createStub(BackendUserAuthentication::class);
        $backendUser->workspace = 0;
        $backendUser->method('check')->willReturn(true);
        $dataHandler->BE_USER = $backendUser;
        $subject              = new PageSecretsHook($pool, $vault, new VaultFailureReporter($logger));
        $handled              = false;
        $subjects?->append($subject);

        $subject->processCmdmap_preProcess('delete', 'pages', 5, 1, $dataHandler);
        $subject->processCmdmap_deleteAction('pages', 5, ['uid' => 5], $handled, $dataHandler);
        self::assertFalse($handled);
        $page['deleted'] = $pageIsGone ? 1 : 0;
        $subject->processCmdmap_postProcess('delete', 'pages', 5, 1, $dataHandler);
    }
}
