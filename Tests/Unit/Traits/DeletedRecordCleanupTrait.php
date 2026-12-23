<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Unit\Traits;

use Doctrine\DBAL\Result;
use Netresearch\NrVault\Hook\RecordDeleteCleanup;
use Netresearch\NrVault\Hook\ReplacedSecretCleanup;
use Netresearch\NrVault\Hook\VaultFailureReporter;
use Netresearch\NrVault\Service\VaultServiceInterface;
use Netresearch\NrVault\Utility\TranslationSharedSecretResolver;
use Netresearch\NrVault\Utility\VaultFieldResolver;
use Psr\Log\LoggerInterface;
use TYPO3\CMS\Core\Database\ConnectionPool;
use TYPO3\CMS\Core\Database\Query\QueryBuilder;
use TYPO3\CMS\Core\Schema\TcaSchemaFactory;

/**
 * A {@see RecordDeleteCleanup} that sees every collected record as deleted by
 * core and no other record holding its secrets, for the hook tests that drive
 * a record delete through to the vault deletes.
 */
trait DeletedRecordCleanupTrait
{
    protected function cleanupAfterCoreDeleted(VaultServiceInterface $vault, LoggerInterface $logger): RecordDeleteCleanup
    {
        return new RecordDeleteCleanup($vault, $this->resolverFindingNoHolder($vault, $logger), new VaultFailureReporter($logger));
    }

    /**
     * A {@see ReplacedSecretCleanup} that sees no row holding a replaced
     * secret.
     */
    protected function cleanupOfReplacedSecrets(VaultServiceInterface $vault, LoggerInterface $logger): ReplacedSecretCleanup
    {
        return new ReplacedSecretCleanup($vault, $this->resolverFindingNoHolder($vault, $logger), new VaultFailureReporter($logger));
    }

    private function resolverFindingNoHolder(VaultServiceInterface $vault, LoggerInterface $logger): TranslationSharedSecretResolver
    {
        $count = self::createStub(Result::class);
        $count->method('fetchOne')->willReturn(0);

        $queryBuilder = self::createStub(QueryBuilder::class);
        $queryBuilder->method('count')->willReturnSelf();
        $queryBuilder->method('from')->willReturnSelf();
        $queryBuilder->method('where')->willReturnSelf();
        $queryBuilder->method('andWhere')->willReturnSelf();
        $queryBuilder->method('executeQuery')->willReturn($count);

        $pool = self::createStub(ConnectionPool::class);
        $pool->method('getQueryBuilderForTable')->willReturn($queryBuilder);

        return new TranslationSharedSecretResolver(
            $pool,
            new VaultFieldResolver($vault, self::createStub(TcaSchemaFactory::class), $logger),
        );
    }
}
