<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Unit\Hook;

use Doctrine\DBAL\Result;
use Netresearch\NrVault\Hook\FlexFormVaultHook;
use Netresearch\NrVault\Service\VaultServiceInterface;
use Netresearch\NrVault\Tests\Unit\TestCase;
use Netresearch\NrVault\Utility\TranslationSharedSecretResolver;
use Netresearch\NrVault\Utility\VaultFieldResolver;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use Psr\Log\LoggerInterface;
use ReflectionClass;
use ReflectionMethod;
use TYPO3\CMS\Core\Database\ConnectionPool;
use TYPO3\CMS\Core\Database\Query\Expression\ExpressionBuilder;
use TYPO3\CMS\Core\Database\Query\QueryBuilder;
use TYPO3\CMS\Core\Database\Query\Restriction\QueryRestrictionContainerInterface;
use TYPO3\CMS\Core\Schema\TcaSchemaFactory;

/**
 * The live FlexForm value a workspace write is compared with: a live record
 * that cannot be read is no live record without a secret.
 */
#[CoversClass(FlexFormVaultHook::class)]
final class FlexFormLiveReadTest extends TestCase
{
    #[Test]
    public function aVersionWhoseLiveUidCannotBeReadHasNoReadableLiveValue(): void
    {
        self::assertNull($this->liveFlexArray(['1', null]));
    }

    #[Test]
    public function aVersionWithoutALiveOriginalHasNoLiveValue(): void
    {
        self::assertSame([], $this->liveFlexArray(['1', '0']));
    }

    /**
     * @param list<string|null> $reads what the columns t3ver_wsid and t3ver_oid read
     *
     * @return array<array-key, mixed>|null
     */
    private function liveFlexArray(array $reads): ?array
    {
        $result = self::createStub(Result::class);
        $result->method('fetchOne')->willReturnOnConsecutiveCalls(...$reads);

        $restrictions = self::createStub(QueryRestrictionContainerInterface::class);
        $restrictions->method('removeAll')->willReturnSelf();
        $query = self::createStub(QueryBuilder::class);
        $query->method('getRestrictions')->willReturn($restrictions);
        $query->method('expr')->willReturn(self::createStub(ExpressionBuilder::class));
        $query->method('createNamedParameter')->willReturn(':value');
        foreach (['select', 'from', 'where'] as $method) {
            $query->method($method)->willReturnSelf();
        }

        $query->method('executeQuery')->willReturn($result);
        $pool = self::createStub(ConnectionPool::class);
        $pool->method('getQueryBuilderForTable')->willReturn($query);

        $resolver = new TranslationSharedSecretResolver($pool, new VaultFieldResolver(
            self::createStub(VaultServiceInterface::class),
            self::createStub(TcaSchemaFactory::class),
            self::createStub(LoggerInterface::class),
        ));
        $subject = (new ReflectionClass(FlexFormVaultHook::class))->newInstanceWithoutConstructor();
        (function () use ($resolver): void {
            /** @phpstan-ignore property.readOnlyAssignOutOfClass */
            $this->translationSharedSecretResolver = $resolver;
        })->call($subject);

        $liveValue = (new ReflectionMethod($subject, 'liveFlexArray'))->invoke($subject, 'tx_versioned', 7, 'settings');

        return is_array($liveValue) ? $liveValue : null;
    }
}
