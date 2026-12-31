<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Unit\Service;

use Doctrine\DBAL\Result;
use Netresearch\NrVault\Domain\Dto\SecretRecordLink;
use Netresearch\NrVault\Service\LinkedSecretLookup;
use Netresearch\NrVault\Tests\Unit\TestCase;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use TYPO3\CMS\Core\Database\ConnectionPool;
use TYPO3\CMS\Core\Database\Query\QueryBuilder;

use function json_encode;

/**
 * Which secrets count as linked to a column. The query runs in
 * MigrationControllerTest (functional).
 */
#[CoversClass(LinkedSecretLookup::class)]
final class LinkedSecretLookupTest extends TestCase
{
    private const TABLE = 'tx_test';

    private const COLUMN = 'api_key';

    private const IDENTIFIER = 'tx_test__api_key__5';

    /**
     * @param array<string, true> $expected
     */
    #[Test]
    #[DataProvider('metadataProvider')]
    public function onlyASecretLinkedToTheColumnCounts(string $metadata, array $expected): void
    {
        self::assertSame($expected, $this->identifiersFor([['identifier' => self::IDENTIFIER, 'metadata' => $metadata]]));
    }

    /**
     * @return iterable<string, array{string, array<string, true>}>
     */
    public static function metadataProvider(): iterable
    {
        yield 'link to the column' => [self::link(self::TABLE, self::COLUMN), [self::IDENTIFIER => true]];
        yield 'link to another column' => [self::link(self::TABLE, 'password'), []];
        yield 'link to a table whose name contains this one' => [self::link(self::TABLE . '_child', self::COLUMN), []];
        yield 'no record link' => ['{"note":"tx_test"}', []];
        yield 'no JSON' => ['tx_test', []];
    }

    #[Test]
    public function theSecretsOfAllRowsCount(): void
    {
        self::assertSame(['api_5' => true, 'api_6' => true], $this->identifiersFor([
            ['identifier' => 'api_5', 'metadata' => self::link(self::TABLE, self::COLUMN, 5)],
            ['identifier' => 'api_6', 'metadata' => self::link(self::TABLE, self::COLUMN, 6)],
        ]));
    }

    private static function link(string $table, string $column, int $uid = 5): string
    {
        return json_encode(SecretRecordLink::forField(SecretRecordLink::SOURCE_MIGRATION, $table, $column, $uid), JSON_THROW_ON_ERROR);
    }

    /**
     * @param list<array<string, mixed>> $secrets
     *
     * @return array<string, true>
     */
    private function identifiersFor(array $secrets): array
    {
        $result = self::createStub(Result::class);
        $result->method('fetchAllAssociative')->willReturn($secrets);

        $queryBuilder = self::createStub(QueryBuilder::class);
        $queryBuilder->method('select')->willReturnSelf();
        $queryBuilder->method('from')->willReturnSelf();
        $queryBuilder->method('where')->willReturnSelf();
        $queryBuilder->method('executeQuery')->willReturn($result);

        $connectionPool = self::createStub(ConnectionPool::class);
        $connectionPool->method('getQueryBuilderForTable')->willReturn($queryBuilder);

        return (new LinkedSecretLookup($connectionPool))->identifiersOfColumn(self::TABLE, self::COLUMN);
    }
}
