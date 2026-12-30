<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Unit\Service;

use Doctrine\DBAL\Result;
use Netresearch\NrVault\Domain\Dto\SecretRecordLink;
use Netresearch\NrVault\Hook\RecordLinkFactoryInterface;
use Netresearch\NrVault\Service\LinkedSecretLookup;
use Netresearch\NrVault\Tests\Unit\TestCase;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use TYPO3\CMS\Core\Database\ConnectionPool;
use TYPO3\CMS\Core\Database\Query\QueryBuilder;

use function json_encode;

/**
 * Which column values count as the identifier of the row's own secret. The
 * query runs in MigrationControllerTest (functional).
 */
#[CoversClass(LinkedSecretLookup::class)]
final class LinkedSecretLookupTest extends TestCase
{
    private const TABLE = 'tx_test';

    private const COLUMN = 'api_key';

    private const IDENTIFIER = 'tx_test__api_key__5';

    #[Test]
    #[DataProvider('valueProvider')]
    public function aValueIsLinkedOnlyToTheRowItsSecretNames(string $metadata, int $uid, string $value, bool $expected): void
    {
        $lookup = $this->lookup([['identifier' => self::IDENTIFIER, 'metadata' => $metadata]]);

        self::assertSame($expected, $lookup->isLinkedToRow($lookup->linksOfColumn(self::TABLE, self::COLUMN), self::TABLE, $uid, $value));
    }

    /**
     * @return iterable<string, array{string, int, string, bool}>
     */
    public static function valueProvider(): iterable
    {
        $link = static fn (string $table, string $column): string => (string) json_encode(
            SecretRecordLink::forField(SecretRecordLink::SOURCE_MIGRATION, $table, $column, 5),
        );

        yield 'own row' => [$link(self::TABLE, self::COLUMN), 5, self::IDENTIFIER, true];
        yield 'workspace version of the row (live uid 5)' => [$link(self::TABLE, self::COLUMN), 12, self::IDENTIFIER, true];
        yield 'another row' => [$link(self::TABLE, self::COLUMN), 6, self::IDENTIFIER, false];
        yield 'plaintext in the shape of an identifier' => [$link(self::TABLE, self::COLUMN), 5, 'tx_test__api_key__7', false];
        yield 'secret of another column' => [$link(self::TABLE, 'password'), 5, self::IDENTIFIER, false];
        yield 'secret of a table whose name contains this one' => [$link(self::TABLE . '_child', self::COLUMN), 5, self::IDENTIFIER, false];
        yield 'secret without a record link' => ['{"note":"tx_test"}', 5, self::IDENTIFIER, false];
        yield 'metadata that is no JSON' => ['tx_test', 5, self::IDENTIFIER, false];
    }

    /**
     * A deleted secret keeps its row, so one identifier can be linked twice.
     */
    #[Test]
    public function anIdentifierCanBeLinkedToTwoRows(): void
    {
        $lookup = $this->lookup([
            ['identifier' => self::IDENTIFIER, 'metadata' => json_encode(SecretRecordLink::forField(SecretRecordLink::SOURCE_MIGRATION, self::TABLE, self::COLUMN, 5))],
            ['identifier' => self::IDENTIFIER, 'metadata' => json_encode(SecretRecordLink::forField(SecretRecordLink::SOURCE_MIGRATION, self::TABLE, self::COLUMN, 6))],
        ]);

        self::assertSame([self::IDENTIFIER => [5, 6]], $lookup->linksOfColumn(self::TABLE, self::COLUMN));
    }

    /**
     * @param list<array<string, mixed>> $rows
     */
    private function lookup(array $rows): LinkedSecretLookup
    {
        $result = self::createStub(Result::class);
        $result->method('fetchAllAssociative')->willReturn($rows);

        $queryBuilder = self::createStub(QueryBuilder::class);
        $queryBuilder->method('select')->willReturnSelf();
        $queryBuilder->method('from')->willReturnSelf();
        $queryBuilder->method('where')->willReturnSelf();
        $queryBuilder->method('executeQuery')->willReturn($result);

        $connectionPool = self::createStub(ConnectionPool::class);
        $connectionPool->method('getQueryBuilderForTable')->willReturn($queryBuilder);

        $recordLinkFactory = self::createStub(RecordLinkFactoryInterface::class);
        $recordLinkFactory->method('liveUid')->willReturnCallback(static fn (string $table, int $uid): int => $uid === 12 ? 5 : $uid);

        return new LinkedSecretLookup($connectionPool, $recordLinkFactory);
    }
}
