<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Unit\Hook;

use Closure;
use Doctrine\DBAL\Result;
use PHPUnit\Framework\TestCase;
use RuntimeException;
use Throwable;
use TYPO3\CMS\Core\Database\Connection;
use TYPO3\CMS\Core\Database\ConnectionPool;
use TYPO3\CMS\Core\Database\Query\Expression\CompositeExpression;
use TYPO3\CMS\Core\Database\Query\Expression\ExpressionBuilder;
use TYPO3\CMS\Core\Database\Query\QueryBuilder;
use TYPO3\CMS\Core\Database\Query\Restriction\EndTimeRestriction;
use TYPO3\CMS\Core\Database\Query\Restriction\HiddenRestriction;
use TYPO3\CMS\Core\Database\Query\Restriction\QueryRestrictionContainerInterface;
use TYPO3\CMS\Core\Database\Query\Restriction\StartTimeRestriction;

use function array_slice;
use function count;
use function in_array;
use function is_array;

/**
 * Answers the queries of the hooks from rows held in memory, so a test states
 * which rows there are and asserts on the rows that are found or changed. It
 * knows nothing of SQL: the functional tests run the queries on a database.
 *
 * @phpstan-require-extends TestCase
 */
trait WorkspaceVersionLookupRowsTrait
{
    /** @var array<string, list<array<string, mixed>>> table => rows */
    private array $rows = [];

    /** @var list<string> tables whose reads and writes throw */
    private array $brokenTables = [];

    private function poolOverRows(): ConnectionPool
    {
        $connection = $this->connectionOverRows();
        $pool       = self::createStub(ConnectionPool::class);
        $pool->method('getQueryBuilderForTable')->willReturnCallback($this->queryOverRows(...));
        $pool->method('getConnectionForTable')->willReturn($connection);

        return $pool;
    }

    /**
     * @return array<string, mixed>
     */
    private function row(string $table, int $uid): array
    {
        foreach ($this->rows[$table] ?? [] as $row) {
            if (self::sameValue($row['uid'] ?? null, $uid)) {
                return $row;
            }
        }

        self::fail('There is no row ' . $uid . ' in ' . $table);
    }

    private static function sameValue(mixed $held, mixed $asked): bool
    {
        return is_scalar($held) && is_scalar($asked) && (string) $held === (string) $asked;
    }

    /**
     * @param array<array-key, mixed> $row
     *
     * @return array<string, mixed>
     */
    private static function namedColumns(array $row): array
    {
        $named = [];
        foreach ($row as $column => $value) {
            $named[(string) $column] = $value;
        }

        return $named;
    }

    private static function number(mixed $value): int
    {
        return is_numeric($value) ? (int) $value : 0;
    }

    /**
     * As in SQL, "%" stands for any text and "_" for one character, unless a
     * backslash stands before it.
     */
    private static function isLike(string $held, string $pattern): bool
    {
        $expression = preg_replace_callback('/\\\\(.)|(.)/su', static fn (array $part): string => match ($part[2] ?? '') {
            '%'     => '.*',
            '_'     => '.',
            ''      => preg_quote($part[1], '/'),
            default => preg_quote($part[2], '/'),
        }, $pattern);

        return preg_match('/^' . $expression . '$/su', $held) === 1;
    }

    private function failWhenBroken(string $table): void
    {
        if (in_array($table, $this->brokenTables, true)) {
            throw new RuntimeException('The table ' . $table . ' does not answer', 1798794000);
        }
    }

    private function queryOverRows(): QueryBuilder
    {
        /** @var array<string, Closure(array<string, mixed>): bool> $conditions */
        $conditions = [];
        /** @var array<string, mixed> $values */
        $values = [];
        /** @var list<string> $where */
        $where = [];
        /** @var list<string> $columns */
        $columns = [];
        $table   = '';
        $order   = [];
        $limit   = null;
        // What core hides from a query until the restriction is removed.
        $hides = [
            'deleted'                   => static fn (array $row): bool => self::number($row['deleted'] ?? 0) !== 0,
            HiddenRestriction::class    => static fn (array $row): bool => self::number($row['hidden'] ?? 0) !== 0,
            StartTimeRestriction::class => static fn (array $row): bool => self::number($row['starttime'] ?? 0) > time(),
            EndTimeRestriction::class   => static fn (array $row): bool => self::number($row['endtime'] ?? 0) !== 0 && self::number($row['endtime'] ?? 0) <= time(),
        ];

        $restrictions = self::createStub(QueryRestrictionContainerInterface::class);
        $restrictions->method('removeAll')->willReturnCallback(static function () use (&$hides, $restrictions): QueryRestrictionContainerInterface {
            $hides = [];

            return $restrictions;
        });
        $restrictions->method('removeByType')->willReturnCallback(static function (string $type) use (&$hides, $restrictions): QueryRestrictionContainerInterface {
            unset($hides[$type]);

            return $restrictions;
        });

        $compare = static function (string $sign, Closure $matches) use (&$conditions, &$values): Closure {
            return static function (string $field, string $parameter) use ($sign, $matches, &$conditions, &$values): string {
                self::assertNotSame('', $field, 'A condition without a column is no SQL');
                $asked                  = $values[$parameter];
                $condition              = $field . ' ' . $sign . ' ' . $parameter;
                $conditions[$condition] = static fn (array $row): bool => $matches($row[$field] ?? null, $asked);

                return $condition;
            };
        };
        $isIn       = static fn (mixed $held, mixed $asked): bool => is_array($asked) && array_filter($asked, static fn (mixed $value): bool => self::sameValue($held, $value)) !== [];
        $expression = self::createStub(ExpressionBuilder::class);
        $expression->method('eq')->willReturnCallback($compare('=', self::sameValue(...)));
        $expression->method('neq')->willReturnCallback($compare('<>', static fn (mixed $held, mixed $asked): bool => !self::sameValue($held, $asked)));
        $expression->method('gt')->willReturnCallback($compare('>', static fn (mixed $held, mixed $asked): bool => $held > $asked));
        $expression->method('in')->willReturnCallback($compare('IN', $isIn));
        $expression->method('notIn')->willReturnCallback($compare('NOT IN', static fn (mixed $held, mixed $asked): bool => !$isIn($held, $asked)));
        $expression->method('like')->willReturnCallback($compare('LIKE', static fn (mixed $held, mixed $asked): bool => \is_string($held) && \is_string($asked) && self::isLike($held, $asked)));
        $expression->method('or')->willReturnCallback(static function (?string ...$parts) use (&$conditions): CompositeExpression {
            $parts        = array_values(array_filter($parts, is_string(...)));
            $alternatives = array_map(static fn (string $part): Closure => $conditions[$part], $parts);
            $either       = CompositeExpression::or(...$parts);

            $conditions[(string) $either] = static function (array $row) use ($alternatives): bool {
                foreach ($alternatives as $holds) {
                    if ($holds(self::namedColumns($row))) {
                        return true;
                    }
                }

                return false;
            };

            return $either;
        });

        $query = self::createStub(QueryBuilder::class);
        $query->method('getRestrictions')->willReturn($restrictions);
        $query->method('expr')->willReturn($expression);
        $query->method('escapeLikeWildcards')->willReturnCallback(static fn (string $value): string => addcslashes($value, '_%'));
        $query->method('createNamedParameter')->willReturnCallback(static function (mixed $value) use (&$values): string {
            $name          = ':p' . count($values);
            $values[$name] = $value;

            return $name;
        });
        $query->method('select')->willReturnCallback(static function (string ...$names) use (&$columns, $query): QueryBuilder {
            self::assertNotSame([], $names, 'A query without a column is no SQL');
            $columns = array_values($names);

            return $query;
        });
        $query->method('count')->willReturnCallback(static function () use (&$columns, $query): QueryBuilder {
            $columns = [];

            return $query;
        });
        $query->method('from')->willReturnCallback(static function (string $name) use (&$table, $query): QueryBuilder {
            $table = $name;

            return $query;
        });
        $query->method('where')->willReturnCallback(static function (CompositeExpression|string ...$predicates) use (&$where, $query): QueryBuilder {
            $where = array_map(strval(...), array_values($predicates));

            return $query;
        });
        $query->method('andWhere')->willReturnCallback(static function (CompositeExpression|string ...$predicates) use (&$where, $query): QueryBuilder {
            $where = [...$where, ...array_map(strval(...), array_values($predicates))];

            return $query;
        });
        $query->method('orderBy')->willReturnCallback(static function (string $field, ?string $direction = null) use (&$order, $query): QueryBuilder {
            $order = [$field, $direction ?? 'ASC'];

            return $query;
        });
        $query->method('setMaxResults')->willReturnCallback(static function (?int $maximum) use (&$limit, $query): QueryBuilder {
            $limit = $maximum;

            return $query;
        });
        $query->method('executeQuery')->willReturnCallback(function () use (&$table, &$columns, &$where, &$order, &$limit, &$hides, &$conditions): Result {
            $this->failWhenBroken($table);
            self::assertArrayHasKey($table, $this->rows, 'A query names no known table');
            $found = array_values(array_filter($this->rows[$table], static function (array $row) use ($where, $hides, $conditions): bool {
                foreach ($hides as $isHidden) {
                    if ($isHidden($row)) {
                        return false;
                    }
                }

                foreach ($where as $condition) {
                    if (!$conditions[$condition]($row)) {
                        return false;
                    }
                }

                return true;
            }));
            if ($order !== []) {
                [$field, $direction] = $order;
                usort($found, static fn (array $a, array $b): int => $direction === 'DESC' ? ($b[$field] <=> $a[$field]) : ($a[$field] <=> $b[$field]));
            }

            $found = array_slice($found, 0, $limit);
            $count = count($found);
            if ($columns !== [] && $columns !== ['*']) {
                $found = array_map(static function (array $row) use ($columns): array {
                    self::assertSame([], array_values(array_diff($columns, array_keys($row))), 'A query for an unknown column fails');

                    return array_intersect_key($row, array_flip($columns));
                }, $found);
            }

            $result = self::createStub(Result::class);
            $result->method('fetchAllAssociative')->willReturn($found);
            $result->method('fetchAssociative')->willReturn($found[0] ?? false);
            $result->method('fetchOne')->willReturn($columns === [] ? $count : ($found === [] ? false : array_values($found[0])[0] ?? null));

            return $result;
        });

        return $query;
    }

    /**
     * Replaces each row that meets the criteria by what $changed returns, null
     * for a deleted one.
     *
     * @param array<array-key, mixed>                                    $criteria column => value
     * @param Closure(array<string, mixed>): (array<string, mixed>|null) $changed
     *
     * @return int the number of rows that met the criteria
     */
    private function changeRows(string $table, array $criteria, Closure $changed): int
    {
        $this->failWhenBroken($table);
        $count = 0;
        $kept  = [];
        foreach ($this->rows[$table] ?? [] as $row) {
            foreach ($criteria as $column => $value) {
                if (!self::sameValue($row[$column] ?? null, $value)) {
                    $kept[] = $row;

                    continue 2;
                }
            }

            ++$count;
            $row = $changed($row);
            if ($row !== null) {
                $kept[] = $row;
            }
        }

        $this->rows[$table] = $kept;

        return $count;
    }

    private function connectionOverRows(): Connection
    {
        $connection = self::createStub(Connection::class);
        $connection->method('update')->willReturnCallback(
            function (string $table, array $data, array $criteria): int {
                self::assertNotSame([], $data, 'An update without a column is no SQL');

                return $this->changeRows($table, $criteria, static fn (array $row): array => self::namedColumns([...$row, ...$data]));
            },
        );
        $connection->method('delete')->willReturnCallback(
            fn (string $table, array $criteria): int => $this->changeRows($table, $criteria, static fn (array $row): ?array => null),
        );
        $connection->method('insert')->willReturnCallback(
            function (string $table, array $data): int {
                $this->failWhenBroken($table);
                $this->rows[$table][] = self::namedColumns($data);

                return 1;
            },
        );
        $connection->method('transactional')->willReturnCallback(function (Closure $work) use ($connection): mixed {
            $before = $this->rows;

            try {
                return $work($connection);
            } catch (Throwable $e) {
                $this->rows = $before;

                throw $e;
            }
        });
        $connection->method('executeStatement')->willReturnCallback(function (string $sql, array $parameters): int {
            self::assertSame(1, preg_match('/^UPDATE (\w+) SET revision = revision \+ 1 WHERE uid = \?( AND revision = \?)?$/', $sql, $parts), $sql);
            self::assertCount(substr_count($sql, '?'), $parameters);

            return $this->changeRows(
                $parts[1],
                isset($parameters[1]) ? ['uid' => $parameters[0], 'revision' => $parameters[1]] : ['uid' => $parameters[0]],
                static fn (array $row): array => [...$row, 'revision' => self::number($row['revision'] ?? null) + 1],
            );
        });

        return $connection;
    }
}
