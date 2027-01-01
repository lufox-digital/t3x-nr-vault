<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Unit\Hook;

use Closure;
use RuntimeException;

use function array_filter;
use function array_key_exists;
use function array_map;
use function array_merge;
use function array_reverse;
use function array_values;
use function count;
use function is_array;
use function is_scalar;
use function ksort;
use function max;

/**
 * The tables the hook reads and writes. Every value is a string, as some
 * database drivers return it. A query for a column that does not exist throws.
 */
final class RecordTables
{
    /** @var array<string, array<int, array<string, string|null>>> table => uid => row */
    public array $rows = [];

    /** @var list<string> the table of every query */
    public array $reads = [];

    /** The query that is being built. */
    public RecordQuery $query;

    /** @var list<array<string, string|null>> what the last query found */
    public array $found = [];

    /** @var (Closure(string, list<string>): void)|null called with table and columns; may throw */
    public ?Closure $beforeRead = null;

    /** @var (Closure(string, array<string, mixed>, array<string, mixed>): void)|null called with table, values and criteria; may throw */
    public ?Closure $beforeUpdate = null;

    /** @var array<string, list<string>> */
    private array $parameters = [];

    /** @var array<string, Closure(array<string, string|null>): bool> */
    private array $conditions = [];

    public function __construct()
    {
        $this->query = new RecordQuery();
    }

    public function parameter(mixed $value): string
    {
        $name                    = ':' . count($this->parameters);
        $this->parameters[$name] = array_map(self::asText(...), is_array($value) ? array_values($value) : [$value]);

        return $name;
    }

    /**
     * @param Closure(string, list<string>): bool $holds gets the stored value and the parameter's values
     */
    public function condition(string $column, string $parameter, Closure $holds): string
    {
        $name                    = '#' . count($this->conditions);
        $values                  = $this->parameters[$parameter];
        $this->conditions[$name] = static function (array $row) use ($column, $holds, $values): bool {
            /** @var array<string, string|null> $row */
            $stored = self::read($row, $column);

            return $stored !== null && $holds($stored, $values);
        };

        return $name;
    }

    /**
     * @param list<string> $names
     */
    public function anyOf(array $names): string
    {
        $name                    = '#' . count($this->conditions);
        $this->conditions[$name] = function (array $row) use ($names): bool {
            /** @var array<string, string|null> $row */
            return array_filter($names, fn (string $single): bool => $this->conditions[$single]($row)) !== [];
        };

        return $name;
    }

    public function run(): void
    {
        $query = $this->query;
        if ($query->table === '' || $query->columns === []) {
            throw new RuntimeException('A query without a table or a column', 1799000001);
        }

        $this->reads[] = $query->table;
        if ($this->beforeRead instanceof Closure) {
            ($this->beforeRead)($query->table, $query->columns);
        }

        $rows = $this->rows[$query->table] ?? [];
        ksort($rows);
        $rows = array_values(array_filter($rows, fn (array $row): bool => array_filter($query->leavesOut, static fn (string $column): bool => ($row[$column] ?? '0') !== '0') === []
            && array_filter($query->conditions, fn (string $name): bool => !$this->conditions[$name]($row)) === []));
        if ($query->columns === [RecordQuery::COUNT]) {
            $this->found = [[RecordQuery::COUNT => (string) count($rows)]];

            return;
        }

        $this->found = self::project($query->newestFirst ? array_reverse($rows) : $rows, $query->columns);
    }

    /**
     * @param list<string>         $columns
     * @param array<string, mixed> $criteria
     *
     * @return list<array<string, string|null>>
     */
    public function find(string $table, array $columns, array $criteria): array
    {
        $this->reads[] = $table;
        if ($this->beforeRead instanceof Closure) {
            ($this->beforeRead)($table, $columns);
        }

        return $this->found = self::project(array_values($this->matching($table, $criteria)), $columns);
    }

    /**
     * @param array<string, mixed> $values
     * @param array<string, mixed> $criteria
     */
    public function update(string $table, array $values, array $criteria = []): int
    {
        if ($this->beforeUpdate instanceof Closure) {
            ($this->beforeUpdate)($table, $values, $criteria);
        }

        $matching = $this->matching($table, $criteria);
        foreach ($matching as $uid => $row) {
            $this->rows[$table][$uid] = array_merge($row, array_map(self::asText(...), $values));
        }

        return count($matching);
    }

    /**
     * @param array<string, mixed> $values
     */
    public function insert(string $table, array $values): int
    {
        $uid                      = count($this->rows[$table] ?? []) === 0 ? 1 : max(array_keys($this->rows[$table])) + 1;
        $this->rows[$table][$uid] = ['uid' => (string) $uid] + array_map(self::asText(...), $values);

        return 1;
    }

    /**
     * @param array<string, mixed> $criteria
     */
    public function delete(string $table, array $criteria = []): int
    {
        $matching = $this->matching($table, $criteria);
        foreach (array_keys($matching) as $uid) {
            unset($this->rows[$table][$uid]);
        }

        return count($matching);
    }

    /**
     * @param array<string, mixed> $criteria
     *
     * @return array<int, array<string, string|null>>
     */
    private function matching(string $table, array $criteria): array
    {
        return array_filter($this->rows[$table] ?? [], static function (array $row) use ($criteria): bool {
            foreach ($criteria as $column => $value) {
                if (self::read($row, $column) !== self::asText($value)) {
                    return false;
                }
            }

            return true;
        });
    }

    /**
     * @param list<array<string, string|null>> $rows
     * @param list<string>                     $columns
     *
     * @return list<array<string, string|null>>
     */
    private static function project(array $rows, array $columns): array
    {
        if ($columns === []) {
            throw new RuntimeException('A query without a column', 1799000002);
        }

        return $columns === ['*'] ? $rows : array_map(static function (array $row) use ($columns): array {
            $projected = [];
            foreach ($columns as $column) {
                $projected[$column] = self::read($row, $column);
            }

            return $projected;
        }, $rows);
    }

    /**
     * @param array<string, string|null> $row
     */
    private static function read(array $row, string $column): ?string
    {
        if (!array_key_exists($column, $row)) {
            throw new RuntimeException('Unknown column ' . $column, 1799000003);
        }

        return $row[$column];
    }

    private static function asText(mixed $value): string
    {
        return is_scalar($value) ? (string) $value : '';
    }
}
