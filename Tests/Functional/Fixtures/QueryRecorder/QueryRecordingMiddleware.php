<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Functional\Fixtures\QueryRecorder;

use Doctrine\DBAL\Driver;
use Doctrine\DBAL\Driver\Middleware;
use Netresearch\NrVault\Tests\Support\SimulatedFailureException;

/**
 * Test-only Doctrine driver middleware: records every statement the
 * connection sends, with whether a transaction was open at that moment.
 *
 * It sits below the vault adapter and repository, so a test can observe
 * where a read happens on the stock wiring, where any decorator around the
 * adapter would make `VaultService::mutate()` skip its transaction. Recording
 * is off until a test calls {@see self::start()}.
 *
 * It also refuses the statements that match {@see self::$refusedPattern}, so a
 * test can make one write fail and let the writes around it pass.
 */
final class QueryRecordingMiddleware implements Middleware
{
    /** @var list<array{sql: string, inTransaction: bool}>|null */
    public static ?array $queries = null;

    /** Regular expression of the statements that fail; null for none */
    public static ?string $refusedPattern = null;

    public static int $refusals = 0;

    /** How many matching statements fail before the others pass; null for all */
    public static ?int $refusalLimit = null;

    /**
     * @param int|null $limit see {@see self::$refusalLimit}
     */
    public static function refuse(string $pattern, ?int $limit = null): void
    {
        self::$refusedPattern = $pattern;
        self::$refusalLimit   = $limit;
        self::$refusals       = 0;
    }

    public static function start(): void
    {
        self::$queries = [];
    }

    /**
     * Stop recording and return what was recorded.
     *
     * @return list<array{sql: string, inTransaction: bool}>
     */
    public static function stop(): array
    {
        $queries       = self::$queries ?? [];
        self::$queries = null;

        return $queries;
    }

    public static function record(string $sql, bool $inTransaction): void
    {
        if (self::$queries !== null) {
            self::$queries[] = ['sql' => $sql, 'inTransaction' => $inTransaction];
        }

        if (self::$refusedPattern !== null
            && (self::$refusalLimit === null || self::$refusals < self::$refusalLimit)
            && preg_match(self::$refusedPattern, $sql) === 1
        ) {
            ++self::$refusals;

            throw new SimulatedFailureException('The database refused the statement', 1798225201);
        }
    }

    public function wrap(Driver $driver): Driver
    {
        return new QueryRecordingDriver($driver);
    }
}
