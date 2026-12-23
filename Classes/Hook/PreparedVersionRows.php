<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Hook;

use Psr\Log\LoggerInterface;
use Throwable;
use TYPO3\CMS\Core\Database\ConnectionPool;
use TYPO3\CMS\Core\DataHandling\DataHandler;
use WeakReference;

use function in_array;

/**
 * The version rows both vault hooks set to the live identifiers for a publish,
 * and what they held before (#677).
 *
 * Core calls no hook when a command throws. A row that was prepared for such a
 * publish is put back at the start of a later command map, before the same
 * version is published again, or when PHP ends. A process that is killed
 * leaves the row as prepared.
 *
 * A row is put back only while it is still that version of that workspace and
 * its column holds exactly what was written for the publish: a later write
 * wins, and a row core swapped with the live record is not touched.
 */
final class PreparedVersionRows
{
    /** @var array<string, array{dataHandler: WeakReference<DataHandler>, table: string, uid: int, workspace: int, column: string, held: string, written: string}> */
    private array $rows = [];

    private bool $restoresAtShutdown = false;

    public function __construct(
        private readonly ConnectionPool $connectionPool,
        private readonly LoggerInterface $logger,
    ) {}

    /**
     * Set the column of a version for its publish. $held is what it holds now.
     */
    public function write(DataHandler $dataHandler, string $table, int $uid, int $workspace, string $column, string $held, string $written): void
    {
        $this->restoreAtShutdown();
        // Noted before the write: taking back a write that did not happen
        // matches no row.
        $this->rows[$this->key($table, $uid, $column)] = [
            'dataHandler' => WeakReference::create($dataHandler),
            'table'       => $table,
            'uid'         => $uid,
            'workspace'   => $workspace,
            'column'      => $column,
            'held'        => $held,
            'written'     => $written,
        ];
        $this->connectionPool->getConnectionForTable($table)->update($table, [$column => $written], ['uid' => $uid]);
    }

    /**
     * The publish ended and core left the version in place: it gets back what
     * it held. A failing write throws, and the row stays noted.
     */
    public function takeBack(string $table, int $uid, string $column): void
    {
        $key = $this->key($table, $uid, $column);
        $row = $this->rows[$key] ?? null;
        if ($row === null) {
            return;
        }

        $this->connectionPool->getConnectionForTable($table)->update(
            $table,
            [$column => $row['held']],
            ['uid' => $uid, 't3ver_wsid' => $row['workspace'], $column => $row['written']],
        );
        unset($this->rows[$key]);
    }

    /**
     * The publish ended and core removed the version.
     */
    public function forget(string $table, int $uid, string $column): void
    {
        unset($this->rows[$this->key($table, $uid, $column)]);
    }

    /**
     * A command map of $dataHandler starts. A command that prepared a row for
     * this DataHandler, or for one that PHP has freed, threw: core never nests
     * a DataHandler in itself. The command of any other one may still run,
     * around this one.
     */
    public function restoreLeftOver(DataHandler $dataHandler): void
    {
        $this->restore(static fn (array $row): bool => in_array($row['dataHandler']->get(), [null, $dataHandler], true));
    }

    /**
     * This version is about to be published: an earlier publish of it is over.
     */
    public function restoreVersion(string $table, int $uid): void
    {
        $this->restore(static fn (array $row): bool => $row['table'] === $table && $row['uid'] === $uid);
    }

    /**
     * An exception nobody catches, a time or memory limit and exit() all run
     * the shutdown functions, and no command runs any more by then. The
     * reference is weak, so a service that is gone is not kept alive for them.
     */
    private function restoreAtShutdown(): void
    {
        if ($this->restoresAtShutdown) {
            return;
        }

        $this->restoresAtShutdown = true;
        $self                     = WeakReference::create($this);
        register_shutdown_function(static function () use ($self): void {
            $self->get()?->restore(static fn (): bool => true);
        });
    }

    /**
     * @param callable(array{dataHandler: WeakReference<DataHandler>, table: string, uid: int, workspace: int, column: string, held: string, written: string}): bool $isLeftOver
     */
    private function restore(callable $isLeftOver): void
    {
        foreach ($this->rows as $row) {
            if (!$isLeftOver($row)) {
                continue;
            }

            try {
                $this->takeBack($row['table'], $row['uid'], $row['column']);
            } catch (Throwable $e) {
                $this->logger->error('A workspace version could not be put back after its publish failed; its vault field names the live secret', [
                    'table'          => $row['table'],
                    'uid'            => $row['uid'],
                    'column'         => $row['column'],
                    'exceptionClass' => $e::class,
                ]);
            }
        }
    }

    private function key(string $table, int $uid, string $column): string
    {
        return $table . ':' . $uid . ':' . $column;
    }
}
