<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Functional\Fixtures;

use Closure;

/**
 * Runs a callback once inside a DataHandler run, so a test can make a later
 * step fail: between the vault hooks' look at a submitted record and the write
 * of that record, or between their preparation of a command and the command.
 */
final class CallbackDataHandlerHook
{
    /** @var (Closure(): void)|null after the vault hooks accepted a submitted record, before core checks its values */
    public static ?Closure $beforeCheck = null;

    /** @var (Closure(): void)|null */
    public static ?Closure $beforeWrite = null;

    /** @var (Closure(): void)|null after core wrote the row */
    public static ?Closure $afterWrite = null;

    /** @var (Closure(): void)|null */
    public static ?Closure $beforeCommand = null;

    /** @var (Closure(): void)|null after a command, before the hooks registered behind this one */
    public static ?Closure $afterCommand = null;

    /** @var (Closure(): void)|null after the vault hooks saw the record core is about to delete */
    public static ?Closure $onDelete = null;

    public function processDatamap_preProcessFieldArray(): void // NOSONAR: TYPO3 DataHandler hook method name (fixed API contract)
    {
        $callback          = self::$beforeCheck;
        self::$beforeCheck = null;
        if ($callback instanceof Closure) {
            $callback();
        }
    }

    public function processDatamap_postProcessFieldArray(): void // NOSONAR: TYPO3 DataHandler hook method name (fixed API contract)
    {
        $callback          = self::$beforeWrite;
        self::$beforeWrite = null;
        if ($callback instanceof Closure) {
            $callback();
        }
    }

    public function processDatamap_afterDatabaseOperations(): void // NOSONAR: TYPO3 DataHandler hook method name (fixed API contract)
    {
        $callback         = self::$afterWrite;
        self::$afterWrite = null;
        if ($callback instanceof Closure) {
            $callback();
        }
    }

    public function processCmdmap_deleteAction(): void // NOSONAR: TYPO3 DataHandler hook method name (fixed API contract)
    {
        $callback       = self::$onDelete;
        self::$onDelete = null;
        if ($callback instanceof Closure) {
            $callback();
        }
    }

    public function processCmdmap_postProcess(): void // NOSONAR: TYPO3 DataHandler hook method name (fixed API contract)
    {
        $callback           = self::$afterCommand;
        self::$afterCommand = null;
        if ($callback instanceof Closure) {
            $callback();
        }
    }

    public function processCmdmap(): void
    {
        $callback            = self::$beforeCommand;
        self::$beforeCommand = null;
        if ($callback instanceof Closure) {
            $callback();
        }
    }
}
