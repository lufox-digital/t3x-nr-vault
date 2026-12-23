<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Functional\Hook\Fixtures;

use TYPO3\CMS\Core\DataHandling\DataHandler;

/**
 * A DataHandler hook of another extension that runs a command once more on the
 * DataHandler it is given, inside that command.
 */
final class RestartingHook
{
    private static bool $restarted = false;

    public function processCmdmap_preProcess(string $command, string $table, string|int $id, mixed $value, DataHandler $dataHandler): void
    {
        if (self::$restarted) {
            return;
        }

        self::$restarted = true;

        try {
            $dataHandler->start([], [$table => [$id => [$command => $value]]]);
            $dataHandler->process_cmdmap();
        } finally {
            self::$restarted = false;
        }
    }
}
