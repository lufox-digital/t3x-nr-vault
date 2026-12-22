<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Unit\Traits;

use Closure;
use ReflectionClass;
use TYPO3\CMS\Core\Authentication\BackendUserAuthentication;
use TYPO3\CMS\Core\DataHandling\DataHandler;

use function count;
use function function_exists;
use function gc_collect_cycles;
use function in_array;
use function spl_object_id;

/**
 * Two DataHandlers with the same object id, one after the other: what a hook
 * keeps for the first must not be found by the second.
 */
trait ReusedObjectIdTrait
{
    /**
     * Hands a DataHandler to $leaveBehind, which makes the hook under test keep
     * something for it, as a command or data map that throws does. Then frees
     * it and returns a new DataHandler that PHP gave its object id. Fails when
     * the first one is still alive, because then its id is not free.
     *
     * Neither has run its constructor, so logging is off. Skipped in Xdebug's
     * develop mode, which keeps the variables of thrown exceptions alive and
     * with them the first DataHandler.
     *
     * @param Closure(DataHandler): void $leaveBehind
     */
    protected function dataHandlerWithTheObjectIdOfAFreedOne(Closure $leaveBehind, BackendUserAuthentication $user): DataHandler
    {
        if (function_exists('xdebug_info') && in_array('develop', (array) xdebug_info('mode'), true)) {
            self::markTestSkipped('Xdebug develop mode keeps freed objects alive; run with XDEBUG_MODE=off.');
        }

        $factory = new ReflectionClass(DataHandler::class);
        gc_collect_cycles();

        $freed                = $factory->newInstanceWithoutConstructor();
        $freed->enableLogging = false;
        $freed->BE_USER       = $user;
        $freedId              = spl_object_id($freed);
        $leaveBehind($freed);
        unset($freed);
        gc_collect_cycles();

        $kept = [];
        do {
            $reused = $factory->newInstanceWithoutConstructor();
            $kept[] = $reused;
        } while (spl_object_id($reused) !== $freedId && count($kept) < 10000);

        self::assertSame($freedId, spl_object_id($reused), 'The object id was not reused: something keeps the first DataHandler alive.');
        $reused->enableLogging = false;
        $reused->BE_USER       = $user;

        return $reused;
    }
}
