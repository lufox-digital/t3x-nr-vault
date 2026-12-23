<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Functional\Fixtures;

use Closure;
use Symfony\Component\DependencyInjection\Container;
use TYPO3\CMS\Core\EventDispatcher\ListenerProvider;

/**
 * Adds an event listener to the running test instance.
 */
trait EventListenerTrait
{
    /**
     * @param class-string           $event
     * @param Closure(object): mixed $listener
     */
    private function listen(string $event, Closure $listener): void
    {
        $container = $this->getContainer();
        self::assertInstanceOf(Container::class, $container);
        $service = 'test.listener.' . $event;
        $container->set($service, $listener);
        /** @phpstan-ignore classConstant.internalClass */
        $provider = $this->get(ListenerProvider::class);
        /** @phpstan-ignore method.internal */
        $provider->addListener($event, $service);
    }
}
