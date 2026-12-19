<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Security;

use function array_pop;
use function in_array;

/**
 * Plain per-service-instance stack, as {@see TechnicalActorContext}: a scope
 * is strictly LIFO through try/finally and must not span a fiber suspension.
 */
final class WorkspacePublishScope implements WorkspacePublishScopeInterface
{
    /** @var list<list<string>> */
    private array $scopes = [];

    public function run(array $identifiers, callable $fn): mixed
    {
        $this->scopes[] = $identifiers;

        try {
            return $fn();
        } finally {
            array_pop($this->scopes);
        }
    }

    public function covers(string $identifier): bool
    {
        foreach ($this->scopes as $identifiers) {
            if (in_array($identifier, $identifiers, true)) {
                return true;
            }
        }

        return false;
    }

    public function isActive(): bool
    {
        return $this->scopes !== [];
    }
}
