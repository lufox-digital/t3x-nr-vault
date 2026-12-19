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
 * A scope in which a workspace publish applies the secret change an editor
 * staged for a version (#614).
 *
 * Who may publish is decided by the workspace stage and publish permissions,
 * not by the publishing user's vault rights: the publish reads the draft
 * secret, rotates or deletes the live secret and deletes the draft. Inside a
 * scope the access checks of {@see AccessControlService} pass for exactly the
 * identifiers the scope names, and for the operations that publish needs
 * (read, rotate, delete, and create for the draft of a staged change). The actor stays the ambient backend user, so the
 * audit entries name the publishing user. The scope never opens what a
 * technical actor, a frontend request, the CLI placeholder or a disabled user
 * is refused.
 *
 * Only {@see \Netresearch\NrVault\Hook\WorkspaceSecretDrafts} opens one, and
 * only for identifiers of a change the workspace recorded. Plain
 * per-service-instance stack, as {@see TechnicalActorContext}: a scope is
 * strictly LIFO through try/finally and must not span a fiber suspension.
 */
final class WorkspacePublishScope
{
    /** @var list<list<string>> */
    private array $scopes = [];

    /**
     * Run $fn with the checks passing for $identifiers. Scopes nest; each one
     * ends when $fn returns or throws.
     *
     * @template T
     *
     * @param list<string>  $identifiers
     * @param callable(): T $fn
     *
     * @return T
     */
    public function run(array $identifiers, callable $fn): mixed
    {
        $this->scopes[] = $identifiers;

        try {
            return $fn();
        } finally {
            array_pop($this->scopes);
        }
    }

    /**
     * Does an active scope name this identifier?
     */
    public function covers(string $identifier): bool
    {
        foreach ($this->scopes as $identifiers) {
            if (in_array($identifier, $identifiers, true)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Is any scope active? Operation permissions carry no identifier; the
     * per-secret check that precedes each of them is what binds the scope to
     * its identifiers.
     */
    public function isActive(): bool
    {
        return $this->scopes !== [];
    }
}
