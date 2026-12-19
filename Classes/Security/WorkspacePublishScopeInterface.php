<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Security;

/**
 * A scope in which a workspace publish applies the secret change an editor
 * staged for a version (#614).
 *
 * Who may publish is decided by the workspace stage and publish permissions,
 * not by the publishing user's vault rights: the publish reads the draft
 * secret, rotates or deletes the live secret and deletes the draft. Inside a
 * scope the access checks of {@see AccessControlService} pass for exactly the
 * identifiers the scope names, and for the operations that publish needs
 * (read, rotate, delete). The actor stays the ambient backend user, so the
 * audit entries name the publishing user.
 *
 * Only the workspace publish code opens a scope; it is not part of
 * {@see \Netresearch\NrVault\Service\VaultServiceInterface}.
 */
interface WorkspacePublishScopeInterface
{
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
    public function run(array $identifiers, callable $fn): mixed;

    /**
     * Does an active scope name this identifier?
     */
    public function covers(string $identifier): bool;

    /**
     * Is any scope active? Operation permissions carry no identifier; the
     * per-secret check that precedes each of them is what binds the scope to
     * its identifiers.
     */
    public function isActive(): bool;
}
