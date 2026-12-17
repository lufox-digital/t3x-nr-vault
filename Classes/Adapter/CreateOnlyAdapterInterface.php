<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Adapter;

use Netresearch\NrVault\Domain\Model\Secret;
use Netresearch\NrVault\Exception\SecretAlreadyExistsException;

/**
 * An adapter whose storage can decide "create, never overwrite" in the write
 * itself.
 *
 * {@see \Netresearch\NrVault\Service\VaultService::create()} calls it. For an
 * adapter without this interface the service looks the identifier up and then
 * calls `store()`, which leaves a window for a secret created in between.
 */
interface CreateOnlyAdapterInterface
{
    /**
     * Store a new secret and return it with its assigned UID.
     *
     * The write itself must decide whether the identifier is free, not a
     * lookup before it. When it is taken, by a disabled secret or one without
     * a value too, nothing of the existing secret changes, at any time: not
     * its record and not a value kept outside the database.
     *
     * @throws SecretAlreadyExistsException
     */
    public function create(Secret $secret): Secret;
}
