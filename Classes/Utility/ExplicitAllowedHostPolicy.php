<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Utility;

use function is_array;
use function is_string;

/**
 * Requires an address host to be named literally in TYPO3's outbound allowlist.
 *
 * This is stricter than the ordinary SSRF gate, which deliberately permits a
 * verified public address when no allowlist is configured. Reading a local
 * credential needs an operator-controlled destination first, so neither an
 * empty list nor a wildcard is sufficient at this boundary.
 */
final readonly class ExplicitAllowedHostPolicy
{
    public function allows(string $address): bool
    {
        $host = parse_url(trim($address), PHP_URL_HOST);
        if (!is_string($host)) {
            return false;
        }

        // parse_url() retains brackets around IPv6 literals. Match the same
        // bare, case-insensitive host spelling used by the HTTP client gate.
        if (str_starts_with($host, '[') && str_ends_with($host, ']')) {
            $host = substr($host, 1, -1);
        }
        $host = rtrim(strtolower($host), '.');
        if ($host === '' || str_contains($host, '*')) {
            return false;
        }

        /** @var array<string, mixed> $confVars */
        $confVars = is_array($GLOBALS['TYPO3_CONF_VARS'] ?? null) ? $GLOBALS['TYPO3_CONF_VARS'] : [];
        /** @var array<string, mixed> $httpConfig */
        $httpConfig   = is_array($confVars['HTTP'] ?? null) ? $confVars['HTTP'] : [];
        $allowedHosts = $httpConfig['allowed_hosts'] ?? null;
        if (!is_array($allowedHosts)) {
            return false;
        }

        foreach ($allowedHosts as $allowedHost) {
            if (is_string($allowedHost) && strtolower($allowedHost) === $host) {
                return true;
            }
        }

        return false;
    }
}
