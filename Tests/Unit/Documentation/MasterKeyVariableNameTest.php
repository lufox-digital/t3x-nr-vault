<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Unit\Documentation;

use Netresearch\NrVault\Configuration\ExtensionConfiguration;
use Netresearch\NrVault\Tests\Unit\TestCase;
use PHPUnit\Framework\Attributes\CoversNothing;
use PHPUnit\Framework\Attributes\Test;
use Symfony\Component\Finder\Finder;

use function dirname;
use function strlen;

/**
 * The manual, the backend labels and the code name the variable that the
 * environment provider reads by default.
 */
#[CoversNothing]
final class MasterKeyVariableNameTest extends TestCase
{
    #[Test]
    public function eachNamedMasterKeyVariableIsTheDefaultOfTheProvider(): void
    {
        $root  = dirname(__DIR__, 3);
        $files = Finder::create()
            ->files()
            ->in([$root . '/Classes', $root . '/Documentation', $root . '/Resources/Private'])
            ->append([$root . '/README.md', $root . '/ext_conf_template.txt']);
        $namesByFile = [];

        foreach ($files as $file) {
            preg_match_all('~\b[A-Z0-9_]*VAULT_MASTER_KEY\b~', (string) file_get_contents($file->getPathname()), $matches);

            foreach ($matches[0] as $name) {
                $namesByFile[$name][substr($file->getPathname(), strlen($root) + 1)] = true;
            }
        }

        self::assertArrayHasKey(ExtensionConfiguration::DEFAULT_MASTER_KEY_SOURCE, $namesByFile);
        unset($namesByFile[ExtensionConfiguration::DEFAULT_MASTER_KEY_SOURCE]);
        self::assertSame([], array_map(array_keys(...), $namesByFile));
    }
}
