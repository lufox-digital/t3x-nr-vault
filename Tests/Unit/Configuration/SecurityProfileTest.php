<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Unit\Configuration;

use Netresearch\NrVault\Configuration\SecurityProfile;
use Netresearch\NrVault\Tests\Unit\TestCase;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;

#[CoversClass(SecurityProfile::class)]
final class SecurityProfileTest extends TestCase
{
    #[Test]
    public function standardIsNotHardened(): void
    {
        self::assertFalse(SecurityProfile::Standard->isHardened());
    }

    #[Test]
    public function hardenedIsHardened(): void
    {
        self::assertTrue(SecurityProfile::Hardened->isHardened());
    }

    /**
     * `ExtensionConfiguration::getSecurityProfile()` looks the stored setting up
     * with `tryFrom()`, so a changed backing value makes an existing
     * configuration unreadable.
     */
    #[Test]
    #[DataProvider('configurationValueProvider')]
    public function profilesAreBackedByStableConfigurationValues(string $configured, SecurityProfile $expected): void
    {
        self::assertSame($expected, SecurityProfile::tryFrom($configured));
    }

    /**
     * @return iterable<string, array{string, SecurityProfile}>
     */
    public static function configurationValueProvider(): iterable
    {
        yield 'standard' => ['standard', SecurityProfile::Standard];
        yield 'hardened' => ['hardened', SecurityProfile::Hardened];
    }

    #[Test]
    public function unknownValueIsNotAProfile(): void
    {
        self::assertNull(SecurityProfile::tryFrom('military-grade'));
    }
}
