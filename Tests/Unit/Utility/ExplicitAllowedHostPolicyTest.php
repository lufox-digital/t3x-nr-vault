<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Unit\Utility;

use Netresearch\NrVault\Tests\Unit\TestCase;
use Netresearch\NrVault\Utility\ExplicitAllowedHostPolicy;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;

#[CoversClass(ExplicitAllowedHostPolicy::class)]
final class ExplicitAllowedHostPolicyTest extends TestCase
{
    private ExplicitAllowedHostPolicy $subject;

    protected function setUp(): void
    {
        parent::setUp();

        $GLOBALS['TYPO3_CONF_VARS'] = [];
        $this->subject              = new ExplicitAllowedHostPolicy();
    }

    protected function tearDown(): void
    {
        unset($GLOBALS['TYPO3_CONF_VARS']);

        parent::tearDown();
    }

    #[Test]
    public function anEmptyAllowlistRefusesAPublicDestination(): void
    {
        self::assertFalse($this->subject->allows('https://vault.example.com:8200'));
    }

    #[Test]
    public function aLiteralEntryAllowsTheSameHost(): void
    {
        $GLOBALS['TYPO3_CONF_VARS']['HTTP']['allowed_hosts'] = ['vault.example.com'];

        self::assertTrue($this->subject->allows('https://VAULT.EXAMPLE.COM:8200'));
    }

    #[Test]
    public function aWildcardEntryDoesNotApproveACredentialDestination(): void
    {
        $GLOBALS['TYPO3_CONF_VARS']['HTTP']['allowed_hosts'] = ['*.example.com'];

        self::assertFalse($this->subject->allows('https://vault.example.com:8200'));
    }

    #[Test]
    public function aWildcardCannotActAsALiteralDestination(): void
    {
        $GLOBALS['TYPO3_CONF_VARS']['HTTP']['allowed_hosts'] = ['*.example.com'];

        self::assertFalse($this->subject->allows('https://*.example.com'));
    }

    #[Test]
    public function anIpv6LoopbackRequiresItsLiteralEntry(): void
    {
        $GLOBALS['TYPO3_CONF_VARS']['HTTP']['allowed_hosts'] = ['::1'];

        self::assertTrue($this->subject->allows('https://[::1]:8200'));
    }

    #[Test]
    public function anInvalidAddressIsRefused(): void
    {
        $GLOBALS['TYPO3_CONF_VARS']['HTTP']['allowed_hosts'] = ['vault.example.com'];

        self::assertFalse($this->subject->allows('not a URL'));
    }
}
