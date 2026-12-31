<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Functional\Command;

use Netresearch\NrVault\Command\VaultStoreCommand;
use Netresearch\NrVault\Exception\AccessDeniedException;
use Netresearch\NrVault\Service\VaultServiceInterface;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use TYPO3\CMS\Core\Authentication\CommandLineUserAuthentication;
use TYPO3\CMS\Core\Utility\GeneralUtility;

/**
 * #524: now that `--groups` reaches the service, changing the group tiers of
 * an existing secret is a policy change and needs `secret.manage_policy`,
 * which the default CLI allowlist does not hold.
 */
#[CoversClass(VaultStoreCommand::class)]
final class VaultStoreCommandCliDefaultAllowlistTest extends AbstractVaultStoreCommandCliTestCase
{
    /** @var array<string, mixed> */
    protected array $extensionConfiguration = [
        'auditHmacEpoch' => 1,
        'allowCliAccess' => true,
    ];

    #[Test]
    public function changingTheGroupsOfAnExistingSecretIsDeniedWithoutManagePolicy(): void
    {
        [$exitCode, $display, $groups] = $this->changeGroupsAsCliUser();

        self::assertSame(1, $exitCode);
        self::assertStringContainsString('secret.manage_policy', $display);
        self::assertSame([1], $groups);
    }

    #[Test]
    public function changingTheContextOfAnExistingSecretIsDeniedWithoutManagePolicy(): void
    {
        [$exitCode, $display, $context] = $this->storeContextAsCliUser('staging');

        self::assertSame(1, $exitCode);
        self::assertStringContainsString('secret.manage_policy', $display);
        self::assertSame('payment', $context);
    }

    /**
     * The metadata comes back from the database, where 1.0 is 1.
     */
    #[Test]
    public function aNewValueWithTheSameMetadataNeedsNoManagePolicy(): void
    {
        $GLOBALS['BE_USER'] = GeneralUtility::makeInstance(CommandLineUserAuthentication::class);
        $vaultService       = $this->get(VaultServiceInterface::class);
        $vaultService->store('cli_metadata', 'first', ['metadata' => ['weight' => 1.0]]);

        $vaultService->store('cli_metadata', 'second', ['metadata' => ['weight' => 1.0]]);
        $vaultService->store('cli_metadata', 'third', ['mergeMetadata' => ['weight' => 1.0]]);

        self::assertSame('third', $vaultService->retrieve('cli_metadata'));
        $this->expectException(AccessDeniedException::class);
        $vaultService->store('cli_metadata', 'fourth', ['mergeMetadata' => ['weight' => 1.5]]);
    }

    #[Test]
    public function aNewValueWithTheSameContextNeedsNoManagePolicy(): void
    {
        [$exitCode, $display, $context] = $this->storeContextAsCliUser('payment');

        self::assertSame(0, $exitCode, $display);
        self::assertSame('payment', $context);
    }
}
