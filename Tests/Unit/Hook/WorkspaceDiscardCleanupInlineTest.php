<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Unit\Hook;

use Netresearch\NrVault\Hook\VaultFailureReporter;
use Netresearch\NrVault\Hook\WorkspaceDiscardCleanup;
use Netresearch\NrVault\Hook\WorkspaceVersionLookup;
use Netresearch\NrVault\Service\VaultServiceInterface;
use Netresearch\NrVault\Tests\Unit\TestCase;
use Netresearch\NrVault\Utility\TranslationSharedSecretResolver;
use Netresearch\NrVault\Utility\VaultFieldResolver;
use PHPUnit\Framework\Attributes\AllowMockObjectsWithoutExpectations;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\MockObject\MockObject;
use Psr\Log\LoggerInterface;
use TYPO3\CMS\Core\Database\ConnectionPool;
use TYPO3\CMS\Core\Schema\TcaSchemaFactory;

/**
 * Whether a table has inline children to look up before a discard: only a
 * relation that leads to a table with vault fields, however deep, does.
 */
#[CoversClass(WorkspaceDiscardCleanup::class)]
#[AllowMockObjectsWithoutExpectations]
final class WorkspaceDiscardCleanupInlineTest extends TestCase
{
    protected TcaSchemaFactory&MockObject $tcaSchemaFactory;

    private WorkspaceDiscardCleanup $subject;

    protected function setUp(): void
    {
        parent::setUp();

        $this->tcaSchemaFactory = $this->createMock(TcaSchemaFactory::class);
        $vault                  = $this->createMock(VaultServiceInterface::class);
        $logger                 = $this->createMock(LoggerInterface::class);
        $pool                   = $this->createMock(ConnectionPool::class);
        $resolver               = new VaultFieldResolver($vault, $this->tcaSchemaFactory, $logger);

        foreach (['tx_top', 'tx_middle', 'tx_leaf', 'tx_plain_leaf', 'tx_loop'] as $table) {
            $GLOBALS['TCA'][$table]['ctrl'] = ['versioningWS' => true];
        }

        $this->relate('tx_top', 'tx_middle');
        $this->relate('tx_middle', 'tx_leaf');
        $this->relate('tx_loop', 'tx_loop');
        $this->mockTcaSchemaForTable('tx_top', []);
        $this->mockTcaSchemaForTable('tx_middle', []);
        $this->mockTcaSchemaForTable('tx_leaf', ['api_key' => ['renderType' => 'vaultSecret']]);
        $this->mockTcaSchemaForTable('tx_plain_leaf', ['title' => ['type' => 'input']]);
        $this->mockTcaSchemaForTable('tx_loop', []);

        $this->subject = new WorkspaceDiscardCleanup(
            $vault,
            new TranslationSharedSecretResolver($pool, $resolver),
            new WorkspaceVersionLookup($pool),
            new VaultFailureReporter($logger),
            $resolver,
        );
    }

    #[Test]
    public function aRelationThatLeadsToAVaultFieldMakesTheTableLookedUp(): void
    {
        self::assertTrue($this->subject->hasVaultInlineChildren('tx_middle'), 'Its child has the vault field');
        self::assertTrue($this->subject->hasVaultInlineChildren('tx_top'), 'Its grandchild has the vault field');
    }

    #[Test]
    public function aTableWithoutAnInlineRelationToAVaultFieldIsNotLookedUp(): void
    {
        $this->relate('tx_plain_parent', 'tx_plain_leaf');
        $GLOBALS['TCA']['tx_plain_parent']['ctrl'] = ['versioningWS' => true];
        $this->mockTcaSchemaForTable('tx_plain_parent', []);

        self::assertFalse($this->subject->hasVaultInlineChildren('tx_leaf'), 'It has no inline relation');
        self::assertFalse($this->subject->hasVaultInlineChildren('tx_plain_parent'), 'Its child has no vault field');
    }

    #[Test]
    public function aRelationLoopEndsWithoutAVaultField(): void
    {
        self::assertFalse($this->subject->hasVaultInlineChildren('tx_loop'));
    }

    private function relate(string $parent, string $child): void
    {
        $GLOBALS['TCA'][$parent]['columns']['children'] = ['config' => ['type' => 'inline', 'foreign_table' => $child, 'foreign_field' => 'parent']];
    }
}
