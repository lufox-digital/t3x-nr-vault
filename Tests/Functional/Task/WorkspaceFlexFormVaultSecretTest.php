<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Functional\Task;

use Netresearch\NrVault\Crypto\EncryptionServiceInterface;
use Netresearch\NrVault\Hook\FlexFormVaultHook;
use Netresearch\NrVault\Service\VaultServiceInterface;
use Netresearch\NrVault\Tests\Functional\AbstractVaultFunctionalTestCase;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use TYPO3\CMS\Core\Database\Connection;
use TYPO3\TestingFramework\Core\Functional\Framework\DataHandling\ActionService;

/**
 * A FlexForm vault secret on a workspace-aware table behaves as a plain vault
 * field does in a workspace (#582, #589, #607): the first save in a workspace
 * stores a secret for the version, and a secret the live record holds can only
 * be changed in the live workspace (#604). Publishing and discarding such a
 * secret are not covered yet.
 */
#[CoversClass(FlexFormVaultHook::class)]
final class WorkspaceFlexFormVaultSecretTest extends AbstractVaultFunctionalTestCase
{
    private const TABLE = 'tx_nrvaulttest_versionedflex';

    private const WORKSPACE = 1;

    /** @var list<string> */
    protected array $testExtensionsToLoad = [
        'netresearch/nr-vault',
        __DIR__ . '/../Fixtures/Extensions/nr_vault_test',
    ];

    /** @var list<string> */
    protected array $coreExtensionsToLoad = ['backend', 'frontend', 'scheduler', 'workspaces'];

    protected ?string $backendUserFixture = __DIR__ . '/../Hook/Fixtures/be_users.csv';

    /** @var array<string, mixed> */
    protected array $extensionConfiguration = ['auditHmacEpoch' => 1];

    protected function setUp(): void
    {
        parent::setUp();

        $this->importCSVDataSet(__DIR__ . '/../Hook/Fixtures/pages.csv');
        $this->importCSVDataSet(__DIR__ . '/Fixtures/sys_workspace.csv');
    }

    /**
     * The save that creates the version of a record without a secret stores
     * the secret entered for the version.
     */
    #[Test]
    public function theFirstSaveInAWorkspaceStoresTheSecretOfTheVersion(): void
    {
        $actionService = new ActionService();
        $liveUid       = $this->createLive($actionService, null);

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->modifyRecord(self::TABLE, $liveUid, ['settings' => $this->flex(['value' => 'first-save', '_vault_identifier' => ''])]);
        $versionId = $this->flexIdentifierOf($this->versionUidOf($liveUid));

        self::assertNotSame('', $versionId);
        self::assertSame('first-save', $this->get(VaultServiceInterface::class)->retrieve($versionId));
    }

    /**
     * Editing the version of a record whose live FlexForm holds a secret does
     * not rotate it: the save of that element is refused, as for a plain
     * field.
     */
    #[Test]
    public function editingTheVersionKeepsTheLiveSecret(): void
    {
        $actionService = new ActionService();
        $liveUid       = $this->createLive($actionService, 'live-value');
        $liveId        = $this->flexIdentifierOf($liveUid);

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->modifyRecord(self::TABLE, $liveUid, ['title' => 'Workspace record']);
        $versionUid = $this->versionUidOf($liveUid);
        $actionService->modifyRecord(self::TABLE, $versionUid, ['settings' => $this->flex([
            'value'             => 'version-value',
            '_vault_identifier' => $liveId,
            '_vault_checksum'   => $this->get(EncryptionServiceInterface::class)->calculateChecksum('live-value'),
        ])]);

        self::assertSame('live-value', $this->get(VaultServiceInterface::class)->retrieve($liveId), 'The live record keeps its secret');
        self::assertSame($liveId, $this->flexIdentifierOf($versionUid), 'The version keeps the identifier it holds');
    }

    /**
     * The same for the save that creates the version: nothing exists yet that
     * could hold a secret of its own, and the live secret is not rotated.
     */
    #[Test]
    public function theSaveThatCreatesTheVersionKeepsTheLiveSecret(): void
    {
        $actionService = new ActionService();
        $liveUid       = $this->createLive($actionService, 'live-value');
        $liveId        = $this->flexIdentifierOf($liveUid);

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->modifyRecord(self::TABLE, $liveUid, ['settings' => $this->flex([
            'value'             => 'version-value',
            '_vault_identifier' => $liveId,
            '_vault_checksum'   => $this->get(EncryptionServiceInterface::class)->calculateChecksum('live-value'),
        ])]);

        self::assertSame('live-value', $this->get(VaultServiceInterface::class)->retrieve($liveId), 'The live record keeps its secret');
    }

    /**
     * Clearing the element in the version is a change as well: the live secret
     * stays, and so does the identifier the version holds.
     */
    #[Test]
    public function clearingTheElementInTheVersionKeepsTheLiveSecret(): void
    {
        $actionService = new ActionService();
        $liveUid       = $this->createLive($actionService, 'live-value');
        $liveId        = $this->flexIdentifierOf($liveUid);

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->modifyRecord(self::TABLE, $liveUid, ['title' => 'Workspace record']);
        $versionUid = $this->versionUidOf($liveUid);
        $actionService->modifyRecord(self::TABLE, $versionUid, ['settings' => $this->flex([
            'value'             => '',
            '_vault_identifier' => $liveId,
            '_vault_checksum'   => '',
        ])]);

        self::assertSame('live-value', $this->get(VaultServiceInterface::class)->retrieve($liveId), 'The live record keeps its secret');
        self::assertSame($liveId, $this->flexIdentifierOf($versionUid), 'The version keeps the identifier it holds');
    }

    /**
     * The grant side: a secret the version holds itself, entered while the
     * live record had none, can be changed in the workspace.
     */
    #[Test]
    public function aSecretOfTheVersionItselfCanBeChangedInTheWorkspace(): void
    {
        $actionService = new ActionService();
        $liveUid       = $this->createLive($actionService, null);

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->modifyRecord(self::TABLE, $liveUid, ['settings' => $this->flex(['value' => 'first-save', '_vault_identifier' => ''])]);
        $versionUid = $this->versionUidOf($liveUid);
        $versionId  = $this->flexIdentifierOf($versionUid);
        $actionService->modifyRecord(self::TABLE, $versionUid, ['settings' => $this->flex([
            'value'             => 'second-save',
            '_vault_identifier' => $versionId,
            '_vault_checksum'   => $this->get(EncryptionServiceInterface::class)->calculateChecksum('first-save'),
        ])]);

        self::assertSame('second-save', $this->get(VaultServiceInterface::class)->retrieve($versionId));
    }

    /**
     * @param array<string, string> $vDef
     *
     * @return array<string, mixed>
     */
    private function flex(array $vDef): array
    {
        return ['data' => ['sDEF' => ['lDEF' => ['apiKey' => ['vDEF' => $vDef]]]]];
    }

    private function createLive(ActionService $actionService, ?string $plaintext): int
    {
        $values = ['title' => 'Live record'];
        if ($plaintext !== null) {
            $values['settings'] = $this->flex(['value' => $plaintext, '_vault_identifier' => '']);
        }

        $created     = $actionService->createNewRecord(self::TABLE, 1, $values);
        $createdUids = $created[self::TABLE] ?? null;
        self::assertIsArray($createdUids);
        $uid = $createdUids[0] ?? null;
        self::assertIsInt($uid);

        return $uid;
    }

    private function versionUidOf(int $liveUid): int
    {
        $queryBuilder = $this->getConnectionPool()->getQueryBuilderForTable(self::TABLE);
        $queryBuilder->getRestrictions()->removeAll();
        $uid = $queryBuilder->select('uid')->from(self::TABLE)->where(
            $queryBuilder->expr()->eq('t3ver_oid', $queryBuilder->createNamedParameter($liveUid, Connection::PARAM_INT)),
            $queryBuilder->expr()->eq('t3ver_wsid', $queryBuilder->createNamedParameter(self::WORKSPACE, Connection::PARAM_INT)),
        )->executeQuery()->fetchOne();
        self::assertNotFalse($uid);

        return (int) $uid;
    }

    private function flexIdentifierOf(int $uid): string
    {
        $queryBuilder = $this->getConnectionPool()->getQueryBuilderForTable(self::TABLE);
        $queryBuilder->getRestrictions()->removeAll();
        $xml = $queryBuilder->select('settings')->from(self::TABLE)->where(
            $queryBuilder->expr()->eq('uid', $queryBuilder->createNamedParameter($uid, Connection::PARAM_INT)),
        )->executeQuery()->fetchOne();
        self::assertIsString($xml);
        self::assertSame(1, preg_match('#<field index="apiKey">\s*<value index="vDEF">([^<]*)</value>#', $xml, $matches), 'The FlexForm XML must hold the element');

        return $matches[1];
    }
}
