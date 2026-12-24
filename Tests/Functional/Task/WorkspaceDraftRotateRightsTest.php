<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Functional\Task;

use Netresearch\NrVault\Audit\AuditLogServiceInterface;
use Netresearch\NrVault\Crypto\EncryptionServiceInterface;
use Netresearch\NrVault\Domain\Dto\SecretRecordLink;
use Netresearch\NrVault\Hook\DataHandlerHook;
use Netresearch\NrVault\Hook\WorkspaceSecretDrafts;
use Netresearch\NrVault\Service\VaultServiceInterface;
use Netresearch\NrVault\Tests\Functional\AbstractVaultFunctionalTestCase;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use TYPO3\TestingFramework\Core\Functional\Framework\DataHandling\ActionService;

/**
 * Staging the first change of a live secret in a workspace creates a draft
 * secret. The editor needs the right to rotate the live secret for that, not
 * the right to create secrets (#614).
 */
#[CoversClass(DataHandlerHook::class)]
#[CoversClass(WorkspaceSecretDrafts::class)]
final class WorkspaceDraftRotateRightsTest extends AbstractVaultFunctionalTestCase
{
    private const TABLE = 'tx_nrvaulttest_versioned';

    private const WORKSPACE = 1;

    private const GROUP = 31;

    /** @var list<string> */
    protected array $testExtensionsToLoad = [
        'netresearch/nr-vault',
        __DIR__ . '/../Fixtures/Extensions/nr_vault_test',
    ];

    /** @var list<string> */
    protected array $coreExtensionsToLoad = ['backend', 'frontend', 'scheduler', 'workspaces'];

    protected ?string $backendUserFixture = __DIR__ . '/../Hook/Fixtures/be_users.csv';

    /** @var array<string, mixed> */
    protected array $extensionConfiguration = [
        'securityProfile'      => 'hardened',
        'masterKeyProvider'    => 'file',
        'disableAdminOverride' => 1,
        'auditHmacEpoch'       => 1,
    ];

    protected function setUp(): void
    {
        parent::setUp();

        $this->importCSVDataSet(__DIR__ . '/../Hook/Fixtures/pages.csv');
        $this->importCSVDataSet(__DIR__ . '/Fixtures/sys_workspace.csv');
    }

    protected function tearDown(): void
    {
        try {
            self::assertTrue(
                $this->get(AuditLogServiceInterface::class)->verifyHashChain()->isValid(),
                'The audit chain must verify after the scenario',
            );
        } finally {
            parent::tearDown();
        }
    }

    #[Test]
    public function anEditorWhoMayRotateButNotCreateStagesTheFirstChange(): void
    {
        $actionService = new ActionService();
        $liveValue     = 'live-' . bin2hex(random_bytes(8));
        $this->grantOperations('tx_nrvault:secret.create,tx_nrvault:secret.rotate');
        $created     = $actionService->createNewRecord(self::TABLE, 1, ['title' => 'Live record', 'api_key' => $liveValue]);
        $createdUids = $created[self::TABLE] ?? null;
        self::assertIsArray($createdUids);
        $liveUid = $createdUids[0] ?? null;
        self::assertIsInt($liveUid);
        $liveId = $this->columnOf($liveUid);
        self::assertNotSame('', $liveId);

        $this->grantOperations('tx_nrvault:secret.rotate');
        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->modifyRecord(self::TABLE, $liveUid, ['title' => 'Workspace record']);
        $versionUid = $this->versionUidOf($liveUid);
        $actionService->modifyRecord(self::TABLE, $versionUid, ['api_key' => [
            'value'             => 'draft-' . bin2hex(random_bytes(8)),
            '_vault_identifier' => $liveId,
            '_vault_checksum'   => $this->get(EncryptionServiceInterface::class)->calculateChecksum($liveValue),
        ]]);
        $GLOBALS['BE_USER']->setWorkspace(0);

        $draftId = $this->columnOf($versionUid);
        self::assertNotSame($liveId, $draftId, 'The version holds a draft of its own');
        self::assertSame(1, $this->getConnectionPool()->getConnectionForTable('tx_nrvault_secret')->count('*', 'tx_nrvault_secret', ['identifier' => $draftId, 'deleted' => 0]), 'The draft secret exists');
        self::assertSame($draftId, $this->get(WorkspaceSecretDrafts::class)->recorded(self::TABLE, $liveUid, 'api_key', self::WORKSPACE), 'and it is recorded');
        self::assertSame($liveId, $this->columnOf($liveUid), 'The live record keeps its identifier');
    }

    /**
     * A secret the version holds itself becomes the draft and takes the access
     * of the live secret. The editor must be allowed to rotate it as it is:
     * the right to change the live secret does not open another one.
     */
    #[Test]
    public function anEditorWhoMayNotRotateTheVersionsOwnSecretDoesNotOpenIt(): void
    {
        $actionService = new ActionService();
        $vaultService  = $this->get(VaultServiceInterface::class);
        $this->grantOperations('tx_nrvault:secret.create,tx_nrvault:secret.rotate,tx_nrvault:secret.manage_policy');
        $created = $actionService->createNewRecord(self::TABLE, 1, ['title' => 'Live record', 'api_key' => 'live-value']);
        $uids    = $created[self::TABLE] ?? null;
        self::assertIsArray($uids);
        $liveUid = $uids[0] ?? null;
        self::assertIsInt($liveUid);
        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->modifyRecord(self::TABLE, $liveUid, ['title' => 'Workspace record']);
        $versionUid = $this->versionUidOf($liveUid);
        $ownId      = $this->generateUuidV7();
        $vaultService->store($ownId, 'own-value', ['metadata' => SecretRecordLink::forField(SecretRecordLink::SOURCE_RECORD_COPY, self::TABLE, 'api_key', $liveUid)]);
        $this->getConnectionPool()->getConnectionForTable('tx_nrvault_secret')->update('tx_nrvault_secret', ['owner_uid' => 99], ['identifier' => $ownId]);
        $this->getConnectionPool()->getConnectionForTable(self::TABLE)->update(self::TABLE, ['api_key' => $ownId], ['uid' => $versionUid]);
        $before = $this->secretRow($ownId);

        $actionService->modifyRecord(self::TABLE, $versionUid, ['api_key' => [
            'value'             => 'new-value',
            '_vault_identifier' => $ownId,
            '_vault_checksum'   => $this->get(EncryptionServiceInterface::class)->calculateChecksum('own-value'),
        ]]);
        $GLOBALS['BE_USER']->setWorkspace(0);

        self::assertSame($before, $this->secretRow($ownId), 'Neither its value nor its access changed');
        self::assertNull($this->get(WorkspaceSecretDrafts::class)->recorded(self::TABLE, $liveUid, 'api_key', self::WORKSPACE));
    }

    /**
     * @return array<string, mixed>
     */
    private function secretRow(string $identifier): array
    {
        $row = $this->getConnectionPool()->getConnectionForTable('tx_nrvault_secret')->select(['owner_uid', 'encrypted_value', 'version', 'revision'], 'tx_nrvault_secret', ['identifier' => $identifier])->fetchAssociative();
        self::assertIsArray($row);

        return $row;
    }

    private function grantOperations(string $customOptions): void
    {
        $pool       = $this->getConnectionPool();
        $connection = $pool->getConnectionForTable('be_groups');
        if ($connection->count('uid', 'be_groups', ['uid' => self::GROUP]) === 0) {
            $connection->insert('be_groups', ['uid' => self::GROUP, 'pid' => 0, 'title' => 'Synthetic vault operators', 'custom_options' => $customOptions]);
        } else {
            $connection->update('be_groups', ['custom_options' => $customOptions], ['uid' => self::GROUP]);
        }

        $pool->getConnectionForTable('be_users')->update('be_users', ['usergroup' => (string) self::GROUP], ['uid' => 1]);
        $this->setUpBackendUser(1);
    }

    private function columnOf(int $uid): string
    {
        $queryBuilder = $this->getConnectionPool()->getQueryBuilderForTable(self::TABLE);
        $queryBuilder->getRestrictions()->removeAll();
        $value = $queryBuilder->select('api_key')->from(self::TABLE)->where($queryBuilder->expr()->eq('uid', $queryBuilder->createNamedParameter($uid)))->executeQuery()->fetchOne();

        return is_string($value) ? $value : '';
    }

    private function versionUidOf(int $liveUid): int
    {
        $queryBuilder = $this->getConnectionPool()->getQueryBuilderForTable(self::TABLE);
        $queryBuilder->getRestrictions()->removeAll();
        $uid = $queryBuilder->select('uid')->from(self::TABLE)->where(
            $queryBuilder->expr()->eq('t3ver_oid', $queryBuilder->createNamedParameter($liveUid)),
            $queryBuilder->expr()->eq('t3ver_wsid', $queryBuilder->createNamedParameter(self::WORKSPACE)),
        )->executeQuery()->fetchOne();
        self::assertNotFalse($uid);

        return (int) $uid;
    }
}
