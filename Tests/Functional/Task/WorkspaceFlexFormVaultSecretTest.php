<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Functional\Task;

use Netresearch\NrVault\Crypto\EncryptionServiceInterface;
use Netresearch\NrVault\Domain\Dto\SecretRecordLink;
use Netresearch\NrVault\Hook\FlexFormVaultHook;
use Netresearch\NrVault\Service\VaultServiceInterface;
use Netresearch\NrVault\Task\OrphanCleanupTask;
use Netresearch\NrVault\Tests\Functional\AbstractVaultFunctionalTestCase;
use Netresearch\NrVault\Utility\IdentifierValidator;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use TYPO3\CMS\Core\Configuration\FlexForm\FlexFormTools;
use TYPO3\CMS\Core\Database\Connection;
use TYPO3\CMS\Core\Database\ConnectionPool;
use TYPO3\CMS\Core\DataHandling\DataHandler;
use TYPO3\CMS\Core\Utility\ArrayUtility;
use TYPO3\CMS\Core\Utility\GeneralUtility;
use TYPO3\TestingFramework\Core\Functional\Framework\DataHandling\ActionService;

/**
 * A FlexForm vault secret on a workspace-aware table behaves as a plain vault
 * field does in a workspace (#582, #589, #607): the first save in a workspace
 * stores a secret for the version, and a secret the live record holds can only
 * be changed in the live workspace (#604). Publishing and discarding a version
 * keep the live secret and delete the one only the version held.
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
     * The grant side of the refusal: a secret the version holds itself stays
     * changeable after the live record got a secret of its own. Only a secret
     * the live record holds at that position is refused.
     */
    #[Test]
    public function aSecretOfTheVersionStaysChangeableAfterTheLiveRecordGotOne(): void
    {
        $actionService = new ActionService();
        $liveUid       = $this->createLive($actionService, null);

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->modifyRecord(self::TABLE, $liveUid, ['settings' => $this->flex(['value' => 'first-save', '_vault_identifier' => ''])]);
        $versionUid = $this->versionUidOf($liveUid);
        $versionId  = $this->flexIdentifierOf($versionUid);

        $GLOBALS['BE_USER']->setWorkspace(0);
        $actionService->modifyRecord(self::TABLE, $liveUid, ['settings' => $this->flex(['value' => 'live-value', '_vault_identifier' => ''])]);
        $liveId = $this->flexIdentifierOf($liveUid);
        self::assertNotSame($versionId, $liveId);

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->modifyRecord(self::TABLE, $versionUid, ['settings' => $this->flex([
            'value'             => 'second-save',
            '_vault_identifier' => $versionId,
            '_vault_checksum'   => $this->get(EncryptionServiceInterface::class)->calculateChecksum('first-save'),
        ])]);

        self::assertSame('second-save', $this->get(VaultServiceInterface::class)->retrieve($versionId), 'The version changes the secret it holds itself');
        self::assertSame('live-value', $this->get(VaultServiceInterface::class)->retrieve($liveId), 'The live secret is untouched');
    }

    /**
     * What a run of the data map queued under the live uid of a record is
     * stored for that run only. A run that never reached the database
     * operation must not leave a secret behind for the next run of another
     * record whose version belongs to the same live record.
     */
    #[Test]
    public function aSecretQueuedByAnotherRunIsNotStoredForTheVersion(): void
    {
        $actionService = new ActionService();
        $liveUid       = $this->createLive($actionService, null);
        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->modifyRecord(self::TABLE, $liveUid, ['title' => 'Workspace record']);
        $versionUid = $this->versionUidOf($liveUid);

        $hook       = $this->get(FlexFormVaultHook::class);
        $abandoned  = GeneralUtility::makeInstance(DataHandler::class);
        $fieldArray = ['settings' => $this->flex(['value' => 'abandoned', '_vault_identifier' => ''])];
        $hook->processDatamap_preProcessFieldArray($fieldArray, self::TABLE, $liveUid, $abandoned);
        $queuedId = ArrayUtility::getValueByPath($fieldArray, 'settings/data/sDEF/lDEF/apiKey/vDEF');
        self::assertIsString($queuedId);
        self::assertNotSame('', $queuedId);

        $next = GeneralUtility::makeInstance(DataHandler::class);
        $hook->processDatamap_beforeStart($next);
        $hook->processDatamap_afterDatabaseOperations('update', self::TABLE, $versionUid, [], $next);

        self::assertFalse($this->get(VaultServiceInterface::class)->exists($queuedId), 'What another run queued is not stored by this one');
    }

    /**
     * A run that ended drops what it queued, also for its own DataHandler.
     */
    #[Test]
    public function aSecretQueuedByARunThatEndedIsNotStoredByTheNextRunOfTheSameDataHandler(): void
    {
        $actionService = new ActionService();
        $liveUid       = $this->createLive($actionService, null);
        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->modifyRecord(self::TABLE, $liveUid, ['title' => 'Workspace record']);
        $versionUid = $this->versionUidOf($liveUid);

        $hook        = $this->get(FlexFormVaultHook::class);
        $dataHandler = GeneralUtility::makeInstance(DataHandler::class);
        $fieldArray  = ['settings' => $this->flex(['value' => 'abandoned', '_vault_identifier' => ''])];
        $hook->processDatamap_preProcessFieldArray($fieldArray, self::TABLE, $liveUid, $dataHandler);
        $queuedId = ArrayUtility::getValueByPath($fieldArray, 'settings/data/sDEF/lDEF/apiKey/vDEF');
        self::assertIsString($queuedId);

        $hook->processDatamap_afterAllOperations($dataHandler);
        $hook->processDatamap_afterDatabaseOperations('update', self::TABLE, $versionUid, [], $dataHandler);

        self::assertFalse($this->get(VaultServiceInterface::class)->exists($queuedId), 'A run that ended leaves nothing queued');
    }

    /**
     * Publishing a version over a live record that got a secret of its own
     * meanwhile keeps the live secret; the secret the version held is
     * deleted with the version.
     */
    #[Test]
    public function publishingKeepsTheLiveSecretOverOneTheVersionHeld(): void
    {
        $actionService = new ActionService();
        $vaultService  = $this->get(VaultServiceInterface::class);
        $liveUid       = $this->createLive($actionService, null);

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->modifyRecord(self::TABLE, $liveUid, ['settings' => $this->flex(['value' => 'version-value', '_vault_identifier' => ''])]);
        $versionUid = $this->versionUidOf($liveUid);
        $versionId  = $this->flexIdentifierOf($versionUid);

        $GLOBALS['BE_USER']->setWorkspace(0);
        $actionService->modifyRecord(self::TABLE, $liveUid, ['settings' => $this->flex(['value' => 'live-value', '_vault_identifier' => ''])]);
        $liveId = $this->flexIdentifierOf($liveUid);

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->publishRecord(self::TABLE, $liveUid);
        $GLOBALS['BE_USER']->setWorkspace(0);

        self::assertFalse($this->rowExists($versionUid), 'Publishing must have removed the version row');
        self::assertSame($liveId, $this->flexIdentifierOf($liveUid), 'The live record keeps the identifier it held');
        self::assertSame('live-value', $vaultService->retrieve($liveId), 'The live secret survives the publish');
        self::assertFalse($vaultService->exists($versionId), 'The secret of the published version is deleted with it');
    }

    /**
     * Publishing a version whose secret the live record does not hold moves
     * the secret to the live record, and the orphan cleanup keeps it: its
     * record link names the live uid.
     */
    #[Test]
    public function aSecretOfTheVersionSurvivesPublishingAndOrphanCleanup(): void
    {
        $actionService = new ActionService();
        $vaultService  = $this->get(VaultServiceInterface::class);
        $liveUid       = $this->createLive($actionService, null);

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->modifyRecord(self::TABLE, $liveUid, ['settings' => $this->flex(['value' => 'version-value', '_vault_identifier' => ''])]);
        $versionId = $this->flexIdentifierOf($this->versionUidOf($liveUid));

        $actionService->publishRecord(self::TABLE, $liveUid);
        $GLOBALS['BE_USER']->setWorkspace(0);

        self::assertSame($versionId, $this->flexIdentifierOf($liveUid), 'The live record holds the published secret');
        self::assertSame($liveUid, $this->metadataOf($versionId)['uid'] ?? null, 'The record link names the live record');

        $this->getConnectionPool()->getConnectionForTable('tx_nrvault_secret')->update('tx_nrvault_secret', ['crdate' => time() - 86400], []);
        $task = new OrphanCleanupTask($this->get(ConnectionPool::class), $vaultService);
        $task->setTaskParameters(['nr_vault_retention_days' => 0]);
        self::assertTrue($task->execute());

        self::assertSame('version-value', $vaultService->retrieve($versionId), 'Orphan cleanup must not delete the published secret');
    }

    /**
     * A record created in the workspace has no live original: its secret is
     * linked to the record's own uid, which publishing keeps.
     */
    #[Test]
    public function aSecretOfARecordCreatedInTheWorkspaceSurvivesPublishingAndOrphanCleanup(): void
    {
        $actionService = new ActionService();
        $vaultService  = $this->get(VaultServiceInterface::class);

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $created = $actionService->createNewRecord(self::TABLE, 1, [
            'title'    => 'Workspace only',
            'settings' => $this->flex(['value' => 'version-value', '_vault_identifier' => '']),
        ]);
        $uids = $created[self::TABLE] ?? null;
        self::assertIsArray($uids);
        $uid = $uids[0] ?? null;
        self::assertIsInt($uid);
        $identifier = $this->flexIdentifierOf($uid);

        $actionService->publishRecord(self::TABLE, $uid);
        $GLOBALS['BE_USER']->setWorkspace(0);

        self::assertSame($identifier, $this->flexIdentifierOf($uid), 'The published record holds its secret');
        $this->getConnectionPool()->getConnectionForTable('tx_nrvault_secret')->update('tx_nrvault_secret', ['crdate' => time() - 86400], []);
        $task = new OrphanCleanupTask($this->get(ConnectionPool::class), $vaultService);
        $task->setTaskParameters(['nr_vault_retention_days' => 0]);
        self::assertTrue($task->execute());

        self::assertSame('version-value', $vaultService->retrieve($identifier), 'Orphan cleanup must not delete the published secret');
    }

    /**
     * A version made before the live record got a secret has nothing at the
     * position: publishing it keeps the live secret.
     */
    #[Test]
    public function anUntouchedVersionKeepsASecretTheLiveRecordGotLater(): void
    {
        $actionService = new ActionService();
        $liveUid       = $this->createLive($actionService, null);

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->modifyRecord(self::TABLE, $liveUid, ['title' => 'Workspace record']);
        $versionUid = $this->versionUidOf($liveUid);

        $GLOBALS['BE_USER']->setWorkspace(0);
        $actionService->modifyRecord(self::TABLE, $liveUid, ['settings' => $this->flex(['value' => 'live-value', '_vault_identifier' => ''])]);
        $liveId = $this->flexIdentifierOf($liveUid);

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->publishRecord(self::TABLE, $liveUid);
        $GLOBALS['BE_USER']->setWorkspace(0);

        self::assertFalse($this->rowExists($versionUid), 'Publishing must have removed the version row');
        self::assertSame($liveId, $this->flexIdentifierOf($liveUid), 'The live record keeps its secret');
        self::assertSame('live-value', $this->get(VaultServiceInterface::class)->retrieve($liveId));
    }

    /**
     * A version core did not publish keeps what it held: its XML is restored
     * and its secret stays.
     */
    #[Test]
    public function aVersionCoreDidNotPublishGetsItsXmlBack(): void
    {
        $actionService = new ActionService();
        $liveUid       = $this->createLive($actionService, null);

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->modifyRecord(self::TABLE, $liveUid, ['settings' => $this->flex(['value' => 'version-value', '_vault_identifier' => ''])]);
        $versionUid = $this->versionUidOf($liveUid);
        $versionId  = $this->flexIdentifierOf($versionUid);
        $GLOBALS['BE_USER']->setWorkspace(0);
        $actionService->modifyRecord(self::TABLE, $liveUid, ['settings' => $this->flex(['value' => 'live-value', '_vault_identifier' => ''])]);
        $liveId = $this->flexIdentifierOf($liveUid);

        $hook        = $this->get(FlexFormVaultHook::class);
        $dataHandler = GeneralUtility::makeInstance(DataHandler::class);
        $value       = ['action' => 'swap', 'swapWith' => $versionUid];
        $hook->processCmdmap_preProcess('version', self::TABLE, $liveUid, $value, $dataHandler);
        self::assertSame($liveId, $this->flexIdentifierOf($versionUid), 'Before core publishes, the version carries the live identifier');

        $hook->processCmdmap_postProcess('version', self::TABLE, $liveUid, $value, $dataHandler, false);

        self::assertSame($versionId, $this->flexIdentifierOf($versionUid), 'The version gets back the identifier it held');
        self::assertSame('version-value', $this->get(VaultServiceInterface::class)->retrieve($versionId), 'Its secret stays');
    }

    /**
     * A new secret typed where the version shares the live identifier is
     * refused, whatever identifier the form submits with it.
     */
    #[Test]
    public function aNewSecretWhereTheVersionSharesTheLiveSecretIsRefused(): void
    {
        $actionService = new ActionService();
        $liveUid       = $this->createLive($actionService, 'live-value');
        $liveId        = $this->flexIdentifierOf($liveUid);

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->modifyRecord(self::TABLE, $liveUid, ['title' => 'Workspace record']);
        $versionUid = $this->versionUidOf($liveUid);
        $actionService->modifyRecord(self::TABLE, $versionUid, ['settings' => $this->flex(['value' => 'typed', '_vault_identifier' => ''])]);

        self::assertSame($liveId, $this->flexIdentifierOf($versionUid), 'The version keeps the live identifier');
        self::assertSame('live-value', $this->get(VaultServiceInterface::class)->retrieve($liveId), 'The live secret is untouched');
    }

    /**
     * Submitting the live identifier over a secret the version holds itself
     * is a change of the live secret, and refused.
     */
    #[Test]
    public function aWriteSubmittingTheLiveIdentifierOverASecretOfTheVersionIsRefused(): void
    {
        $actionService = new ActionService();
        $liveUid       = $this->createLive($actionService, null);

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->modifyRecord(self::TABLE, $liveUid, ['settings' => $this->flex(['value' => 'first-save', '_vault_identifier' => ''])]);
        $versionUid = $this->versionUidOf($liveUid);
        $versionId  = $this->flexIdentifierOf($versionUid);

        $GLOBALS['BE_USER']->setWorkspace(0);
        $actionService->modifyRecord(self::TABLE, $liveUid, ['settings' => $this->flex(['value' => 'live-value', '_vault_identifier' => ''])]);
        $liveId = $this->flexIdentifierOf($liveUid);

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->modifyRecord(self::TABLE, $versionUid, ['settings' => $this->flex([
            'value'             => 'rotated',
            '_vault_identifier' => $liveId,
            '_vault_checksum'   => $this->get(EncryptionServiceInterface::class)->calculateChecksum('live-value'),
        ])]);

        self::assertSame('live-value', $this->get(VaultServiceInterface::class)->retrieve($liveId), 'The live secret is untouched');
        self::assertSame($versionId, $this->flexIdentifierOf($versionUid), 'The version keeps the identifier it held');
    }

    /**
     * A second guard beside the foreign-identifier refusal at save: an
     * identifier in the version's XML whose secret is linked to another record
     * is not deleted by the discard.
     */
    #[Test]
    public function discardingTheVersionKeepsASecretLinkedToAnotherRecord(): void
    {
        $actionService = new ActionService();
        $vaultService  = $this->get(VaultServiceInterface::class);
        $liveUid       = $this->createLive($actionService, null);

        $foreignId = IdentifierValidator::generateUuid();
        $vaultService->store($foreignId, 'foreign-value', ['metadata' => SecretRecordLink::forFlexField(SecretRecordLink::SOURCE_FLEXFORM_FIELD, self::TABLE, 'settings', $liveUid + 1000)]);

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->modifyRecord(self::TABLE, $liveUid, ['title' => 'Workspace record']);
        $versionUid = $this->versionUidOf($liveUid);
        /** @phpstan-ignore method.internal */
        $xml = $this->get(FlexFormTools::class)->flexArray2Xml(['data' => ['sDEF' => ['lDEF' => ['apiKey' => ['vDEF' => $foreignId]]]]]);
        $this->getConnectionPool()->getConnectionForTable(self::TABLE)->update(self::TABLE, ['settings' => $xml], ['uid' => $versionUid]);

        $actionService->clearWorkspaceRecord(self::TABLE, $liveUid);
        $GLOBALS['BE_USER']->setWorkspace(0);

        self::assertFalse($this->rowExists($versionUid), 'The discard must have removed the version row');
        self::assertSame('foreign-value', $vaultService->retrieve($foreignId), 'A secret linked to another record is not deleted');
    }

    /**
     * Discarding a version deletes the secret only it held.
     */
    #[Test]
    public function discardingTheVersionDeletesTheSecretOnlyItHeld(): void
    {
        $actionService = new ActionService();
        $liveUid       = $this->createLive($actionService, null);

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->modifyRecord(self::TABLE, $liveUid, ['settings' => $this->flex(['value' => 'version-value', '_vault_identifier' => ''])]);
        $versionUid = $this->versionUidOf($liveUid);
        $versionId  = $this->flexIdentifierOf($versionUid);

        $actionService->clearWorkspaceRecord(self::TABLE, $liveUid);
        $GLOBALS['BE_USER']->setWorkspace(0);

        self::assertFalse($this->rowExists($versionUid), 'The discard must have removed the version row');
        self::assertFalse($this->get(VaultServiceInterface::class)->exists($versionId), 'The secret only the discarded version held is deleted');
    }

    /**
     * A version that shares the live secret leaves it alone when discarded.
     */
    #[Test]
    public function discardingTheVersionKeepsTheSecretTheLiveRecordHolds(): void
    {
        $actionService = new ActionService();
        $liveUid       = $this->createLive($actionService, 'live-value');
        $liveId        = $this->flexIdentifierOf($liveUid);

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->modifyRecord(self::TABLE, $liveUid, ['title' => 'Workspace record']);
        $versionUid = $this->versionUidOf($liveUid);
        self::assertSame($liveId, $this->flexIdentifierOf($versionUid), 'The version shares the live identifier');

        $actionService->clearWorkspaceRecord(self::TABLE, $liveUid);
        $GLOBALS['BE_USER']->setWorkspace(0);

        self::assertFalse($this->rowExists($versionUid), 'The discard must have removed the version row');
        self::assertSame('live-value', $this->get(VaultServiceInterface::class)->retrieve($liveId), 'The live secret survives the discard');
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

    private function rowExists(int $uid): bool
    {
        $queryBuilder = $this->getConnectionPool()->getQueryBuilderForTable(self::TABLE);
        $queryBuilder->getRestrictions()->removeAll();

        return (int) $queryBuilder->count('uid')->from(self::TABLE)->where(
            $queryBuilder->expr()->eq('uid', $queryBuilder->createNamedParameter($uid, Connection::PARAM_INT)),
        )->executeQuery()->fetchOne() > 0;
    }

    /**
     * @return array<string, mixed>
     */
    private function metadataOf(string $identifier): array
    {
        $queryBuilder = $this->getConnectionPool()->getQueryBuilderForTable('tx_nrvault_secret');
        $queryBuilder->getRestrictions()->removeAll();
        $raw = $queryBuilder->select('metadata')->from('tx_nrvault_secret')->where(
            $queryBuilder->expr()->eq('identifier', $queryBuilder->createNamedParameter($identifier)),
        )->executeQuery()->fetchOne();
        self::assertIsString($raw);
        $metadata = json_decode($raw, true);
        self::assertIsArray($metadata);

        $typed = [];
        foreach ($metadata as $key => $value) {
            $typed[(string) $key] = $value;
        }

        return $typed;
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
