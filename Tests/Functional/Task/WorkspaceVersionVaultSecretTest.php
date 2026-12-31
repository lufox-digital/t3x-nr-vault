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
use Netresearch\NrVault\Domain\Model\Secret;
use Netresearch\NrVault\Domain\Repository\SecretRepositoryInterface;
use Netresearch\NrVault\Hook\DataHandlerHook;
use Netresearch\NrVault\Hook\PendingSecretExtractor;
use Netresearch\NrVault\Hook\PendingSecretPersister;
use Netresearch\NrVault\Hook\WorkspaceDiscardCleanup;
use Netresearch\NrVault\Hook\WorkspaceSecretDrafts;
use Netresearch\NrVault\Hook\WorkspaceVersionLookup;
use Netresearch\NrVault\Service\VaultServiceInterface;
use Netresearch\NrVault\Tests\Functional\AbstractVaultFunctionalTestCase;
use Netresearch\NrVault\Utility\TranslationSharedSecretResolver;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use ReflectionProperty;
use TYPO3\CMS\Core\Database\Connection;
use TYPO3\CMS\Core\DataHandling\DataHandler;
use TYPO3\CMS\Core\Information\Typo3Version;
use TYPO3\CMS\Core\Messaging\FlashMessageService;
use TYPO3\CMS\Core\Utility\GeneralUtility;
use TYPO3\TestingFramework\Core\Functional\Framework\DataHandling\ActionService;

/**
 * Writing a vault field in a workspace.
 *
 * An existing secret (the live record's field holds an identifier) can only
 * be changed in the live workspace: in a workspace a rotate, clear or retype
 * of it is refused with a visible error, and the record's other fields still
 * save (#589). A new secret, where the live record has none, is stored for
 * the version and goes live on publish; the first save in a workspace stores
 * it although it reaches the hook under the live uid (#582).
 *
 * The publish invariant: publishing never rotates, rewrites or deletes a
 * secret a live row holds; the vault writes at publish are handing a new
 * draft secret to a live row that had none, and deleting a draft secret no
 * row holds any more.
 */
#[CoversClass(DataHandlerHook::class)]
#[CoversClass(WorkspaceDiscardCleanup::class)]
#[CoversClass(WorkspaceVersionLookup::class)]
#[CoversClass(PendingSecretExtractor::class)]
#[CoversClass(PendingSecretPersister::class)]
#[CoversClass(TranslationSharedSecretResolver::class)]
final class WorkspaceVersionVaultSecretTest extends AbstractVaultFunctionalTestCase
{
    private const TABLE = 'tx_nrvaulttest_versioned';

    /** Workspace-aware and translated, with an `l10n_mode = exclude` vault field. */
    private const TRANSLATED_TABLE = 'tx_nrvaulttest_versionedl10n';

    private const SYNCED_TABLE = 'tx_nrvaulttest_synced';

    private const SYNCED_PLAIN_TABLE = 'tx_nrvaulttest_syncedplain';

    private const WORKSPACE = 1;

    private const OTHER_WORKSPACE = 2;

    private const LIVE_KEEPS_SECRET = 'The live record keeps its secret';

    private const LIVE_KEEPS_IDENTIFIER = 'The live record keeps its identifier';

    private const WORKSPACE_TITLE = 'Workspace record';

    private const WORKSPACE_CHANGED_TITLE = 'Changed in the workspace';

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
        'auditHmacEpoch' => 1,
    ];

    protected function setUp(): void
    {
        parent::setUp();

        $this->importCSVDataSet(__DIR__ . '/../Hook/Fixtures/pages.csv');
        $this->importCSVDataSet(__DIR__ . '/Fixtures/sys_workspace.csv');
        $this->writeSiteConfiguration();
    }

    /**
     * Every scenario writes audit entries (store, rotate, delete); the HMAC
     * chain must still verify afterwards (Tests/AGENTS.md). The parent cleanup
     * runs even when it does not.
     */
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

    /**
     * #582: the save that creates the version submits the live uid.
     */
    #[Test]
    public function theFirstSaveInAWorkspaceStoresANewSecretForTheVersion(): void
    {
        $actionService = new ActionService();
        $plaintext     = 'first-save-' . bin2hex(random_bytes(8));
        $liveUid       = $this->createLiveRecord($actionService, []);

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->modifyRecord(self::TABLE, $liveUid, ['api_key' => $plaintext]);
        $versionUid = $this->versionUidOf($liveUid);

        $identifier = $this->fieldOf($versionUid);
        self::assertNotSame('', $identifier, 'The version must reference a secret');
        self::assertSame($plaintext, $this->get(VaultServiceInterface::class)->retrieve($identifier), 'The secret of the version must be stored');
        self::assertSame('', $this->fieldOf($liveUid), 'The live record stays without a secret');
    }

    /**
     * A save by the live uid while the version already exists: core writes
     * the existing version, which is not in its map of versions created in
     * this request (#582).
     */
    #[Test]
    public function aSaveByTheLiveUidStoresANewSecretForAnExistingVersion(): void
    {
        $actionService = new ActionService();
        $plaintext     = 'existing-version-' . bin2hex(random_bytes(8));
        $liveUid       = $this->createLiveRecord($actionService, []);

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->modifyRecord(self::TABLE, $liveUid, ['title' => self::WORKSPACE_TITLE]);
        $versionUid = $this->versionUidOf($liveUid);
        $actionService->modifyRecord(self::TABLE, $liveUid, ['api_key' => $plaintext]);

        $identifier = $this->fieldOf($versionUid);
        self::assertNotSame('', $identifier, 'The version must reference a secret');
        self::assertSame($plaintext, $this->get(VaultServiceInterface::class)->retrieve($identifier), 'The secret of the version must be stored');
    }

    /**
     * A new secret entered on a version goes live on publish.
     */
    #[Test]
    public function aNewSecretOnAVersionGoesLiveOnPublish(): void
    {
        $actionService = new ActionService();
        $plaintext     = 'new-' . bin2hex(random_bytes(8));
        $liveUid       = $this->createLiveRecord($actionService, []);

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->modifyRecord(self::TABLE, $liveUid, ['api_key' => $plaintext]);
        $draftId = $this->fieldOf($this->versionUidOf($liveUid));
        $actionService->publishRecord(self::TABLE, $liveUid);
        $GLOBALS['BE_USER']->setWorkspace(0);

        self::assertSame($draftId, $this->fieldOf($liveUid), 'The live record holds the secret entered on the version');
        self::assertSame($plaintext, $this->get(VaultServiceInterface::class)->retrieve($draftId));
    }

    /**
     * A draft secret the version holds, where the live record has none, can
     * be changed again in the workspace.
     */
    #[Test]
    public function editingTheDraftAgainRotatesIt(): void
    {
        $actionService = new ActionService();
        $firstValue    = 'first-' . bin2hex(random_bytes(8));
        $secondValue   = 'second-' . bin2hex(random_bytes(8));
        $liveUid       = $this->createLiveRecord($actionService, []);

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->modifyRecord(self::TABLE, $liveUid, ['api_key' => $firstValue]);
        $versionUid = $this->versionUidOf($liveUid);
        $draftId    = $this->fieldOf($versionUid);
        $actionService->modifyRecord(self::TABLE, $versionUid, ['api_key' => $this->changedValue($secondValue, $draftId, $firstValue)]);

        self::assertSame($draftId, $this->fieldOf($versionUid), 'The version keeps its draft identifier');
        self::assertSame($secondValue, $this->get(VaultServiceInterface::class)->retrieve($draftId), 'The draft is rotated');
        self::assertSame(0, $this->refusals(), 'A draft is no existing secret');
    }

    /**
     * #614: a change of an existing secret on the version is staged as a
     * draft secret under its own identifier. The live secret keeps its
     * identifier, value and version; the title saved in the same write goes
     * through, and the workspace records the field as changed.
     */
    #[Test]
    public function changingAnExistingSecretInAWorkspaceStagesADraft(): void
    {
        $actionService                   = new ActionService();
        $vaultService                    = $this->get(VaultServiceInterface::class);
        $liveValue                       = 'live-' . bin2hex(random_bytes(8));
        $newValue                        = 'version-' . bin2hex(random_bytes(8));
        [$liveUid, $versionUid, $liveId] = $this->createSharingVersion($actionService, $liveValue);
        $before                          = $vaultService->getMetadata($liveId);

        $actionService->modifyRecord(self::TABLE, $versionUid, [
            'title'   => self::WORKSPACE_CHANGED_TITLE,
            'api_key' => $this->changedValue($newValue, $liveId, $liveValue),
        ]);

        $draftId = $this->fieldOf($versionUid);
        self::assertNotSame($liveId, $draftId, 'The version holds a draft, not the live identifier');
        self::assertSame($newValue, $vaultService->retrieve($draftId), 'The draft holds the new value');
        self::assertSame(self::WORKSPACE_CHANGED_TITLE, $this->titleOf($versionUid), 'The other fields save');
        self::assertSame($liveValue, $vaultService->retrieve($liveId), self::LIVE_KEEPS_SECRET);
        self::assertSame($before->version, $vaultService->getMetadata($liveId)->version, 'The live secret is not rotated');
        self::assertSame($liveId, $this->fieldOf($liveUid), self::LIVE_KEEPS_IDENTIFIER);
        self::assertSame($draftId, $this->recordedFor($liveUid), 'The workspace records the field as changed');
        self::assertSame(0, $this->errorLogEntries(), 'Nothing is refused');
    }

    /**
     * #582 and #614 together: the save that creates the version names the
     * live uid and changes the existing secret.
     */
    #[Test]
    public function theFirstSaveOfAnExistingSecretInAWorkspaceStagesADraft(): void
    {
        $actionService = new ActionService();
        $vaultService  = $this->get(VaultServiceInterface::class);
        $liveValue     = 'live-' . bin2hex(random_bytes(8));
        $newValue      = 'version-' . bin2hex(random_bytes(8));
        $liveUid       = $this->createLiveRecord($actionService, ['api_key' => $liveValue]);
        $liveId        = $this->fieldOf($liveUid);

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->modifyRecord(self::TABLE, $liveUid, [
            'title'   => self::WORKSPACE_CHANGED_TITLE,
            'api_key' => $this->changedValue($newValue, $liveId, $liveValue),
        ]);
        $versionUid = $this->versionUidOf($liveUid);

        $draftId = $this->fieldOf($versionUid);
        self::assertNotSame($liveId, $draftId);
        self::assertSame($newValue, $vaultService->retrieve($draftId));
        self::assertSame($liveValue, $vaultService->retrieve($liveId), self::LIVE_KEEPS_SECRET);
        self::assertSame($draftId, $this->recordedFor($liveUid));
    }

    /**
     * A second change in the workspace rotates the draft; there is still one
     * draft and one record of it.
     */
    #[Test]
    public function aSecondChangeRotatesTheStagedDraft(): void
    {
        $actionService                   = new ActionService();
        $vaultService                    = $this->get(VaultServiceInterface::class);
        $liveValue                       = 'live-' . bin2hex(random_bytes(8));
        $firstValue                      = 'first-' . bin2hex(random_bytes(8));
        $secondValue                     = 'second-' . bin2hex(random_bytes(8));
        [$liveUid, $versionUid, $liveId] = $this->createSharingVersion($actionService, $liveValue);

        $actionService->modifyRecord(self::TABLE, $versionUid, ['api_key' => $this->changedValue($firstValue, $liveId, $liveValue)]);
        $draftId = $this->fieldOf($versionUid);
        $actionService->modifyRecord(self::TABLE, $versionUid, ['api_key' => $this->changedValue($secondValue, $draftId, $firstValue)]);

        self::assertSame($draftId, $this->fieldOf($versionUid), 'The version keeps its draft identifier');
        self::assertSame($secondValue, $vaultService->retrieve($draftId), 'The draft is rotated');
        self::assertSame($liveValue, $vaultService->retrieve($liveId), self::LIVE_KEEPS_SECRET);
        self::assertSame(1, $this->recordCount($liveUid), 'One record per field');
        self::assertSame($draftId, $this->recordedFor($liveUid));
    }

    /**
     * A clear in the workspace empties the version's field, records the clear
     * and deletes nothing: the live secret stays until the version is published.
     */
    #[Test]
    public function clearingAnExistingSecretInAWorkspaceIsRecordedNotApplied(): void
    {
        $actionService                   = new ActionService();
        $liveValue                       = 'live-' . bin2hex(random_bytes(8));
        [$liveUid, $versionUid, $liveId] = $this->createSharingVersion($actionService, $liveValue);

        $actionService->modifyRecord(self::TABLE, $versionUid, ['api_key' => $this->clearValue($liveId)]);

        self::assertSame('', $this->fieldOf($versionUid), 'The version is cleared');
        self::assertSame($liveValue, $this->get(VaultServiceInterface::class)->retrieve($liveId), self::LIVE_KEEPS_SECRET);
        self::assertSame($liveId, $this->fieldOf($liveUid), self::LIVE_KEEPS_IDENTIFIER);
        self::assertSame('', $this->recordedFor($liveUid), 'The clear is recorded');
    }

    /**
     * Clear and retype sends a new value without a checksum, which would be a
     * new secret; over the live secret it is a draft as well.
     */
    #[Test]
    public function retypingAnExistingSecretInAWorkspaceStagesADraft(): void
    {
        $actionService                   = new ActionService();
        $vaultService                    = $this->get(VaultServiceInterface::class);
        $liveValue                       = 'live-' . bin2hex(random_bytes(8));
        $newValue                        = 'retyped-' . bin2hex(random_bytes(8));
        [$liveUid, $versionUid, $liveId] = $this->createSharingVersion($actionService, $liveValue);

        $actionService->modifyRecord(self::TABLE, $versionUid, ['api_key' => ['value' => $newValue, '_vault_identifier' => $liveId, '_vault_checksum' => '']]);

        $draftId = $this->fieldOf($versionUid);
        self::assertNotSame($liveId, $draftId);
        self::assertSame($newValue, $vaultService->retrieve($draftId));
        self::assertSame($liveValue, $vaultService->retrieve($liveId), self::LIVE_KEEPS_SECRET);
        self::assertSame($draftId, $this->recordedFor($liveUid));
    }

    /**
     * Publishing a recorded change rotates the live secret in place: its
     * identifier, groups, expiry and description stay, its value becomes the
     * draft's, the draft and its record are gone.
     */
    #[Test]
    public function publishingAStagedChangeRotatesTheLiveSecretInPlace(): void
    {
        $actionService                   = new ActionService();
        $vaultService                    = $this->get(VaultServiceInterface::class);
        $liveValue                       = 'live-' . bin2hex(random_bytes(8));
        $newValue                        = 'version-' . bin2hex(random_bytes(8));
        [$liveUid, $versionUid, $liveId] = $this->createSharingVersion($actionService, $liveValue);
        $GLOBALS['BE_USER']->setWorkspace(0);
        $vaultService->store($liveId, $liveValue, ['groups' => [5], 'description' => 'restricted', 'expiresAt' => time() + 86400]);
        $before = $vaultService->getMetadata($liveId);

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->modifyRecord(self::TABLE, $versionUid, ['api_key' => $this->changedValue($newValue, $liveId, $liveValue)]);
        $draftId = $this->fieldOf($versionUid);
        $actionService->publishRecord(self::TABLE, $liveUid);
        $GLOBALS['BE_USER']->setWorkspace(0);

        $after = $vaultService->getMetadata($liveId);
        self::assertSame($liveId, $this->fieldOf($liveUid), self::LIVE_KEEPS_IDENTIFIER);
        self::assertSame($newValue, $vaultService->retrieve($liveId), 'The live secret takes the value of the draft');
        self::assertSame([5], $after->groups, 'The groups stay');
        self::assertSame($before->expiresAt, $after->expiresAt, 'The expiry stays');
        self::assertSame('restricted', $after->description, 'The description stays');
        self::assertGreaterThan($before->version, $after->version, 'The live secret is rotated');
        self::assertFalse($vaultService->exists($draftId), 'The draft is deleted');
        self::assertNull($this->recordedFor($liveUid), 'Its record is dropped');
        self::assertSame(0, $this->errorLogEntries(), 'Nothing failed');
    }

    /**
     * Publishing a recorded clear deletes the live secret and publishes an
     * empty field.
     */
    #[Test]
    public function publishingAStagedClearDeletesTheLiveSecret(): void
    {
        $actionService                   = new ActionService();
        [$liveUid, $versionUid, $liveId] = $this->createSharingVersion($actionService, 'live-' . bin2hex(random_bytes(8)));

        $actionService->modifyRecord(self::TABLE, $versionUid, ['api_key' => $this->clearValue($liveId)]);
        $actionService->publishRecord(self::TABLE, $liveUid);
        $GLOBALS['BE_USER']->setWorkspace(0);

        self::assertSame('', $this->fieldOf($liveUid), 'The live record is cleared');
        self::assertFalse($this->get(VaultServiceInterface::class)->exists($liveId), 'The live secret is deleted');
        self::assertNull($this->recordedFor($liveUid), 'The record of the clear is dropped');
        self::assertSame(0, $this->errorLogEntries(), 'Nothing failed');
    }

    /**
     * A clear after a change deletes the draft and records the clear.
     */
    #[Test]
    public function clearingAStagedChangeDeletesTheDraft(): void
    {
        $actionService                   = new ActionService();
        $liveValue                       = 'live-' . bin2hex(random_bytes(8));
        [$liveUid, $versionUid, $liveId] = $this->createSharingVersion($actionService, $liveValue);

        $actionService->modifyRecord(self::TABLE, $versionUid, ['api_key' => $this->changedValue('draft-' . bin2hex(random_bytes(8)), $liveId, $liveValue)]);
        $draftId = $this->fieldOf($versionUid);
        $actionService->modifyRecord(self::TABLE, $versionUid, ['api_key' => $this->clearValue($draftId)]);

        self::assertSame('', $this->fieldOf($versionUid));
        self::assertFalse($this->get(VaultServiceInterface::class)->exists($draftId), 'The draft is deleted');
        self::assertSame($liveValue, $this->get(VaultServiceInterface::class)->retrieve($liveId), self::LIVE_KEEPS_SECRET);
        self::assertSame('', $this->recordedFor($liveUid));
    }

    /**
     * Discarding the version deletes its draft and drops the record; the live
     * secret is untouched.
     */
    #[Test]
    public function discardingAVersionWithAStagedChangeDeletesTheDraftAndItsRecord(): void
    {
        $actionService                   = new ActionService();
        $liveValue                       = 'live-' . bin2hex(random_bytes(8));
        [$liveUid, $versionUid, $liveId] = $this->createSharingVersion($actionService, $liveValue);

        $actionService->modifyRecord(self::TABLE, $versionUid, ['api_key' => $this->changedValue('draft-' . bin2hex(random_bytes(8)), $liveId, $liveValue)]);
        $draftId = $this->fieldOf($versionUid);
        $actionService->clearWorkspaceRecords([self::TABLE => [$liveUid]]);
        $GLOBALS['BE_USER']->setWorkspace(0);

        self::assertFalse($this->get(VaultServiceInterface::class)->exists($draftId), 'The draft is deleted');
        self::assertNull($this->recordedFor($liveUid), 'Its record is dropped');
        self::assertSame($liveValue, $this->get(VaultServiceInterface::class)->retrieve($liveId), self::LIVE_KEEPS_SECRET);
    }

    /**
     * What the workspace recorded is applied only to a version that still
     * holds exactly the draft it names: a record a refused write left behind
     * does not reach a version that holds the live secret again.
     */
    #[Test]
    public function aRecordTheVersionNoLongerMatchesIsNotApplied(): void
    {
        $actionService                   = new ActionService();
        $vaultService                    = $this->get(VaultServiceInterface::class);
        $liveValue                       = 'live-' . bin2hex(random_bytes(8));
        [$liveUid, $versionUid, $liveId] = $this->createSharingVersion($actionService, $liveValue);
        $actionService->modifyRecord(self::TABLE, $versionUid, ['api_key' => $this->changedValue('draft-' . bin2hex(random_bytes(8)), $liveId, $liveValue)]);
        $draftValue = $vaultService->retrieve($this->fieldOf($versionUid));
        $this->getConnectionPool()->getConnectionForTable(self::TABLE)->update(self::TABLE, ['api_key' => $liveId], ['uid' => $versionUid]);

        $actionService->publishRecord(self::TABLE, $liveUid);
        $GLOBALS['BE_USER']->setWorkspace(0);

        self::assertNotSame($draftValue, $vaultService->retrieve($liveId), 'The draft is not applied');
        self::assertSame($liveValue, $vaultService->retrieve($liveId), self::LIVE_KEEPS_SECRET);
        self::assertNull($this->recordedFor($liveUid), 'The stale record is dropped with the published version');
    }

    /**
     * Publishing a delete placeholder publishes the delete of the record:
     * the staged change is not applied to a secret of a record that goes away.
     */
    #[Test]
    public function publishingADeletePlaceholderAppliesNoStagedChange(): void
    {
        $actionService                   = new ActionService();
        $liveValue                       = 'live-' . bin2hex(random_bytes(8));
        [$liveUid, $versionUid, $liveId] = $this->createSharingVersion($actionService, $liveValue);
        $actionService->modifyRecord(self::TABLE, $versionUid, ['api_key' => $this->changedValue('draft-' . bin2hex(random_bytes(8)), $liveId, $liveValue)]);
        $actionService->deleteRecord(self::TABLE, $liveUid);
        $actionService->publishRecord(self::TABLE, $liveUid);
        $GLOBALS['BE_USER']->setWorkspace(0);

        self::assertSame(0, $this->auditCount($liveId, 'rotate'), 'The live secret is not rotated');
    }

    /**
     * A row that outlived its version (a failed discard, versions removed by
     * cleanup:versions, a version created again later) names another version
     * uid: publishing the current version applies nothing from it, not even a
     * recorded clear, and drops the row.
     */
    #[Test]
    #[DataProvider('recordedChangeProvider')]
    public function aRowOfAnotherVersionChangesNothingOnPublish(bool $clear): void
    {
        $actionService                   = new ActionService();
        $vaultService                    = $this->get(VaultServiceInterface::class);
        $liveValue                       = 'live-' . bin2hex(random_bytes(8));
        [$liveUid, $versionUid, $liveId] = $this->createSharingVersion($actionService, $liveValue);
        $drafts                          = $this->get(WorkspaceSecretDrafts::class);
        $drafts->record(self::TABLE, $liveUid, 'api_key', self::WORKSPACE, $clear ? '' : $this->generateUuidV7(), $versionUid + 1000, $liveId, 1);
        if ($clear) {
            $this->getConnectionPool()->getConnectionForTable(self::TABLE)->update(self::TABLE, ['api_key' => ''], ['uid' => $versionUid]);
        }

        $actionService->publishRecord(self::TABLE, $liveUid);
        $GLOBALS['BE_USER']->setWorkspace(0);

        self::assertSame($liveValue, $vaultService->retrieve($liveId), self::LIVE_KEEPS_SECRET);
        self::assertSame($liveId, $this->fieldOf($liveUid), self::LIVE_KEEPS_IDENTIFIER);
        self::assertNull($this->recordedFor($liveUid), 'The row is dropped');
    }

    /**
     * @return iterable<string, array{bool}>
     */
    public static function recordedChangeProvider(): iterable
    {
        yield 'a recorded clear' => [true];
        yield 'a recorded draft' => [false];
    }

    /**
     * A recorded change whose lookup fails (the schema update did not run, a
     * database error) is treated as not recorded: the version's field is still
     * reset to the live identifier, so core never publishes a draft identifier
     * over the live one.
     */
    #[Test]
    public function aFailingLookupOfTheRecordStillKeepsTheLiveSecretOnPublish(): void
    {
        $actionService                   = new ActionService();
        $vaultService                    = $this->get(VaultServiceInterface::class);
        $liveValue                       = 'live-' . bin2hex(random_bytes(8));
        [$liveUid, $versionUid, $liveId] = $this->createSharingVersion($actionService, $liveValue);
        $actionService->modifyRecord(self::TABLE, $versionUid, ['api_key' => $this->changedValue('draft-' . bin2hex(random_bytes(8)), $liveId, $liveValue)]);
        self::assertNotSame($liveId, $this->fieldOf($versionUid));
        $connection = $this->getConnectionPool()->getConnectionForTable(WorkspaceSecretDrafts::TABLE);
        $connection->executeStatement('ALTER TABLE ' . WorkspaceSecretDrafts::TABLE . ' RENAME TO ' . WorkspaceSecretDrafts::TABLE . '_away');

        try {
            $actionService->publishRecord(self::TABLE, $liveUid);
        } finally {
            $connection->executeStatement('ALTER TABLE ' . WorkspaceSecretDrafts::TABLE . '_away RENAME TO ' . WorkspaceSecretDrafts::TABLE);
            $GLOBALS['BE_USER']->setWorkspace(0);
        }

        self::assertSame($liveId, $this->fieldOf($liveUid), self::LIVE_KEEPS_IDENTIFIER);
        self::assertSame($liveValue, $vaultService->retrieve($liveId), self::LIVE_KEEPS_SECRET);
    }

    /**
     * A change staged over a live secret other than the one the live record
     * holds at publish (another secret took its place after staging) is ignored: the row and the draft
     * are deleted and the live secret stays.
     */
    #[Test]
    public function aChangeStagedOverAReplacedLiveSecretIsDroppedOnPublish(): void
    {
        $actionService                   = new ActionService();
        $vaultService                    = $this->get(VaultServiceInterface::class);
        $liveValue                       = 'live-' . bin2hex(random_bytes(8));
        [$liveUid, $versionUid, $liveId] = $this->createSharingVersion($actionService, $liveValue);
        $actionService->modifyRecord(self::TABLE, $versionUid, ['api_key' => $this->changedValue('draft-' . bin2hex(random_bytes(8)), $liveId, $liveValue)]);
        $draftId = $this->fieldOf($versionUid);
        self::assertSame($draftId, $this->recordedFor($liveUid));

        $replacementId = $this->generateUuidV7();
        $vaultService->store($replacementId, 'replacement-value');
        $this->getConnectionPool()->getConnectionForTable(self::TABLE)->update(self::TABLE, ['api_key' => $replacementId], ['uid' => $liveUid]);

        $actionService->publishRecord(self::TABLE, $liveUid);
        $GLOBALS['BE_USER']->setWorkspace(0);

        self::assertSame($replacementId, $this->fieldOf($liveUid), self::LIVE_KEEPS_IDENTIFIER);
        self::assertSame('replacement-value', $vaultService->retrieve($replacementId), self::LIVE_KEEPS_SECRET);
        self::assertFalse($vaultService->exists($draftId), 'The draft is deleted');
        self::assertNull($this->recordedFor($liveUid), 'The row is dropped');
    }

    /**
     * The versions that still name a cleared secret are emptied only when the
     * secret was deleted: a row that still holds it keeps it, and then the
     * other versions keep their field.
     */
    #[Test]
    public function aPublishedClearEmptiesNoVersionWhenTheSecretIsKept(): void
    {
        $actionService                   = new ActionService();
        $vaultService                    = $this->get(VaultServiceInterface::class);
        $liveValue                       = 'live-' . bin2hex(random_bytes(8));
        [$liveUid, $versionUid, $liveId] = $this->createSharingVersion($actionService, $liveValue);
        $otherUid                        = $this->createVersionIn($actionService, $liveUid, self::OTHER_WORKSPACE);
        $this->getConnectionPool()->getConnectionForTable(self::TABLE)->insert(self::TABLE, ['pid' => 0, 'title' => 'Holds the secret too', 'api_key' => $liveId]);

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->modifyRecord(self::TABLE, $versionUid, ['api_key' => $this->clearValue($liveId)]);
        $actionService->publishRecord(self::TABLE, $liveUid);
        $GLOBALS['BE_USER']->setWorkspace(0);

        self::assertTrue($vaultService->exists($liveId), 'Another row holds the secret, which stays');
        self::assertSame($liveId, $this->fieldOf($otherUid), 'The other version keeps its field');
    }

    /**
     * A discard that core did not carry out keeps what the workspace recorded;
     * it is dropped once the version is gone.
     */
    #[Test]
    public function theRecordOfADiscardedVersionIsDroppedOnlyWhenTheVersionIsGone(): void
    {
        $actionService                   = new ActionService();
        $liveValue                       = 'live-' . bin2hex(random_bytes(8));
        [$liveUid, $versionUid, $liveId] = $this->createSharingVersion($actionService, $liveValue);
        $actionService->modifyRecord(self::TABLE, $versionUid, ['api_key' => $this->changedValue('draft-' . bin2hex(random_bytes(8)), $liveId, $liveValue)]);
        $draftId    = $this->fieldOf($versionUid);
        $hook       = $this->get(DataHandlerHook::class);
        $connection = $this->getConnectionPool()->getConnectionForTable(self::TABLE);
        $row        = $connection->select(['*'], self::TABLE, ['uid' => $versionUid])->fetchAssociative();
        self::assertIsArray($row);

        $discard = function () use ($hook, $liveUid, $versionUid, $row): void {
            $dataHandler = GeneralUtility::makeInstance(DataHandler::class);
            $dataHandler->start([], []);
            $hook->processCmdmap_preProcess('version', self::TABLE, $liveUid, ['action' => 'clearWSID'], $dataHandler, false);
            $hook->processCmdmap_discardAction(self::TABLE, $versionUid, $row);
            $hook->processCmdmap_postProcess('version', self::TABLE, $liveUid, ['action' => 'clearWSID'], $dataHandler, false);
        };

        $discard();
        self::assertSame($draftId, $this->recordedFor($liveUid), 'A version core still holds keeps its record');

        $connection->delete(self::TABLE, ['uid' => $versionUid]);
        $discard();
        self::assertNull($this->recordedFor($liveUid), 'The record goes with the version');
    }

    /**
     * The record of a discarded version is dropped with that version only: the
     * record of another version of the same record stays.
     */
    #[Test]
    public function aDiscardLeavesTheRecordOfAnotherVersion(): void
    {
        $actionService                   = new ActionService();
        $liveValue                       = 'live-' . bin2hex(random_bytes(8));
        [$liveUid, $versionUid, $liveId] = $this->createSharingVersion($actionService, $liveValue);
        $actionService->modifyRecord(self::TABLE, $versionUid, ['api_key' => $this->changedValue('draft-' . bin2hex(random_bytes(8)), $liveId, $liveValue)]);
        $draftId    = $this->fieldOf($versionUid);
        $hook       = $this->get(DataHandlerHook::class);
        $connection = $this->getConnectionPool()->getConnectionForTable(self::TABLE);
        $row        = $connection->select(['*'], self::TABLE, ['uid' => $versionUid])->fetchAssociative();
        self::assertIsArray($row);
        $this->get(WorkspaceSecretDrafts::class)->record(self::TABLE, $liveUid, 'api_key', self::WORKSPACE, $draftId, $versionUid + 1000, $liveId, 1);

        $connection->delete(self::TABLE, ['uid' => $versionUid]);
        $dataHandler = GeneralUtility::makeInstance(DataHandler::class);
        $dataHandler->start([], []);
        $hook->processCmdmap_preProcess('version', self::TABLE, $liveUid, ['action' => 'clearWSID'], $dataHandler, false);
        $hook->processCmdmap_discardAction(self::TABLE, $versionUid, $row);
        $hook->processCmdmap_postProcess('version', self::TABLE, $liveUid, ['action' => 'clearWSID'], $dataHandler, false);

        self::assertSame(1, $this->recordCount($liveUid), 'The record of the other version stays');
    }

    /**
     * A draft write never leaves its marker behind: a later write of the same
     * field that is not staged is not recorded as a draft.
     */
    #[Test]
    public function aLaterWriteThatIsNotStagedIsNotRecordedAsADraft(): void
    {
        $actionService                   = new ActionService();
        $liveValue                       = 'live-' . bin2hex(random_bytes(8));
        [$liveUid, $versionUid, $liveId] = $this->createSharingVersion($actionService, $liveValue);
        $hook                            = $this->get(DataHandlerHook::class);
        $dataHandler                     = GeneralUtility::makeInstance(DataHandler::class);
        $dataHandler->start([], []);

        $staged = ['api_key' => $this->changedValue('draft-' . bin2hex(random_bytes(8)), $liveId, $liveValue)];
        $hook->processDatamap_preProcessFieldArray($staged, self::TABLE, $versionUid, $dataHandler);
        $GLOBALS['BE_USER']->setWorkspace(0);
        $live = ['api_key' => $this->changedValue('live-new-' . bin2hex(random_bytes(8)), $liveId, $liveValue)];
        $hook->processDatamap_preProcessFieldArray($live, self::TABLE, $versionUid, $dataHandler);
        $hook->processDatamap_afterDatabaseOperations('update', self::TABLE, $versionUid, $live, $dataHandler);

        self::assertSame(0, $this->recordCount($liveUid), 'Nothing is recorded for a write that was not staged');
    }

    /**
     * The draft carries the live secret's owner, groups and frontend flag, so
     * a second editor of the workspace may change or clear it and a frontend
     * secret resolves in the workspace preview.
     */
    #[Test]
    public function aStagedDraftTakesTheAccessOfTheLiveSecret(): void
    {
        $actionService                   = new ActionService();
        $vaultService                    = $this->get(VaultServiceInterface::class);
        $liveValue                       = 'live-' . bin2hex(random_bytes(8));
        [$liveUid, $versionUid, $liveId] = $this->createSharingVersion($actionService, $liveValue);
        $GLOBALS['BE_USER']->setWorkspace(0);
        $vaultService->store($liveId, $liveValue, ['groups' => [5], 'owner' => 7, 'frontendAccessible' => true]);

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->modifyRecord(self::TABLE, $versionUid, ['api_key' => $this->changedValue('draft-' . bin2hex(random_bytes(8)), $liveId, $liveValue)]);
        $GLOBALS['BE_USER']->setWorkspace(0);

        $draft = $this->get(SecretRepositoryInterface::class)->findByIdentifier($this->fieldOf($versionUid));
        self::assertInstanceOf(Secret::class, $draft);
        self::assertSame(7, $draft->getOwnerUid(), 'The owner of the live secret');
        self::assertSame([5], $draft->getAllowedGroups(), 'Its groups');
        self::assertTrue($draft->isFrontendAccessible(), 'Its frontend flag');
        self::assertNotNull($this->recordedFor($liveUid));
    }

    /**
     * Two workspaces hold the secret; one publishes a clear. The secret is
     * deleted and the other version is emptied, so its later publish does not
     * bring the deleted identifier back.
     */
    #[Test]
    public function aPublishedClearDeletesTheSecretAndEmptiesTheVersionOfAnotherWorkspace(): void
    {
        $actionService                   = new ActionService();
        $vaultService                    = $this->get(VaultServiceInterface::class);
        [$liveUid, $versionUid, $liveId] = $this->createSharingVersion($actionService, 'live-' . bin2hex(random_bytes(8)));
        $otherUid                        = $this->createVersionIn($actionService, $liveUid, self::OTHER_WORKSPACE);

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->modifyRecord(self::TABLE, $versionUid, ['api_key' => $this->clearValue($liveId)]);
        $actionService->publishRecord(self::TABLE, $liveUid);
        $GLOBALS['BE_USER']->setWorkspace(0);

        self::assertFalse($vaultService->exists($liveId), 'The secret is deleted');
        self::assertSame('', $this->fieldOf($liveUid), 'The live record is cleared');
        self::assertSame('', $this->fieldOf($otherUid), 'The version of the other workspace is emptied');
    }

    /**
     * Where the apply fails (the live secret cannot be rotated), the staged
     * copy stays in the vault, its record is dropped and the live record keeps
     * its identifier and its value.
     */
    #[Test]
    public function aFailedApplyKeepsTheStagedCopy(): void
    {
        $actionService                   = new ActionService();
        $vaultService                    = $this->get(VaultServiceInterface::class);
        $liveValue                       = 'live-' . bin2hex(random_bytes(8));
        [$liveUid, $versionUid, $liveId] = $this->createSharingVersion($actionService, $liveValue);
        $actionService->modifyRecord(self::TABLE, $versionUid, ['api_key' => $this->changedValue('draft-' . bin2hex(random_bytes(8)), $liveId, $liveValue)]);
        $draftId = $this->fieldOf($versionUid);
        self::assertTrue($vaultService->exists($draftId));
        $this->getConnectionPool()->getConnectionForTable('tx_nrvault_secret')->update('tx_nrvault_secret', ['encrypted_value' => 'corrupted'], ['identifier' => $draftId]);

        $actionService->publishRecord(self::TABLE, $liveUid);
        $GLOBALS['BE_USER']->setWorkspace(0);

        self::assertTrue($vaultService->exists($draftId), 'The staged copy stays');
        self::assertNull($this->recordedFor($liveUid), 'Its record is dropped');
        self::assertSame($liveId, $this->fieldOf($liveUid));
        self::assertSame($liveValue, $vaultService->retrieve($liveId));
    }

    /**
     * A rotation of the live secret after the change was staged is not undone
     * by the publish: the row and the draft are dropped.
     */
    #[Test]
    public function aLiveRotationAfterStagingIsNotUndoneByThePublish(): void
    {
        $actionService                   = new ActionService();
        $vaultService                    = $this->get(VaultServiceInterface::class);
        $liveValue                       = 'live-' . bin2hex(random_bytes(8));
        [$liveUid, $versionUid, $liveId] = $this->createSharingVersion($actionService, $liveValue);
        $actionService->modifyRecord(self::TABLE, $versionUid, ['api_key' => $this->changedValue('draft-' . bin2hex(random_bytes(8)), $liveId, $liveValue)]);
        $draftId = $this->fieldOf($versionUid);
        $vaultService->rotate($liveId, 'rotated-live', 'Rotated after staging');

        $actionService->publishRecord(self::TABLE, $liveUid);
        $GLOBALS['BE_USER']->setWorkspace(0);

        self::assertSame('rotated-live', $vaultService->retrieve($liveId), 'The later rotation of the live secret stays');
        self::assertFalse($vaultService->exists($draftId), 'The draft is deleted');
        self::assertNull($this->recordedFor($liveUid), 'The row is dropped');
    }

    /**
     * A version that holds a secret of its own (not the live one, not a
     * recorded draft) uses it as the draft: it is rotated, not left behind
     * next to a second one.
     */
    #[Test]
    public function aSecretOfTheVersionItselfIsReusedAsTheDraft(): void
    {
        $actionService                   = new ActionService();
        $vaultService                    = $this->get(VaultServiceInterface::class);
        $liveValue                       = 'live-' . bin2hex(random_bytes(8));
        [$liveUid, $versionUid, $liveId] = $this->createSharingVersion($actionService, $liveValue);
        $ownId                           = $this->generateUuidV7();
        $vaultService->store($ownId, 'own-value', ['metadata' => SecretRecordLink::forField(SecretRecordLink::SOURCE_RECORD_COPY, self::TABLE, 'api_key', $liveUid)]);
        $this->getConnectionPool()->getConnectionForTable(self::TABLE)->update(self::TABLE, ['api_key' => $ownId], ['uid' => $versionUid]);

        $actionService->modifyRecord(self::TABLE, $versionUid, ['api_key' => $this->changedValue('rotated-own', $ownId, 'own-value')]);

        self::assertSame($ownId, $this->fieldOf($versionUid), 'The version keeps its identifier');
        self::assertSame('rotated-own', $vaultService->retrieve($ownId), 'and it is rotated');
        self::assertSame($ownId, $this->recordedFor($liveUid), 'It is the recorded draft');
        self::assertSame($liveValue, $vaultService->retrieve($liveId), self::LIVE_KEEPS_SECRET);
    }

    /**
     * A clear over a secret of the version itself deletes it, unless another
     * row holds it.
     */
    #[Test]
    #[DataProvider('heldProvider')]
    public function aClearOverASecretOfTheVersionItselfDeletesItUnlessHeld(bool $held): void
    {
        $actionService                   = new ActionService();
        $vaultService                    = $this->get(VaultServiceInterface::class);
        [$liveUid, $versionUid, $liveId] = $this->createSharingVersion($actionService, 'live-' . bin2hex(random_bytes(8)));
        $ownId                           = $this->generateUuidV7();
        $vaultService->store($ownId, 'own-value', ['metadata' => SecretRecordLink::forField(SecretRecordLink::SOURCE_RECORD_COPY, self::TABLE, 'api_key', $liveUid)]);
        $connection = $this->getConnectionPool()->getConnectionForTable(self::TABLE);
        $connection->update(self::TABLE, ['api_key' => $ownId], ['uid' => $versionUid]);
        if ($held) {
            $connection->insert(self::TABLE, ['pid' => 0, 'title' => 'Holds it too', 'api_key' => $ownId]);
        }

        $actionService->modifyRecord(self::TABLE, $versionUid, ['api_key' => $this->clearValue($ownId)]);

        self::assertSame($held, $vaultService->exists($ownId));
        self::assertSame('', $this->recordedFor($liveUid), 'The clear is recorded');
        self::assertTrue($vaultService->exists($liveId), 'The live secret stays');
    }

    /**
     * The record of a published version is dropped with that version only: the
     * record of another version of the same record stays.
     */
    #[Test]
    public function aPublishDropsOnlyTheRecordOfThePublishedVersion(): void
    {
        $actionService = new ActionService();
        $liveUid       = $this->createLiveRecord($actionService, []);

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->modifyRecord(self::TABLE, $liveUid, ['api_key' => 'first-' . bin2hex(random_bytes(8))]);
        $versionUid = $this->versionUidOf($liveUid);
        $this->get(WorkspaceSecretDrafts::class)->record(self::TABLE, $liveUid, 'api_key', self::WORKSPACE, $this->generateUuidV7(), $versionUid + 1000, $this->generateUuidV7(), 1);

        $actionService->publishRecord(self::TABLE, $liveUid);
        $GLOBALS['BE_USER']->setWorkspace(0);

        self::assertSame(1, $this->recordCount($liveUid), 'The record of the other version stays');
    }

    /**
     * A clear over a recorded draft deletes the draft only when no other row
     * holds it; the clear is recorded either way.
     */
    #[Test]
    public function aClearKeepsARecordedDraftThatAnotherRowHolds(): void
    {
        $actionService                   = new ActionService();
        $vaultService                    = $this->get(VaultServiceInterface::class);
        $liveValue                       = 'live-' . bin2hex(random_bytes(8));
        [$liveUid, $versionUid, $liveId] = $this->createSharingVersion($actionService, $liveValue);
        $actionService->modifyRecord(self::TABLE, $versionUid, ['api_key' => $this->changedValue('draft-' . bin2hex(random_bytes(8)), $liveId, $liveValue)]);
        $draftId = $this->fieldOf($versionUid);
        $this->getConnectionPool()->getConnectionForTable(self::TABLE)->insert(self::TABLE, ['pid' => 0, 'title' => 'Holds the draft', 'api_key' => $draftId]);

        $actionService->modifyRecord(self::TABLE, $versionUid, ['api_key' => $this->clearValue($draftId)]);

        self::assertTrue($vaultService->exists($draftId), 'The draft stays for the row that holds it');
        self::assertSame('', $this->fieldOf($versionUid), 'The version is cleared');
        self::assertSame('', $this->recordedFor($liveUid), 'The clear is recorded');
    }

    /**
     * A draft staged over a live secret that was cleared in live meanwhile is
     * not published as a new secret: the live field stays empty, the draft and
     * its record are dropped.
     */
    #[Test]
    public function aDraftOverALiveSecretClearedMeanwhileLeavesTheLiveFieldEmpty(): void
    {
        $actionService                   = new ActionService();
        $vaultService                    = $this->get(VaultServiceInterface::class);
        $liveValue                       = 'live-' . bin2hex(random_bytes(8));
        [$liveUid, $versionUid, $liveId] = $this->createSharingVersion($actionService, $liveValue);
        $actionService->modifyRecord(self::TABLE, $versionUid, ['api_key' => $this->changedValue('draft-' . bin2hex(random_bytes(8)), $liveId, $liveValue)]);
        $draftId = $this->fieldOf($versionUid);
        $GLOBALS['BE_USER']->setWorkspace(0);
        $actionService->modifyRecord(self::TABLE, $liveUid, ['api_key' => $this->clearValue($liveId)]);
        self::assertSame($draftId, $this->fieldOf($versionUid), 'The version keeps its draft');

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->publishRecord(self::TABLE, $liveUid);
        $GLOBALS['BE_USER']->setWorkspace(0);

        self::assertSame('', $this->fieldOf($liveUid), 'The live field stays empty');
        self::assertFalse($vaultService->exists($draftId), 'The draft is deleted');
        self::assertSame(0, $this->recordCount($liveUid), 'and its record is dropped');
    }

    /**
     * A secret the version holds that belongs to another record or field, or
     * that another row holds, is not the version's own: a write leaves it as it
     * is (no rotation, no access copy, no deletion) and stages a draft of its
     * own.
     */
    #[Test]
    #[DataProvider('foreignSecretProvider')]
    public function aSecretThatIsNotTheVersionsOwnIsLeftAloneByAWrite(string $linkedTo, bool $clear): void
    {
        $actionService          = new ActionService();
        $vaultService           = $this->get(VaultServiceInterface::class);
        [$liveUid, $versionUid] = $this->createSharingVersion($actionService, 'live-' . bin2hex(random_bytes(8)));
        $foreignId              = $this->generateUuidV7();
        $link                   = match ($linkedTo) {
            'other record' => SecretRecordLink::forField(SecretRecordLink::SOURCE_TCA_FIELD, self::TABLE, 'api_key', $liveUid + 1000),
            'other field'  => SecretRecordLink::forField(SecretRecordLink::SOURCE_TCA_FIELD, self::TABLE, 'other_field', $liveUid),
            default        => [],
        };
        $vaultService->store($foreignId, 'foreign-value', $link === [] ? [] : ['metadata' => $link]);
        $this->getConnectionPool()->getConnectionForTable(self::TABLE)->update(self::TABLE, ['api_key' => $foreignId], ['uid' => $versionUid]);
        $ownerBefore = $this->get(SecretRepositoryInterface::class)->findByIdentifierIncludingDisabled($foreignId)?->ownerUid;

        $actionService->modifyRecord(self::TABLE, $versionUid, ['api_key' => $clear ? $this->clearValue($foreignId) : $this->changedValue('overwritten', $foreignId, 'foreign-value')]);

        self::assertSame('foreign-value', $vaultService->retrieve($foreignId), 'The foreign secret is not rotated or deleted');
        self::assertSame($ownerBefore, $this->get(SecretRepositoryInterface::class)->findByIdentifierIncludingDisabled($foreignId)?->ownerUid, 'and its access is not changed');
        if ($clear) {
            self::assertSame('', $this->recordedFor($liveUid), 'The clear is recorded');
        } else {
            $draftId = $this->recordedFor($liveUid);
            self::assertNotNull($draftId);
            self::assertNotSame($foreignId, $draftId, 'The change has a draft of its own');
            self::assertSame('overwritten', $vaultService->retrieve($draftId));
        }
    }

    /**
     * @return iterable<string, array{string, bool}>
     */
    public static function foreignSecretProvider(): iterable
    {
        yield 'rotate, linked to another record' => ['other record', false];
        yield 'rotate, linked to another field' => ['other field', false];
        yield 'rotate, no record link' => ['none', false];
        yield 'clear, linked to another record' => ['other record', true];
        yield 'clear, no record link' => ['none', true];
    }

    /**
     * A staged copy that a row outside the published record holds is applied
     * to the live secret but not deleted.
     */
    #[Test]
    public function aStagedCopyHeldByAnotherRowIsNotDeletedOnPublish(): void
    {
        $actionService                   = new ActionService();
        $vaultService                    = $this->get(VaultServiceInterface::class);
        $liveValue                       = 'live-' . bin2hex(random_bytes(8));
        [$liveUid, $versionUid, $liveId] = $this->createSharingVersion($actionService, $liveValue);
        $actionService->modifyRecord(self::TABLE, $versionUid, ['api_key' => $this->changedValue('draft-' . bin2hex(random_bytes(8)), $liveId, $liveValue)]);
        $draftId = $this->fieldOf($versionUid);
        $this->getConnectionPool()->getConnectionForTable(self::TABLE)->insert(self::TABLE, ['pid' => 0, 'title' => 'Holds the draft', 'api_key' => $draftId]);

        $actionService->publishRecord(self::TABLE, $liveUid);
        $GLOBALS['BE_USER']->setWorkspace(0);

        self::assertTrue($vaultService->exists($draftId), 'The draft stays for the row that holds it');
        self::assertSame($liveId, $this->fieldOf($liveUid), 'The live record keeps its identifier');
    }

    /**
     * @return iterable<string, array{bool}>
     */
    public static function heldProvider(): iterable
    {
        yield 'held by another row' => [true];
        yield 'held by nothing else' => [false];
    }

    /**
     * A translation that shares the field holds the draft too; after the
     * default record's draft is applied it holds the live identifier.
     */
    #[Test]
    public function aTranslationVersionHoldingTheDraftFollowsTheLiveSecretAfterThePublish(): void
    {
        $actionService                 = new ActionService();
        $vaultService                  = $this->get(VaultServiceInterface::class);
        $liveValue                     = 'live-' . bin2hex(random_bytes(8));
        $newValue                      = 'version-' . bin2hex(random_bytes(8));
        [$defaultUid, $translationUid] = $this->createTranslatedRecord($actionService, $liveValue);
        $liveId                        = $this->tokenOf($defaultUid);

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->modifyRecord(self::TRANSLATED_TABLE, $defaultUid, ['api_token' => $this->changedValue($newValue, $liveId, $liveValue)]);
        $actionService->modifyRecord(self::TRANSLATED_TABLE, $translationUid, ['title' => 'Translation in the workspace']);
        $draftId            = $this->tokenOf($this->versionUidOf($defaultUid, self::TRANSLATED_TABLE));
        $translationVersion = $this->versionUidOf($translationUid, self::TRANSLATED_TABLE);
        $this->getConnectionPool()->getConnectionForTable(self::TRANSLATED_TABLE)->update(self::TRANSLATED_TABLE, ['api_token' => $draftId], ['uid' => $translationVersion]);
        $actionService->publishRecord(self::TRANSLATED_TABLE, $defaultUid);
        $GLOBALS['BE_USER']->setWorkspace(0);

        self::assertSame($liveId, $this->tokenOf($defaultUid), 'The default record keeps the live identifier');
        self::assertSame($newValue, $vaultService->retrieve($liveId), 'The live secret takes the draft value');
        self::assertSame($liveId, $this->tokenOf($translationVersion), 'The translation version follows the live secret');
        self::assertFalse($vaultService->exists($draftId), 'The draft is deleted');
    }

    /**
     * Publish invariant: a version whose field differs from the live one
     * without a record keeps the live secret and its policy.
     */
    #[Test]
    public function publishingAnUnrecordedDifferenceKeepsTheLiveSecretAndItsPolicy(): void
    {
        $actionService                   = new ActionService();
        $vaultService                    = $this->get(VaultServiceInterface::class);
        $liveValue                       = 'live-' . bin2hex(random_bytes(8));
        [$liveUid, $versionUid, $liveId] = $this->createSharingVersion($actionService, $liveValue);
        $GLOBALS['BE_USER']->setWorkspace(0);
        $vaultService->store($liveId, $liveValue, ['groups' => [5], 'description' => 'restricted', 'expiresAt' => time() + 86400]);
        $before = $vaultService->getMetadata($liveId);
        $this->getConnectionPool()->getConnectionForTable(self::TABLE)->update(self::TABLE, ['api_key' => 'some-other-identifier'], ['uid' => $versionUid]);

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->publishRecord(self::TABLE, $liveUid);
        $GLOBALS['BE_USER']->setWorkspace(0);

        $after = $vaultService->getMetadata($liveId);
        self::assertSame($liveId, $this->fieldOf($liveUid), self::LIVE_KEEPS_IDENTIFIER);
        self::assertSame($liveValue, $vaultService->retrieve($liveId), self::LIVE_KEEPS_SECRET);
        self::assertSame([5], $after->groups, 'The groups stay');
        self::assertSame($before->expiresAt, $after->expiresAt, 'The expiry stays');
        self::assertSame('restricted', $after->description, 'The description stays');
        self::assertSame($before->version, $after->version, 'The live secret is not rotated');
    }

    /**
     * Core casts the uid of the version, so it publishes with this one too.
     */
    #[Test]
    public function aVersionUidThatCoreCastsKeepsTheLiveSecretToo(): void
    {
        $liveValue                       = 'live-' . bin2hex(random_bytes(8));
        [$liveUid, $versionUid, $liveId] = $this->createSharingVersion(new ActionService(), $liveValue);
        $this->getConnectionPool()->getConnectionForTable(self::TABLE)->update(self::TABLE, ['api_key' => 'some-other-identifier', 'title' => 'Published'], ['uid' => $versionUid]);

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $dataHandler = GeneralUtility::makeInstance(DataHandler::class);
        $dataHandler->start([], [self::TABLE => [$liveUid => ['version' => ['action' => 'publish', 'swapWith' => $versionUid . 'x']]]]);
        $dataHandler->process_cmdmap();
        $GLOBALS['BE_USER']->setWorkspace(0);

        self::assertSame(1, $this->getConnectionPool()->getConnectionForTable(self::TABLE)->count('*', self::TABLE, ['uid' => $liveUid, 'title' => 'Published']), 'Core published the version');
        self::assertSame($liveId, $this->fieldOf($liveUid), self::LIVE_KEEPS_IDENTIFIER);
        self::assertSame($liveValue, $this->get(VaultServiceInterface::class)->retrieve($liveId), self::LIVE_KEEPS_SECRET);
    }

    /**
     * Publish invariant: a version created while the field was empty does not
     * clear a secret the live record got later.
     */
    #[Test]
    public function anUntouchedVersionKeepsASecretTheLiveRecordGotLater(): void
    {
        $actionService = new ActionService();
        $liveValue     = 'later-' . bin2hex(random_bytes(8));
        $liveUid       = $this->createLiveRecord($actionService, []);

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->modifyRecord(self::TABLE, $liveUid, ['title' => self::WORKSPACE_TITLE]);
        $GLOBALS['BE_USER']->setWorkspace(0);
        $actionService->modifyRecord(self::TABLE, $liveUid, ['api_key' => $liveValue]);
        $liveId = $this->fieldOf($liveUid);

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->publishRecord(self::TABLE, $liveUid);
        $GLOBALS['BE_USER']->setWorkspace(0);

        self::assertSame($liveId, $this->fieldOf($liveUid), self::LIVE_KEEPS_IDENTIFIER);
        self::assertSame($liveValue, $this->get(VaultServiceInterface::class)->retrieve($liveId), self::LIVE_KEEPS_SECRET);
    }

    /**
     * Publish invariant, second half: a draft entered on a version before
     * the live record got a secret is not handed over; it is deleted once no
     * row holds it, and the live secret stays unchanged.
     */
    #[Test]
    public function aDraftTheLiveRecordDidNotTakeIsDeletedOnPublish(): void
    {
        $actionService = new ActionService();
        $vaultService  = $this->get(VaultServiceInterface::class);
        $liveValue     = 'live-' . bin2hex(random_bytes(8));
        $liveUid       = $this->createLiveRecord($actionService, []);

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->modifyRecord(self::TABLE, $liveUid, ['api_key' => 'draft-' . bin2hex(random_bytes(8))]);
        $draftId = $this->fieldOf($this->versionUidOf($liveUid));
        $GLOBALS['BE_USER']->setWorkspace(0);
        $actionService->modifyRecord(self::TABLE, $liveUid, ['api_key' => $liveValue]);
        $liveId = $this->fieldOf($liveUid);
        $before = $vaultService->getMetadata($liveId);

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->publishRecord(self::TABLE, $liveUid);
        $GLOBALS['BE_USER']->setWorkspace(0);

        self::assertSame($liveId, $this->fieldOf($liveUid), self::LIVE_KEEPS_IDENTIFIER);
        self::assertSame($liveValue, $vaultService->retrieve($liveId), self::LIVE_KEEPS_SECRET);
        self::assertSame($before->version, $vaultService->getMetadata($liveId)->version, 'The live secret is not rotated');
        self::assertFalse($vaultService->exists($draftId), 'The draft no row holds any more is deleted');
    }

    /**
     * Publish invariant: a version that still holds a former live identifier
     * does not roll the live record back to it.
     */
    #[Test]
    public function aVersionWithAFormerLiveIdentifierDoesNotRollTheLiveRecordBack(): void
    {
        $actionService          = new ActionService();
        $formerValue            = 'former-' . bin2hex(random_bytes(8));
        $newValue               = 'new-' . bin2hex(random_bytes(8));
        [$liveUid, , $formerId] = $this->createSharingVersion($actionService, $formerValue);

        $GLOBALS['BE_USER']->setWorkspace(0);
        $actionService->modifyRecord(self::TABLE, $liveUid, ['api_key' => ['value' => $newValue, '_vault_identifier' => $formerId, '_vault_checksum' => '']]);
        $liveId = $this->fieldOf($liveUid);
        self::assertNotSame($formerId, $liveId, 'A clear and retype gives the live record a new identifier');

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->publishRecord(self::TABLE, $liveUid);
        $GLOBALS['BE_USER']->setWorkspace(0);

        self::assertSame($liveId, $this->fieldOf($liveUid), self::LIVE_KEEPS_IDENTIFIER);
        self::assertSame($newValue, $this->get(VaultServiceInterface::class)->retrieve($liveId), self::LIVE_KEEPS_SECRET);
        self::assertFalse($this->get(VaultServiceInterface::class)->exists($formerId), 'The former secret, which no row holds after the publish, is deleted');
    }

    /**
     * Publish invariant for a shared field: a refused change and a publish
     * of only the translation leave both live records on the live secret.
     */
    #[Test]
    public function publishingOnlyTheTranslationKeepsTheSharedLiveSecret(): void
    {
        $actionService                 = new ActionService();
        $liveValue                     = 'live-' . bin2hex(random_bytes(8));
        [$defaultUid, $translationUid] = $this->createTranslatedRecord($actionService, $liveValue);
        $liveId                        = $this->tokenOf($defaultUid);

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->modifyRecord(self::TRANSLATED_TABLE, $defaultUid, ['api_token' => $this->changedValue('version-' . bin2hex(random_bytes(8)), $liveId, $liveValue)]);
        $actionService->modifyRecord(self::TRANSLATED_TABLE, $translationUid, ['title' => 'Translation in the workspace']);
        $actionService->publishRecord(self::TRANSLATED_TABLE, $translationUid);
        $GLOBALS['BE_USER']->setWorkspace(0);

        self::assertSame($liveId, $this->tokenOf($defaultUid), 'The live default record keeps its identifier');
        self::assertSame($liveId, $this->tokenOf($translationUid), 'The live translation keeps sharing it');
        self::assertSame($liveValue, $this->get(VaultServiceInterface::class)->retrieve($liveId), self::LIVE_KEEPS_SECRET);
    }

    /**
     * A clear of the default record published from a workspace deletes the
     * live secret only when no live translation still names it.
     */
    #[Test]
    public function aPublishedClearKeepsTheSecretOfALiveTranslationThatSharesIt(): void
    {
        $actionService                 = new ActionService();
        $vaultService                  = $this->get(VaultServiceInterface::class);
        $liveValue                     = 'live-' . bin2hex(random_bytes(8));
        [$defaultUid, $translationUid] = $this->createTranslatedRecord($actionService, $liveValue);
        $liveId                        = $this->tokenOf($defaultUid);

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->modifyRecord(self::TRANSLATED_TABLE, $defaultUid, ['api_token' => $this->clearValue($liveId)]);
        $actionService->publishRecord(self::TRANSLATED_TABLE, $defaultUid);
        $GLOBALS['BE_USER']->setWorkspace(0);

        self::assertSame('', $this->tokenOf($defaultUid), 'The default record is cleared');
        self::assertSame($liveId, $this->tokenOf($translationUid), 'The live translation keeps its identifier');
        self::assertSame($liveValue, $vaultService->retrieve($liveId), 'and the secret it names');
    }

    /**
     * A new secret on a default record without one: the translation's
     * version follows the draft, and publishing both hands it to both.
     */
    #[Test]
    public function aNewSharedSecretGoesLiveForTheDefaultRecordAndItsTranslation(): void
    {
        $actionService                 = new ActionService();
        $plaintext                     = 'new-' . bin2hex(random_bytes(8));
        [$defaultUid, $translationUid] = $this->createTranslatedRecord($actionService, null);

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->modifyRecord(self::TRANSLATED_TABLE, $defaultUid, ['api_token' => $plaintext]);
        $draftId = $this->tokenOf($this->versionUidOf($defaultUid, self::TRANSLATED_TABLE));
        self::assertSame($draftId, $this->tokenOf($this->versionUidOf($translationUid, self::TRANSLATED_TABLE)), "The translation's version follows the draft");
        $actionService->publishRecords([self::TRANSLATED_TABLE => [$defaultUid, $translationUid]]);
        $GLOBALS['BE_USER']->setWorkspace(0);

        self::assertSame($draftId, $this->tokenOf($defaultUid));
        self::assertSame($draftId, $this->tokenOf($translationUid));
        self::assertSame($plaintext, $this->get(VaultServiceInterface::class)->retrieve($draftId));
    }

    /**
     * Clear revokes everywhere (#609): a clear on the live record empties the
     * field in the workspace version that still holds the identifier, deletes
     * the secret, and tells the editor which version was emptied.
     */
    #[Test]
    public function aLiveClearEmptiesTheVersionThatHoldsTheSecretAndDeletesIt(): void
    {
        $actionService                   = new ActionService();
        [$liveUid, $versionUid, $liveId] = $this->createSharingVersion($actionService, 'live-' . bin2hex(random_bytes(8)));

        $GLOBALS['BE_USER']->setWorkspace(0);
        $actionService->modifyRecord(self::TABLE, $liveUid, ['api_key' => $this->clearValue($liveId)]);

        self::assertSame('', $this->fieldOf($liveUid), 'The live record is cleared');
        self::assertSame('', $this->fieldOf($versionUid), 'The version is emptied, not left with a dangling identifier');
        self::assertFalse($this->get(VaultServiceInterface::class)->exists($liveId), 'The secret is deleted');
        $notice = implode("\n", $this->flashMessages());
        self::assertStringContainsString('Orphan cleanup workspace', $notice, 'The editor is told which workspace was emptied');
        self::assertStringContainsString(self::TABLE . ':' . $liveUid, $notice, 'The editor is told which record was emptied');
    }

    #[Test]
    public function aLiveClearEmptiesTheVersionsOfTwoWorkspaces(): void
    {
        $actionService                   = new ActionService();
        [$liveUid, $versionUid, $liveId] = $this->createSharingVersion($actionService, 'live-' . bin2hex(random_bytes(8)));
        $otherUid                        = $this->createVersionIn($actionService, $liveUid, self::OTHER_WORKSPACE);
        self::assertSame($liveId, $this->fieldOf($otherUid), 'The second version shares the live identifier');

        $GLOBALS['BE_USER']->setWorkspace(0);
        $actionService->modifyRecord(self::TABLE, $liveUid, ['api_key' => $this->clearValue($liveId)]);

        self::assertSame('', $this->fieldOf($versionUid), 'The first version is emptied');
        self::assertSame('', $this->fieldOf($otherUid), 'The second version is emptied');
        self::assertFalse($this->get(VaultServiceInterface::class)->exists($liveId), 'The secret is deleted');
    }

    /**
     * A version that holds a secret of its own is not touched.
     */
    #[Test]
    public function aLiveClearLeavesTheVersionWithItsOwnSecret(): void
    {
        $actionService = new ActionService();
        $ownValue      = 'own-' . bin2hex(random_bytes(8));
        $liveUid       = $this->createLiveRecord($actionService, []);

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->modifyRecord(self::TABLE, $liveUid, ['api_key' => $ownValue]);
        $ownUid = $this->versionUidOf($liveUid);
        $ownId  = $this->fieldOf($ownUid);
        $GLOBALS['BE_USER']->setWorkspace(0);
        $actionService->modifyRecord(self::TABLE, $liveUid, ['api_key' => 'live-' . bin2hex(random_bytes(8))]);
        $liveId   = $this->fieldOf($liveUid);
        $otherUid = $this->createVersionIn($actionService, $liveUid, self::OTHER_WORKSPACE);
        self::assertSame($liveId, $this->fieldOf($otherUid));

        $GLOBALS['BE_USER']->setWorkspace(0);
        $actionService->modifyRecord(self::TABLE, $liveUid, ['api_key' => $this->clearValue($liveId)]);

        self::assertSame($ownId, $this->fieldOf($ownUid), 'The version with its own secret keeps its identifier');
        self::assertSame($ownValue, $this->get(VaultServiceInterface::class)->retrieve($ownId), 'Its secret survives');
        self::assertSame('', $this->fieldOf($otherUid), 'The version that held the live identifier is emptied');
        self::assertFalse($this->get(VaultServiceInterface::class)->exists($liveId), 'The live secret is deleted');
    }

    /**
     * The versions of a translation that shares the default record's secret
     * (`l10n_mode = exclude`) are emptied too.
     */
    #[Test]
    public function aLiveClearEmptiesTheVersionOfASharingTranslation(): void
    {
        $actionService                 = new ActionService();
        [$defaultUid, $translationUid] = $this->createTranslatedRecord($actionService, 'live-' . bin2hex(random_bytes(8)));
        $liveId                        = $this->tokenOf($defaultUid);

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->modifyRecord(self::TRANSLATED_TABLE, $translationUid, ['title' => 'Translation in the workspace']);
        $translationVersion = $this->versionUidOf($translationUid, self::TRANSLATED_TABLE);
        self::assertSame($liveId, $this->tokenOf($translationVersion), 'The translation version shares the live identifier');
        $GLOBALS['BE_USER']->setWorkspace(0);
        $actionService->modifyRecord(self::TRANSLATED_TABLE, $defaultUid, ['api_token' => $this->clearValue($liveId)]);

        self::assertSame('', $this->tokenOf($translationVersion), 'The translation version is emptied');
        self::assertFalse($this->get(VaultServiceInterface::class)->exists($liveId), 'The secret is deleted');
    }

    /**
     * A clear submits the identifier the form carries. Only the identifier the
     * live row stores counts: a foreign one deletes nothing and empties no
     * version of another record.
     */
    #[Test]
    public function aClearSubmittingAnotherRecordsIdentifierChangesNothing(): void
    {
        $actionService                             = new ActionService();
        $foreignValue                              = 'foreign-' . bin2hex(random_bytes(8));
        [$foreignUid, $foreignVersion, $foreignId] = $this->createSharingVersion($actionService, $foreignValue);
        $GLOBALS['BE_USER']->setWorkspace(0);
        $ownUid = $this->createLiveRecord($actionService, ['api_key' => 'own-' . bin2hex(random_bytes(8))]);
        $ownId  = $this->fieldOf($ownUid);

        $actionService->modifyRecord(self::TABLE, $ownUid, ['api_key' => $this->clearValue($foreignId)]);

        self::assertSame($foreignId, $this->fieldOf($foreignVersion), "The other record's version keeps its identifier");
        self::assertSame($foreignId, $this->fieldOf($foreignUid), 'The other live record keeps its identifier');
        self::assertSame($foreignValue, $this->get(VaultServiceInterface::class)->retrieve($foreignId), "The other record's secret survives");
        self::assertSame($ownId, $this->fieldOf($ownUid), 'The record keeps its own identifier');
        self::assertTrue($this->get(VaultServiceInterface::class)->exists($ownId), 'Its own secret survives');
    }

    /**
     * A translation created inside a workspace is a new record (no live
     * original) that points at the default record and carries its identifier.
     */
    #[Test]
    public function aLiveClearEmptiesATranslationLocalizedInAWorkspaceAndPublishingKeepsItEmpty(): void
    {
        $actionService = new ActionService();
        $created       = $actionService->createNewRecord(self::TRANSLATED_TABLE, 1, ['title' => 'Default record', 'api_token' => 'live-' . bin2hex(random_bytes(8))]);
        $createdUids   = $created[self::TRANSLATED_TABLE] ?? null;
        self::assertIsArray($createdUids);
        $defaultUid = $createdUids[0] ?? null;
        self::assertIsInt($defaultUid);
        $liveId = $this->tokenOf($defaultUid);

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $localized     = $actionService->localizeRecord(self::TRANSLATED_TABLE, $defaultUid, 1);
        $localizedUids = $localized[self::TRANSLATED_TABLE] ?? null;
        self::assertIsArray($localizedUids);
        $translationUid = $localizedUids[$defaultUid] ?? null;
        self::assertIsInt($translationUid);
        self::assertSame($liveId, $this->tokenOf($translationUid), 'The workspace translation shares the live identifier');

        $GLOBALS['BE_USER']->setWorkspace(0);
        $actionService->modifyRecord(self::TRANSLATED_TABLE, $defaultUid, ['api_token' => $this->clearValue($liveId)]);
        self::assertSame('', $this->tokenOf($translationUid), 'The workspace translation is emptied');

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->publishRecord(self::TRANSLATED_TABLE, $translationUid);
        $GLOBALS['BE_USER']->setWorkspace(0);

        self::assertSame('', $this->tokenOf($translationUid), 'The published translation is empty');
        self::assertFalse($this->get(VaultServiceInterface::class)->exists($liveId), 'The old secret does not come back');
    }

    /**
     * @return iterable<string, array{array<string, int>}>
     */
    public static function recordsOutsideTheFrontendRestrictions(): iterable
    {
        yield 'hidden' => [['hidden' => 1]];
        yield 'past its endtime' => [['endtime' => 1]];
    }

    /**
     * A hidden record, or one past its endtime, is an ordinary record to the
     * backend: a rotate of its secret acts on the identifier it stores.
     *
     * @param array<string, int> $restriction
     */
    #[Test]
    #[DataProvider('recordsOutsideTheFrontendRestrictions')]
    public function aRotateOfARecordOutsideTheFrontendRestrictionsIsNotRefused(array $restriction): void
    {
        $actionService = new ActionService();
        $value         = 'own-' . bin2hex(random_bytes(8));
        $uid           = $this->createLiveRecord($actionService, ['api_key' => $value]);
        $id            = $this->fieldOf($uid);
        $this->getConnectionPool()->getConnectionForTable(self::TABLE)->update(self::TABLE, $restriction, ['uid' => $uid]);
        $errorsBefore = $this->errorLogEntries();

        $actionService->modifyRecord(self::TABLE, $uid, ['api_key' => $this->changedValue('rotated', $id, $value)]);

        self::assertSame($errorsBefore, $this->errorLogEntries(), 'The rotate is not refused');
        self::assertSame($id, $this->fieldOf($uid));
        self::assertSame('rotated', $this->get(VaultServiceInterface::class)->retrieve($id));
    }

    /**
     * @param array<string, int> $restriction
     */
    #[Test]
    #[DataProvider('recordsOutsideTheFrontendRestrictions')]
    public function aClearOfARecordOutsideTheFrontendRestrictionsIsNotRefused(array $restriction): void
    {
        $actionService = new ActionService();
        $uid           = $this->createLiveRecord($actionService, ['api_key' => 'own-' . bin2hex(random_bytes(8))]);
        $id            = $this->fieldOf($uid);
        $this->getConnectionPool()->getConnectionForTable(self::TABLE)->update(self::TABLE, $restriction, ['uid' => $uid]);
        $errorsBefore = $this->errorLogEntries();

        $actionService->modifyRecord(self::TABLE, $uid, ['api_key' => $this->clearValue($id)]);

        self::assertSame($errorsBefore, $this->errorLogEntries(), 'The clear is not refused');
        self::assertSame('', $this->fieldOf($uid));
        self::assertFalse($this->get(VaultServiceInterface::class)->exists($id));
    }

    /**
     * A write names an identifier the form carried. Every update of an
     * existing secret, a rotate as well as a clear, acts only on the
     * identifier the record stores: a foreign one changes nothing in the
     * other record and is refused.
     */
    #[Test]
    public function aRotateSubmittingAnotherRecordsIdentifierChangesNothing(): void
    {
        $actionService = new ActionService();
        $foreignValue  = 'foreign-' . bin2hex(random_bytes(8));
        $ownValue      = 'own-' . bin2hex(random_bytes(8));
        $foreignUid    = $this->createLiveRecord($actionService, ['api_key' => $foreignValue]);
        $foreignId     = $this->fieldOf($foreignUid);
        $ownUid        = $this->createLiveRecord($actionService, ['api_key' => $ownValue]);
        $ownId         = $this->fieldOf($ownUid);
        $errorsBefore  = $this->errorLogEntries();

        $actionService->modifyRecord(self::TABLE, $ownUid, ['api_key' => $this->changedValue('hijacked', $foreignId, $foreignValue)]);

        $vault = $this->get(VaultServiceInterface::class);
        self::assertSame($foreignValue, $vault->retrieve($foreignId), "The other record's secret is not rotated");
        self::assertSame($foreignId, $this->fieldOf($foreignUid), 'The other record keeps its identifier');
        self::assertSame($ownId, $this->fieldOf($ownUid), 'The record keeps its own identifier');
        self::assertSame($ownValue, $vault->retrieve($ownId), 'Its own secret is not rotated either');
        self::assertGreaterThan($errorsBefore, $this->errorLogEntries(), 'The refusal is logged as an error');
    }

    /**
     * In a workspace the comparison is made with the record's own version, or
     * with the live row where there is none: a rotate or a clear that names
     * another record's identifier is refused there too.
     */
    #[Test]
    public function aWorkspaceWriteSubmittingAnotherRecordsIdentifierChangesNothing(): void
    {
        $actionService = new ActionService();
        $foreignValue  = 'foreign-' . bin2hex(random_bytes(8));
        $foreignUid    = $this->createLiveRecord($actionService, ['api_key' => $foreignValue]);
        $foreignId     = $this->fieldOf($foreignUid);
        $ownUid        = $this->createLiveRecord($actionService, []);

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $draftValue = 'draft-' . bin2hex(random_bytes(8));
        $actionService->modifyRecord(self::TABLE, $ownUid, ['api_key' => $draftValue]);
        $ownVersion = $this->versionUidOf($ownUid);
        $ownId      = $this->fieldOf($ownVersion);
        self::assertNotSame('', $ownId, 'The version holds a secret of its own');
        self::assertNotSame($foreignId, $ownId);

        $actionService->modifyRecord(self::TABLE, $ownUid, ['api_key' => $this->changedValue('rotated', $ownId, $draftValue)]);
        self::assertSame('rotated', $this->get(VaultServiceInterface::class)->retrieve($ownId), "A rotate of the version's own secret still works");

        $actionService->modifyRecord(self::TABLE, $ownUid, ['api_key' => $this->changedValue('hijacked', $foreignId, $foreignValue)]);
        $actionService->modifyRecord(self::TABLE, $ownUid, ['api_key' => $this->clearValue($foreignId)]);
        $GLOBALS['BE_USER']->setWorkspace(0);

        $vault = $this->get(VaultServiceInterface::class);
        self::assertSame($foreignValue, $vault->retrieve($foreignId), "The other record's secret is neither rotated nor deleted");
        self::assertSame($foreignId, $this->fieldOf($foreignUid), 'The other live record keeps its identifier');
        self::assertSame($ownId, $this->fieldOf($ownVersion), 'The version keeps its own identifier');
        self::assertSame('rotated', $vault->retrieve($ownId), 'Its own secret survives');
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function deletedVersionRowPositions(): iterable
    {
        yield 'deleted row first' => ['deleted-first'];
        yield 'deleted row last' => ['deleted-last'];
        yield 'two rows, not deleted' => ['two-current'];
    }

    /**
     * A soft-deleted version row next to the current one must not win the
     * comparison, whichever has the lower uid, and of several remaining rows
     * the highest uid is the current version.
     */
    #[Test]
    #[DataProvider('deletedVersionRowPositions')]
    public function aSoftDeletedVersionRowDoesNotHideTheCurrentVersionsIdentifier(string $case): void
    {
        $actionService = new ActionService();
        $liveUid       = $this->createLiveRecord($actionService, []);
        $draftValue    = 'draft-' . bin2hex(random_bytes(8));
        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->modifyRecord(self::TABLE, $liveUid, ['api_key' => $draftValue]);
        $GLOBALS['BE_USER']->setWorkspace(0);
        $versionUid = $this->versionUidOf($liveUid);
        $currentId  = $this->fieldOf($versionUid);
        $connection = $this->getConnectionPool()->getConnectionForTable(self::TABLE);
        $row        = $connection->select(['*'], self::TABLE, ['uid' => $versionUid])->fetchAssociative();
        self::assertIsArray($row);
        unset($row['uid']);

        if ($case === 'deleted-first' || $case === 'two-current') {
            // The first version row is deleted (or stale); the current one is a row of its own, with a higher uid.
            if ($case === 'deleted-first') {
                $connection->update(self::TABLE, ['deleted' => 1], ['uid' => $versionUid]);
            }

            $currentId  = '01938a00-0000-7000-8000-' . bin2hex(random_bytes(6));
            $draftValue = 'current-value';
            $this->get(VaultServiceInterface::class)->store($currentId, $draftValue);
            $connection->insert(self::TABLE, ['api_key' => $currentId, 'deleted' => 0] + $row);
        } else {
            // A deleted copy with a higher uid than the current version.
            $connection->insert(self::TABLE, ['api_key' => '01938a00-0000-7000-8000-' . bin2hex(random_bytes(6)), 'deleted' => 1] + $row);
        }

        $errorsBefore = $this->errorLogEntries();

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->modifyRecord(self::TABLE, $liveUid, ['api_key' => $this->changedValue('rotated', $currentId, $draftValue)]);
        $GLOBALS['BE_USER']->setWorkspace(0);

        self::assertSame($errorsBefore, $this->errorLogEntries(), 'The write is not refused');
        self::assertSame('rotated', $this->get(VaultServiceInterface::class)->retrieve($currentId));
    }

    /**
     * Only versions of the cleared record (and its translations) are emptied,
     * even when a version of another record holds the same identifier.
     */
    #[Test]
    public function aClearEmptiesNoVersionOfAnotherRecord(): void
    {
        $actionService      = new ActionService();
        [, $foreignVersion] = $this->createSharingVersion($actionService, 'foreign-' . bin2hex(random_bytes(8)));
        $GLOBALS['BE_USER']->setWorkspace(0);
        $ownUid = $this->createLiveRecord($actionService, ['api_key' => 'own-' . bin2hex(random_bytes(8))]);
        $ownId  = $this->fieldOf($ownUid);
        $this->getConnectionPool()->getConnectionForTable(self::TABLE)->update(self::TABLE, ['api_key' => $ownId], ['uid' => $foreignVersion]);

        $actionService->modifyRecord(self::TABLE, $ownUid, ['api_key' => $this->clearValue($ownId)]);

        self::assertSame('', $this->fieldOf($ownUid), 'The record is cleared');
        self::assertSame($ownId, $this->fieldOf($foreignVersion), 'The version of another record is not emptied');
    }

    /**
     * Publishing an emptied version publishes an empty field: no dangling
     * identifier and not the old key.
     */
    #[Test]
    public function publishingAnEmptiedVersionPublishesAnEmptyField(): void
    {
        $actionService        = new ActionService();
        [$liveUid, , $liveId] = $this->createSharingVersion($actionService, 'live-' . bin2hex(random_bytes(8)));

        $GLOBALS['BE_USER']->setWorkspace(0);
        $actionService->modifyRecord(self::TABLE, $liveUid, ['api_key' => $this->clearValue($liveId)]);
        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->publishRecord(self::TABLE, $liveUid);
        $GLOBALS['BE_USER']->setWorkspace(0);

        self::assertSame('', $this->fieldOf($liveUid), 'The live record stays empty');
        self::assertFalse($this->get(VaultServiceInterface::class)->exists($liveId), 'The old secret does not come back');
    }

    /**
     * Discarding an emptied version has no secret left to delete and no error.
     */
    #[Test]
    public function discardingAnEmptiedVersionLeavesNoOrphanAndNoError(): void
    {
        $actionService        = new ActionService();
        [$liveUid, , $liveId] = $this->createSharingVersion($actionService, 'live-' . bin2hex(random_bytes(8)));

        $GLOBALS['BE_USER']->setWorkspace(0);
        $actionService->modifyRecord(self::TABLE, $liveUid, ['api_key' => $this->clearValue($liveId)]);
        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->clearWorkspaceRecord(self::TABLE, $liveUid);
        $GLOBALS['BE_USER']->setWorkspace(0);

        self::assertFalse($this->get(VaultServiceInterface::class)->exists($liveId), 'No secret is left');
        self::assertSame('', $this->fieldOf($liveUid));
        self::assertSame(0, $this->errorLogEntries(), 'No error is logged');
    }

    /**
     * A DataHandler with `bypassWorkspaceRestrictions` writes the live row
     * even for a user in a workspace (TYPO3 13.4), so a changed secret is
     * rotated as in the live workspace.
     */
    #[Test]
    public function aWriteThatBypassesTheWorkspaceRotatesTheLiveSecret(): void
    {
        if ((new Typo3Version())->getMajorVersion() >= 14) {
            self::markTestSkipped('TYPO3 14 removed DataHandler::$bypassWorkspaceRestrictions');
        }

        $actionService = new ActionService();
        $liveValue     = 'live-' . bin2hex(random_bytes(8));
        $newValue      = 'new-' . bin2hex(random_bytes(8));
        $liveUid       = $this->createLiveRecord($actionService, ['api_key' => $liveValue]);
        $liveId        = $this->fieldOf($liveUid);

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $this->bypassingDataHandler([self::TABLE => [$liveUid => ['api_key' => $this->changedValue($newValue, $liveId, $liveValue)]]])->process_datamap();
        $GLOBALS['BE_USER']->setWorkspace(0);

        self::assertSame($liveId, $this->fieldOf($liveUid), self::LIVE_KEEPS_IDENTIFIER);
        self::assertSame($newValue, $this->get(VaultServiceInterface::class)->retrieve($liveId), 'The live secret is rotated');
        self::assertSame(0, $this->refusals(), 'A live write is not refused');
    }

    /**
     * Publish invariant for a live write on TYPO3 13.4: with
     * `bypassWorkspaceRestrictions` core writes the live translation, which
     * must take the live default record's identifier, never a draft of the
     * default record's workspace version.
     */
    #[Test]
    public function aLiveTranslationWriteThatBypassesTheWorkspaceTakesNoDraft(): void
    {
        if ((new Typo3Version())->getMajorVersion() >= 14) {
            self::markTestSkipped('TYPO3 14 removed DataHandler::$bypassWorkspaceRestrictions');
        }

        $actionService                 = new ActionService();
        [$defaultUid, $translationUid] = $this->createTranslatedRecord($actionService, null);

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->modifyRecord(self::TRANSLATED_TABLE, $defaultUid, ['api_token' => 'draft-' . bin2hex(random_bytes(8))]);
        $this->bypassingDataHandler([self::TRANSLATED_TABLE => [$translationUid => ['title' => 'Live translation', 'api_token' => 'ignored']]])->process_datamap();
        $GLOBALS['BE_USER']->setWorkspace(0);

        self::assertSame('', $this->tokenOf($translationUid), 'The live translation takes no draft identifier');
    }

    /**
     * A field with `allowLanguageSynchronization` gets the default record's
     * submitted value pushed into every translation that follows it (TYPO3
     * 14.3.14, DataMapProcessor::synchronizeFieldValues(), lines 497-515). The
     * identifier it carries is the default record's, not one the translation
     * stores: it is not refused, and the entry is processed as it is on main,
     * so the translation follows the default record.
     */
    #[Test]
    public function aRotateOnTheDefaultRecordIsNotRefusedForASynchronizedTranslation(): void
    {
        $actionService                 = new ActionService();
        $plaintext                     = 'default-' . bin2hex(random_bytes(8));
        [$defaultUid, $translationUid] = $this->createSynchronizedPair($actionService, $plaintext);
        $identifier                    = $this->columnOf(self::SYNCED_TABLE, $defaultUid, 'api_token');
        self::assertNotSame('', $identifier);
        self::assertStringContainsString('parent', $this->columnOf(self::SYNCED_TABLE, $translationUid, 'l10n_state'), 'The translation follows the default record');
        $errorsBefore = $this->errorLogEntries();

        $actionService->modifyRecord(self::SYNCED_TABLE, $defaultUid, ['api_token' => $this->changedValue('rotated', $identifier, $plaintext)]);

        self::assertSame($errorsBefore, $this->errorLogEntries(), 'The pushed value is not refused');
        self::assertSame('rotated', $this->get(VaultServiceInterface::class)->retrieve($identifier), 'The secret is rotated');
        self::assertSame($identifier, $this->columnOf(self::SYNCED_TABLE, $translationUid, 'api_token'), 'The translation holds the default record identifier');
    }

    /**
     * A synchronised translation that holds a draft of its own follows the
     * default record's second change: the pushed identifier is the default
     * record's draft, and the translation's draft is rotated to the pushed
     * value instead of the push being dropped.
     */
    #[Test]
    public function aPushFromTheDefaultRecordRotatesTheDraftOfASynchronizedTranslation(): void
    {
        $actionService                 = new ActionService();
        $vaultService                  = $this->get(VaultServiceInterface::class);
        $plaintext                     = 'default-' . bin2hex(random_bytes(8));
        [$defaultUid, $translationUid] = $this->createSynchronizedPair($actionService, $plaintext);
        $connection                    = $this->getConnectionPool()->getConnectionForTable(self::SYNCED_TABLE);
        $first                         = 'first-' . bin2hex(random_bytes(8));
        $second                        = 'second-' . bin2hex(random_bytes(8));

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->modifyRecord(self::SYNCED_TABLE, $defaultUid, ['api_token' => $this->changedValue($first, $this->columnOf(self::SYNCED_TABLE, $defaultUid, 'api_token'), $plaintext)]);
        $draftId            = $this->columnOf(self::SYNCED_TABLE, $this->versionUidOf($defaultUid, self::SYNCED_TABLE), 'api_token');
        $translationVersion = $this->versionUidOf($translationUid, self::SYNCED_TABLE);
        $translationDraftId = $this->generateUuidV7();
        $vaultService->store($translationDraftId, $first);
        $connection->update(self::SYNCED_TABLE, ['api_token' => $translationDraftId, 'l10n_state' => '{"api_token":"parent"}'], ['uid' => $translationVersion]);
        $this->get(WorkspaceSecretDrafts::class)->record(self::SYNCED_TABLE, $translationUid, 'api_token', self::WORKSPACE, $translationDraftId, $translationVersion, $this->columnOf(self::SYNCED_TABLE, $translationUid, 'api_token'), 1);

        $dataHandler = GeneralUtility::makeInstance(DataHandler::class);
        $dataHandler->start([], []);
        $hook         = $this->get(DataHandlerHook::class);
        $errorsBefore = $this->errorLogEntries();
        $entry        = ['api_token' => $this->changedValue($second, $draftId, $first)];
        $push         = ['api_token' => $this->changedValue($second, $draftId, $first)];
        $hook->processDatamap_preProcessFieldArray($entry, self::SYNCED_TABLE, $defaultUid, $dataHandler);
        $hook->processDatamap_preProcessFieldArray($push, self::SYNCED_TABLE, $translationUid, $dataHandler);
        $hook->processDatamap_afterDatabaseOperations('update', self::SYNCED_TABLE, $translationUid, $push, $dataHandler);
        $GLOBALS['BE_USER']->setWorkspace(0);

        self::assertSame($errorsBefore, $this->errorLogEntries(), 'The push is accepted');
        self::assertSame($second, $vaultService->retrieve($translationDraftId), 'The translation draft holds the pushed value');
    }

    /**
     * A table without `versioningWS` has no t3ver_* columns: the check of the
     * pushed value must not select them, or the push is refused.
     */
    #[Test]
    public function aRotateOnTheDefaultRecordReachesATranslationOfATableWithoutWorkspaceSupport(): void
    {
        $actionService                 = new ActionService();
        $plaintext                     = 'default-' . bin2hex(random_bytes(8));
        [$defaultUid, $translationUid] = $this->createSynchronizedPair($actionService, $plaintext, self::SYNCED_PLAIN_TABLE);
        $identifier                    = $this->columnOf(self::SYNCED_PLAIN_TABLE, $defaultUid, 'api_token');
        self::assertStringContainsString('parent', $this->columnOf(self::SYNCED_PLAIN_TABLE, $translationUid, 'l10n_state'), 'The translation follows the default record');
        $errorsBefore = $this->errorLogEntries();

        $actionService->modifyRecord(self::SYNCED_PLAIN_TABLE, $defaultUid, ['api_token' => $this->changedValue('rotated', $identifier, $plaintext)]);

        self::assertSame($errorsBefore, $this->errorLogEntries(), 'The pushed value is not refused');
        self::assertSame('rotated', $this->get(VaultServiceInterface::class)->retrieve($identifier), 'The secret is rotated');
        self::assertSame($identifier, $this->columnOf(self::SYNCED_PLAIN_TABLE, $translationUid, 'api_token'), 'The translation holds the default record identifier');
    }

    /**
     * Without an entry of the default record in the same run, the default
     * record's identifier submitted for the translation is not a push and is
     * refused, whatever the stored state says. Core strips such a value before
     * the hook runs; the hook is called directly here so the check is tested
     * without relying on that.
     */
    #[Test]
    public function theDefaultRecordsIdentifierSubmittedDirectlyForASynchronizedTranslationIsRefused(): void
    {
        $actionService                 = new ActionService();
        $plaintext                     = 'default-' . bin2hex(random_bytes(8));
        [$defaultUid, $translationUid] = $this->createSynchronizedPair($actionService, $plaintext);
        $identifier                    = $this->columnOf(self::SYNCED_TABLE, $defaultUid, 'api_token');
        $errorsBefore                  = $this->errorLogEntries();
        $dataHandler                   = GeneralUtility::makeInstance(DataHandler::class);
        $dataHandler->start([], []);
        $fieldArray = ['api_token' => $this->changedValue('hijacked', $identifier, $plaintext)];

        $this->get(DataHandlerHook::class)->processDatamap_preProcessFieldArray($fieldArray, self::SYNCED_TABLE, $translationUid, $dataHandler);

        self::assertSame($errorsBefore + 1, $this->errorLogEntries(), 'The direct submission is refused with an error');
        self::assertArrayNotHasKey('api_token', $fieldArray, 'The field is dropped');
    }

    /**
     * A push is the default record's entry reaching the translation unchanged:
     * a request that changes the translation's own language state in the same
     * save is not one.
     */
    #[Test]
    public function aPushThatComesWithAChangeOfTheTranslationsStateIsRefused(): void
    {
        $actionService                 = new ActionService();
        $plaintext                     = 'default-' . bin2hex(random_bytes(8));
        [$defaultUid, $translationUid] = $this->createSynchronizedPair($actionService, $plaintext);
        $identifier                    = $this->columnOf(self::SYNCED_TABLE, $defaultUid, 'api_token');
        $dataHandler                   = GeneralUtility::makeInstance(DataHandler::class);
        $dataHandler->start([], []);
        $hook         = $this->get(DataHandlerHook::class);
        $entry        = ['api_token' => $this->changedValue('rotated', $identifier, $plaintext)];
        $errorsBefore = $this->errorLogEntries();

        $hook->processDatamap_preProcessFieldArray($entry, self::SYNCED_TABLE, $defaultUid, $dataHandler);
        $push = ['api_token' => $this->changedValue('rotated', $identifier, $plaintext)];
        $hook->processDatamap_preProcessFieldArray($push, self::SYNCED_TABLE, $translationUid, $dataHandler);
        self::assertSame($errorsBefore, $this->errorLogEntries(), 'The plain push is accepted');
        self::assertArrayHasKey('api_token', $push);

        $withState = ['api_token' => $this->changedValue('rotated', $identifier, $plaintext), 'l10n_state' => '{"api_token":"custom"}'];
        $hook->processDatamap_preProcessFieldArray($withState, self::SYNCED_TABLE, $translationUid, $dataHandler);
        self::assertSame($errorsBefore + 1, $this->errorLogEntries(), 'A push together with a state change is refused');
        self::assertArrayNotHasKey('api_token', $withState);
    }

    /**
     * Core resubmits the state it stores; the order of its keys is not
     * significant, so the same pairs in another order are still a push.
     */
    #[Test]
    public function aPushWithTheSameStatePairsInAnotherOrderIsStillAPush(): void
    {
        $actionService                 = new ActionService();
        $plaintext                     = 'default-' . bin2hex(random_bytes(8));
        [$defaultUid, $translationUid] = $this->createSynchronizedPair($actionService, $plaintext);
        $identifier                    = $this->columnOf(self::SYNCED_TABLE, $defaultUid, 'api_token');
        $this->getConnectionPool()->getConnectionForTable(self::SYNCED_TABLE)
            ->update(self::SYNCED_TABLE, ['l10n_state' => '{"api_token":"parent","title":"custom"}'], ['uid' => $translationUid]);
        $dataHandler = GeneralUtility::makeInstance(DataHandler::class);
        $dataHandler->start([], []);
        $hook         = $this->get(DataHandlerHook::class);
        $entry        = ['api_token' => $this->changedValue('rotated', $identifier, $plaintext)];
        $errorsBefore = $this->errorLogEntries();

        $hook->processDatamap_preProcessFieldArray($entry, self::SYNCED_TABLE, $defaultUid, $dataHandler);
        $push = ['api_token' => $this->changedValue('rotated', $identifier, $plaintext), 'l10n_state' => '{"title":"custom","api_token":"parent"}'];
        $hook->processDatamap_preProcessFieldArray($push, self::SYNCED_TABLE, $translationUid, $dataHandler);

        self::assertSame($errorsBefore, $this->errorLogEntries(), 'The push is accepted');
        self::assertArrayHasKey('api_token', $push);
    }

    /**
     * In a workspace the state is the one of the translation's own version:
     * the live row is custom, the version follows the default record, whose
     * draft secret is rotated.
     */
    #[Test]
    public function aPushIsAcceptedWhenTheTranslationsVersionFollowsTheDefaultRecord(): void
    {
        $actionService                 = new ActionService();
        [$defaultUid, $translationUid] = $this->createSynchronizedPair($actionService, '');
        $connection                    = $this->getConnectionPool()->getConnectionForTable(self::SYNCED_TABLE);
        $connection->update(self::SYNCED_TABLE, ['l10n_state' => '{"api_token":"custom"}'], ['uid' => $translationUid]);

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $draft = 'draft-' . bin2hex(random_bytes(8));
        $actionService->modifyRecord(self::SYNCED_TABLE, $defaultUid, ['api_token' => $draft]);
        $draftId = $this->columnOf(self::SYNCED_TABLE, $this->versionUidOf($defaultUid, self::SYNCED_TABLE), 'api_token');
        $actionService->modifyRecord(self::SYNCED_TABLE, $translationUid, ['title' => 'Draft translation']);
        $connection->update(self::SYNCED_TABLE, ['l10n_state' => '{"api_token":"parent"}'], ['uid' => $this->versionUidOf($translationUid, self::SYNCED_TABLE)]);

        $dataHandler = GeneralUtility::makeInstance(DataHandler::class);
        $dataHandler->start([], []);
        $hook         = $this->get(DataHandlerHook::class);
        $entry        = ['api_token' => $this->changedValue('rotated', $draftId, $draft)];
        $errorsBefore = $this->errorLogEntries();

        $hook->processDatamap_preProcessFieldArray($entry, self::SYNCED_TABLE, $defaultUid, $dataHandler);
        $push = ['api_token' => $this->changedValue('rotated', $draftId, $draft)];
        $hook->processDatamap_preProcessFieldArray($push, self::SYNCED_TABLE, $translationUid, $dataHandler);
        $GLOBALS['BE_USER']->setWorkspace(0);

        self::assertSame($errorsBefore, $this->errorLogEntries(), 'The push is accepted');
        self::assertArrayHasKey('api_token', $push);
    }

    /**
     * The clear on the default record is pushed to the translation too: the
     * translation no longer holds a secret afterwards, as on main.
     */
    #[Test]
    public function aClearOnTheDefaultRecordIsNotRefusedForASynchronizedTranslation(): void
    {
        $actionService                 = new ActionService();
        [$defaultUid, $translationUid] = $this->createSynchronizedPair($actionService, 'default-' . bin2hex(random_bytes(8)));
        $identifier                    = $this->columnOf(self::SYNCED_TABLE, $defaultUid, 'api_token');
        self::assertNotSame('', $identifier);
        $errorsBefore = $this->errorLogEntries();

        $actionService->modifyRecord(self::SYNCED_TABLE, $defaultUid, ['api_token' => $this->clearValue($identifier)]);

        self::assertSame($errorsBefore, $this->errorLogEntries(), 'The pushed clear is not refused');
        self::assertSame('', $this->columnOf(self::SYNCED_TABLE, $defaultUid, 'api_token'), 'The default record holds no secret');
        self::assertSame('', $this->columnOf(self::SYNCED_TABLE, $translationUid, 'api_token'), 'The translation holds no secret either');
        self::assertNull($this->get(VaultServiceInterface::class)->retrieve($identifier), 'The secret is deleted');
    }

    /**
     * @param array<string, mixed> $values
     */
    private function createLiveRecord(ActionService $actionService, array $values): int
    {
        $created     = $actionService->createNewRecord(self::TABLE, 1, ['title' => 'Live record'] + $values);
        $createdUids = $created[self::TABLE] ?? null;
        self::assertIsArray($createdUids);
        $liveUid = $createdUids[0] ?? null;
        self::assertIsInt($liveUid);

        return $liveUid;
    }

    /**
     * @return array{int, int} default uid, translation uid
     */
    private function createSynchronizedPair(ActionService $actionService, string $plaintext, string $table = self::SYNCED_TABLE): array
    {
        $created     = $actionService->createNewRecord($table, 1, ['title' => 'Default record', 'api_token' => $plaintext]);
        $createdUids = $created[$table] ?? null;
        self::assertIsArray($createdUids);
        $defaultUid = $createdUids[0] ?? null;
        self::assertIsInt($defaultUid);
        $localized     = $actionService->localizeRecord($table, $defaultUid, 1);
        $localizedUids = $localized[$table] ?? null;
        self::assertIsArray($localizedUids);
        $translationUid = $localizedUids[$defaultUid] ?? null;
        self::assertIsInt($translationUid);

        return [$defaultUid, $translationUid];
    }

    /**
     * A live default record, with a secret when $plaintext is given, and its
     * translation, which shares the `l10n_mode = exclude` field.
     *
     * @return array{int, int} default uid, translation uid
     */
    private function createTranslatedRecord(ActionService $actionService, ?string $plaintext): array
    {
        $values = ['title' => 'Default record'];
        if ($plaintext !== null) {
            $values['api_token'] = $plaintext;
        }

        $created     = $actionService->createNewRecord(self::TRANSLATED_TABLE, 1, $values);
        $createdUids = $created[self::TRANSLATED_TABLE] ?? null;
        self::assertIsArray($createdUids);
        $defaultUid = $createdUids[0] ?? null;
        self::assertIsInt($defaultUid);

        $localized     = $actionService->localizeRecord(self::TRANSLATED_TABLE, $defaultUid, 1);
        $localizedUids = $localized[self::TRANSLATED_TABLE] ?? null;
        self::assertIsArray($localizedUids);
        $translationUid = $localizedUids[$defaultUid] ?? null;
        self::assertIsInt($translationUid);

        return [$defaultUid, $translationUid];
    }

    /**
     * A live record with a secret, and a workspace version created by editing
     * its title, so the version holds the live identifier. Leaves the backend
     * user in the workspace.
     *
     * @return array{int, int, string} live uid, version uid, live identifier
     */
    private function createSharingVersion(ActionService $actionService, string $liveValue): array
    {
        $liveUid = $this->createLiveRecord($actionService, ['api_key' => $liveValue]);
        $liveId  = $this->fieldOf($liveUid);

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->modifyRecord(self::TABLE, $liveUid, ['title' => self::WORKSPACE_TITLE]);
        $versionUid = $this->versionUidOf($liveUid);
        self::assertSame($liveId, $this->fieldOf($versionUid), 'The version shares the live identifier');

        return [$liveUid, $versionUid, $liveId];
    }

    /**
     * @param array<string, array<int, array<string, mixed>>> $data
     */
    private function bypassingDataHandler(array $data): DataHandler
    {
        // Only TYPO3 13.4 declares the property (the callers are skipped on 14).
        $bypass      = 'bypassWorkspaceRestrictions';
        $dataHandler = GeneralUtility::makeInstance(DataHandler::class);
        (new ReflectionProperty($dataHandler, $bypass))->setValue($dataHandler, true);
        $dataHandler->start($data, []);

        return $dataHandler;
    }

    /**
     * The value the vault form element submits when an editor replaces a
     * stored secret: the new plaintext, the stored identifier and the
     * checksum of the stored plaintext.
     *
     * @return array{value: string, _vault_identifier: string, _vault_checksum: string}
     */
    private function changedValue(string $newValue, string $identifier, string $storedValue): array
    {
        return [
            'value'             => $newValue,
            '_vault_identifier' => $identifier,
            '_vault_checksum'   => $this->get(EncryptionServiceInterface::class)->calculateChecksum($storedValue),
        ];
    }

    /**
     * @return array{value: string, _vault_identifier: string, _vault_checksum: string}
     */
    private function clearValue(string $identifier): array
    {
        return ['value' => '', '_vault_identifier' => $identifier, '_vault_checksum' => ''];
    }

    /**
     * A version of the live record in $workspace, created by editing its
     * title. Leaves the backend user in the live workspace.
     */
    private function createVersionIn(ActionService $actionService, int $liveUid, int $workspace): int
    {
        $connection = $this->getConnectionPool()->getConnectionForTable('sys_workspace');
        if ($connection->count('uid', 'sys_workspace', ['uid' => $workspace]) === 0) {
            $connection->insert('sys_workspace', ['uid' => $workspace, 'pid' => 0, 'title' => 'Second workspace']);
        }

        $GLOBALS['BE_USER']->setWorkspace($workspace);
        $actionService->modifyRecord(self::TABLE, $liveUid, ['title' => 'Record in workspace ' . $workspace]);
        $GLOBALS['BE_USER']->setWorkspace(0);

        return $this->versionUidOf($liveUid, self::TABLE, $workspace);
    }

    /**
     * The flash messages queued so far.
     *
     * @return list<string>
     */
    private function flashMessages(): array
    {
        $messages = [];
        foreach ($this->get(FlashMessageService::class)->getMessageQueueByIdentifier()->getAllMessages() as $message) {
            $messages[] = $message->getTitle() . ' ' . $message->getMessage();
        }

        return $messages;
    }

    /**
     * Error entries of the DataHandler in sys_log.
     */
    private function errorLogEntries(): int
    {
        $queryBuilder = $this->getConnectionPool()->getQueryBuilderForTable('sys_log');

        return (int) $queryBuilder
            ->count('uid')
            ->from('sys_log')
            ->where($queryBuilder->expr()->gt('error', $queryBuilder->createNamedParameter(0, Connection::PARAM_INT)))
            ->executeQuery()
            ->fetchOne();
    }

    private function versionUidOf(int $liveUid, string $table = self::TABLE, int $workspace = self::WORKSPACE): int
    {
        $queryBuilder = $this->getConnectionPool()->getQueryBuilderForTable($table);
        $queryBuilder->getRestrictions()->removeAll();

        $uid = $queryBuilder
            ->select('uid')
            ->from($table)
            ->where(
                $queryBuilder->expr()->eq('t3ver_oid', $queryBuilder->createNamedParameter($liveUid, Connection::PARAM_INT)),
                $queryBuilder->expr()->eq('t3ver_wsid', $queryBuilder->createNamedParameter($workspace, Connection::PARAM_INT)),
            )
            ->executeQuery()
            ->fetchOne();
        self::assertNotFalse($uid, 'The workspace save must have created a version');

        return (int) $uid;
    }

    /**
     * What the workspace recorded for the api_key of the live record: the
     * draft's identifier, '' for a clear, null for nothing.
     */
    private function recordedFor(int $liveUid): ?string
    {
        return $this->get(WorkspaceSecretDrafts::class)->recorded(self::TABLE, $liveUid, 'api_key', self::WORKSPACE);
    }

    private function auditCount(string $identifier, string $action): int
    {
        return $this->getConnectionPool()->getConnectionForTable('tx_nrvault_audit_log')->count('*', 'tx_nrvault_audit_log', ['secret_identifier' => $identifier, 'action' => $action]);
    }

    private function recordCount(int $liveUid): int
    {
        return $this->getConnectionPool()->getConnectionForTable(WorkspaceSecretDrafts::TABLE)->count('uid', WorkspaceSecretDrafts::TABLE, ['tablename' => self::TABLE, 'record_uid' => $liveUid]);
    }

    private function fieldOf(int $uid): string
    {
        return $this->columnOf(self::TABLE, $uid, 'api_key');
    }

    private function titleOf(int $uid): string
    {
        return $this->columnOf(self::TABLE, $uid, 'title');
    }

    private function tokenOf(int $uid): string
    {
        return $this->columnOf(self::TRANSLATED_TABLE, $uid, 'api_token');
    }

    private function columnOf(string $table, int $uid, string $column): string
    {
        $queryBuilder = $this->getConnectionPool()->getQueryBuilderForTable($table);
        $queryBuilder->getRestrictions()->removeAll();

        $value = $queryBuilder
            ->select($column)
            ->from($table)
            ->where($queryBuilder->expr()->eq('uid', $queryBuilder->createNamedParameter($uid, Connection::PARAM_INT)))
            ->executeQuery()
            ->fetchOne();
        self::assertIsString($value);

        return $value;
    }

    /**
     * Error entries telling the editor that an existing secret can only be
     * changed in the live workspace.
     */
    private function refusals(): int
    {
        $queryBuilder = $this->getConnectionPool()->getQueryBuilderForTable('sys_log');

        return (int) $queryBuilder
            ->count('uid')
            ->from('sys_log')
            ->where(
                $queryBuilder->expr()->gt('error', $queryBuilder->createNamedParameter(0, Connection::PARAM_INT)),
                $queryBuilder->expr()->like('details', $queryBuilder->createNamedParameter('%only be changed in the live workspace%')),
            )
            ->executeQuery()
            ->fetchOne();
    }

    /**
     * A site with a second language, which `localize` needs to resolve the
     * target language.
     */
    private function writeSiteConfiguration(): void
    {
        $path = $this->instancePath . '/typo3conf/sites/testsite';
        GeneralUtility::mkdir_deep($path);
        file_put_contents($path . '/config.yaml', <<<'YAML'
            rootPageId: 1
            base: /
            languages:
              - title: English
                enabled: true
                languageId: 0
                base: /
                locale: en_US.UTF-8
                flag: us
              - title: German
                enabled: true
                languageId: 1
                base: /de/
                locale: de_DE.UTF-8
                flag: de
            YAML);
    }
}
