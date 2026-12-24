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
use Netresearch\NrVault\Event\SecretCreatedEvent;
use Netresearch\NrVault\Event\SecretDeletedEvent;
use Netresearch\NrVault\Event\SecretRotatedEvent;
use Netresearch\NrVault\Hook\DataHandlerHook;
use Netresearch\NrVault\Hook\FlexFormVaultHook;
use Netresearch\NrVault\Hook\PendingSecretPersister;
use Netresearch\NrVault\Hook\SecretTcaHook;
use Netresearch\NrVault\Hook\VaultFailureReporter;
use Netresearch\NrVault\Hook\WorkspaceDiscardCleanup;
use Netresearch\NrVault\Hook\WorkspaceSecretDrafts;
use Netresearch\NrVault\Service\VaultServiceInterface;
use Netresearch\NrVault\Tests\Functional\AbstractVaultFunctionalTestCase;
use Netresearch\NrVault\Tests\Functional\Fixtures\CallbackDataHandlerHook;
use Netresearch\NrVault\Tests\Functional\Fixtures\EventListenerTrait;
use Netresearch\NrVault\Tests\Functional\Fixtures\TransactionProbe\TransactionProbeSink;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use TYPO3\CMS\Core\Database\Connection;
use TYPO3\TestingFramework\Core\Functional\Framework\DataHandling\ActionService;
use UnexpectedValueException;

/**
 * What a save or a publish leaves behind when one of its steps fails: a step
 * before the vault committed undoes the change, a listener that throws after
 * the commit does not (#680, #681).
 */
#[CoversClass(DataHandlerHook::class)]
#[CoversClass(FlexFormVaultHook::class)]
#[CoversClass(PendingSecretPersister::class)]
#[CoversClass(SecretTcaHook::class)]
#[CoversClass(VaultFailureReporter::class)]
#[CoversClass(WorkspaceDiscardCleanup::class)]
#[CoversClass(WorkspaceSecretDrafts::class)]
final class WorkspaceDraftFailureTest extends AbstractVaultFunctionalTestCase
{
    use EventListenerTrait;

    private const TABLE = 'tx_nrvaulttest_versioned';

    private const FLEX_TABLE = 'tx_nrvaulttest_versionedflex';

    private const SECRET_TABLE = 'tx_nrvault_secret';

    private const AUDIT_TABLE = 'tx_nrvault_audit_log';

    private const WORKSPACE = 1;

    private const OTHER_WORKSPACE = 2;

    private const LISTENER_MESSAGE = 'Internal detail of a listener';

    /** @var list<string> */
    protected array $testExtensionsToLoad = [
        'netresearch/nr-vault',
        __DIR__ . '/../Fixtures/Extensions/nr_vault_test',
        __DIR__ . '/../Fixtures/Extensions/vault_transaction_probe_sink',
    ];

    /** @var list<string> */
    protected array $coreExtensionsToLoad = ['backend', 'frontend', 'scheduler', 'workspaces'];

    /** @var array<string, mixed> */
    protected array $configurationToUseInTestInstance = [
        'SC_OPTIONS' => [
            't3lib/class.t3lib_tcemain.php' => [
                'processDatamapClass' => ['nr_vault_test_callback' => CallbackDataHandlerHook::class],
            ],
        ],
    ];

    protected ?string $backendUserFixture = __DIR__ . '/../Hook/Fixtures/be_users.csv';

    private ActionService $actionService;

    private VaultServiceInterface $vaultService;

    protected function setUp(): void
    {
        parent::setUp();

        $this->importCSVDataSet(__DIR__ . '/../Hook/Fixtures/pages.csv');
        $this->importCSVDataSet(__DIR__ . '/Fixtures/sys_workspace.csv');
        $this->actionService = new ActionService();
        $this->vaultService  = $this->get(VaultServiceInterface::class);
    }

    protected function tearDown(): void
    {
        CallbackDataHandlerHook::$beforeWrite = null;
        TransactionProbeSink::$observations   = [];
        TransactionProbeSink::$fails          = false;

        try {
            self::assertTrue($this->get(AuditLogServiceInterface::class)->verifyHashChain()->isValid(), 'The audit chain must verify after the scenario');
        } finally {
            parent::tearDown();
        }
    }

    /**
     * #680: the workspace cleared the field, then a new value is entered whose
     * access cannot be copied. The clear is still what the version publishes.
     */
    #[Test]
    public function aFailedAccessCopyOfANewDraftKeepsTheEarlierClear(): void
    {
        [$liveUid, $versionUid, $liveId] = $this->createSharingVersion('live-value');
        $this->actionService->modifyRecord(self::TABLE, $versionUid, ['api_key' => $this->cleared($liveId)]);
        self::assertSame('', $this->recordedFor($liveUid));
        $draftId = '';
        $this->listen(SecretCreatedEvent::class, function (object $event) use ($liveId, &$draftId): void {
            self::assertInstanceOf(SecretCreatedEvent::class, $event);
            $draftId = $event->getIdentifier();
            $this->hideFromTheVault($liveId, true);
        });

        $this->actionService->modifyRecord(self::TABLE, $versionUid, ['api_key' => 'new-value']);
        $this->hideFromTheVault($liveId, false);

        self::assertNotSame('', $draftId, 'The draft was stored');
        self::assertFalse($this->vaultService->exists($draftId), 'and is deleted again');
        self::assertSame('', $this->fieldOf($versionUid));
        self::assertSame('', $this->recordedFor($liveUid), 'The clear is still recorded');

        $this->actionService->publishRecord(self::TABLE, $liveUid);
        $GLOBALS['BE_USER']->setWorkspace(0);

        self::assertSame('', $this->fieldOf($liveUid), 'and is published');
        self::assertFalse($this->vaultService->exists($liveId));
    }

    /**
     * #680, #681 (2): the version's own secret is rotated and takes the access
     * of the live secret in one step.
     */
    #[Test]
    public function aFailedAccessCopyOfAReusedDraftKeepsItsValue(): void
    {
        [$liveUid, $versionUid, $liveId]      = $this->createSharingVersion('live-value');
        $ownId                                = $this->giveOwnSecret($liveUid, $versionUid, 'own-value');
        CallbackDataHandlerHook::$beforeWrite = fn () => $this->hideFromTheVault($liveId, true);

        $this->actionService->modifyRecord(self::TABLE, $versionUid, ['title' => 'Changed', 'api_key' => $this->changed('new-value', $ownId, 'own-value')]);
        $this->hideFromTheVault($liveId, false);

        self::assertSame($ownId, $this->fieldOf($versionUid));
        self::assertSame('own-value', $this->vaultService->retrieve($ownId), 'The value the editor is told was not saved is not in the vault');
        self::assertNull($this->recordedFor($liveUid), 'Nothing is recorded');
        self::assertSame(1, $this->logEntriesLike('%Vault error for field "api_key"%'));
    }

    /**
     * Value and access change together: the audit log has both entries, and the
     * earlier value never had the access of the live secret.
     */
    #[Test]
    public function aReusedDraftTakesTheAccessOfTheLiveSecretWithItsNewValue(): void
    {
        [$liveUid, $versionUid, $liveId] = $this->createSharingVersion('live-value');
        $ownId                           = $this->giveOwnSecret($liveUid, $versionUid, 'own-value');
        $repository                      = $this->get(SecretRepositoryInterface::class);
        $repository->save($this->secret($liveId)->withAccess(5, [3], [4], true));
        $ownerAtRotation = null;
        $this->listen(SecretRotatedEvent::class, function () use ($ownId, &$ownerAtRotation): void {
            $ownerAtRotation = $this->secret($ownId)->getOwnerUid();
        });

        $this->actionService->modifyRecord(self::TABLE, $versionUid, ['api_key' => $this->changed('new-value', $ownId, 'own-value')]);

        $draft = $this->secret($ownId);
        self::assertSame([5, [3], [4], true], [$draft->getOwnerUid(), $draft->getAllowedGroups(), $draft->getWriteGroups(), $draft->isFrontendAccessible()]);
        self::assertSame(5, $ownerAtRotation, 'The access is committed with the value, before any listener runs');
        self::assertSame('new-value', $this->vaultService->retrieve($ownId));
        self::assertSame($ownId, $this->recordedFor($liveUid));
        $connection = $this->getConnectionPool()->getConnectionForTable(self::AUDIT_TABLE);
        self::assertSame(1, $connection->count('*', self::AUDIT_TABLE, ['secret_identifier' => $ownId, 'action' => 'rotate']));
        self::assertSame(1, $connection->count('*', self::AUDIT_TABLE, ['secret_identifier' => $ownId, 'action' => 'metadata_update']));
    }

    /**
     * The audit sinks hear of both entries, after the commit, whatever a
     * listener or a sink does in between.
     */
    #[Test]
    #[DataProvider('failuresAfterTheCommit')]
    public function theAuditSinksHearOfTheAccessChangeOfAReusedDraft(bool $listenerFails, bool $sinkFails, int $warnings): void
    {
        [$liveUid, $versionUid] = $this->createSharingVersion('live-value');
        $ownId                  = $this->giveOwnSecret($liveUid, $versionUid, 'own-value');
        if ($listenerFails) {
            $this->failOn(SecretRotatedEvent::class);
        }

        TransactionProbeSink::$observations = [];
        TransactionProbeSink::$fails        = $sinkFails;

        $this->actionService->modifyRecord(self::TABLE, $versionUid, ['api_key' => $this->changed('new-value', $ownId, 'own-value')]);

        $changes = array_values(array_filter(
            TransactionProbeSink::$observations,
            static fn (array $observation): bool => in_array($observation['action'], ['rotate', 'metadata_update'], true),
        ));
        self::assertSame([
            ['action' => 'rotate', 'transactionActive' => false],
            ['action' => 'metadata_update', 'transactionActive' => false],
        ], $changes);
        self::assertSame('new-value', $this->vaultService->retrieve($ownId));
        self::assertSame($ownId, $this->recordedFor($liveUid));
        self::assertSame($warnings, $this->logEntriesLike('%was saved, but%under reference%'));
    }

    /**
     * @return iterable<string, array{bool, bool, int}>
     */
    public static function failuresAfterTheCommit(): iterable
    {
        yield 'a listener throws' => [true, false, 1];
        yield 'the sink throws' => [false, true, 0];
        yield 'both throw' => [true, true, 1];
    }

    /**
     * #681 (1): the staged draft stays until the clear is recorded.
     */
    #[Test]
    public function aClearThatCannotBeRecordedKeepsTheDraft(): void
    {
        [$liveUid, $versionUid, , $draftId]   = $this->createStagedDraft();
        CallbackDataHandlerHook::$beforeWrite = fn () => $this->rename(WorkspaceSecretDrafts::TABLE, 'draft_away');

        try {
            $this->actionService->modifyRecord(self::TABLE, $versionUid, ['api_key' => $this->cleared($draftId)]);
        } finally {
            $this->rename('draft_away', WorkspaceSecretDrafts::TABLE);
        }

        self::assertSame($draftId, $this->fieldOf($versionUid), 'The version holds the draft again');
        self::assertSame('draft-value', $this->vaultService->retrieve($draftId));
        self::assertSame($draftId, $this->recordedFor($liveUid));

        $this->publishAndExpectLiveValue($liveUid, 'draft-value');
    }

    /**
     * The draft of a recorded clear cannot be deleted: the clear is undone,
     * and what was recorded before is recorded again.
     */
    #[Test]
    public function aClearWhoseDraftCannotBeDeletedIsUndone(): void
    {
        [$liveUid, $versionUid, , $draftId]   = $this->createStagedDraft();
        CallbackDataHandlerHook::$beforeWrite = fn () => $this->rename(self::AUDIT_TABLE, 'audit_away');

        try {
            $this->actionService->modifyRecord(self::TABLE, $versionUid, ['api_key' => $this->cleared($draftId)]);
        } finally {
            $this->rename('audit_away', self::AUDIT_TABLE);
        }

        self::assertSame($draftId, $this->fieldOf($versionUid));
        self::assertSame('draft-value', $this->vaultService->retrieve($draftId));
        self::assertSame($draftId, $this->recordedFor($liveUid));

        $this->publishAndExpectLiveValue($liveUid, 'draft-value');
    }

    /**
     * #681 (5): the live secret has the new value although a listener threw.
     */
    #[Test]
    public function aPublishedChangeWhoseListenerThrowsIsReportedAsApplied(): void
    {
        [$liveUid, , , $draftId] = $this->createStagedDraft();
        $this->failOn(SecretRotatedEvent::class);

        $this->publishAndExpectLiveValue($liveUid, 'draft-value');

        self::assertFalse($this->vaultService->exists($draftId), 'The draft is deleted');
        self::assertSame(0, $this->logEntriesLike('%has to be entered again%'));
        self::assertSame(1, $this->logEntriesLike('%was saved, but%'));
    }

    /**
     * #681 (4): the secret is gone although a listener threw, so no version
     * may go on naming it.
     */
    #[Test]
    public function aPublishedClearWhoseListenerThrowsEmptiesTheOtherVersions(): void
    {
        [$liveUid, $versionUid, $liveId] = $this->createSharingVersion('live-value');
        $otherUid                        = $this->createVersionIn($liveUid, self::OTHER_WORKSPACE);
        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $this->actionService->modifyRecord(self::TABLE, $versionUid, ['api_key' => $this->cleared($liveId)]);
        $this->failOn(SecretDeletedEvent::class);

        $this->actionService->publishRecord(self::TABLE, $liveUid);
        $GLOBALS['BE_USER']->setWorkspace(0);

        self::assertFalse($this->vaultService->exists($liveId));
        self::assertSame('', $this->fieldOf($otherUid), 'The other version is emptied');
        self::assertSame(1, $this->logEntriesLike('%was saved, but%'));
    }

    #[Test]
    public function aLiveClearWhoseListenerThrowsLeavesNoRowNamingTheSecret(): void
    {
        [$liveUid, $versionUid, $liveId] = $this->createSharingVersion('live-value');
        $GLOBALS['BE_USER']->setWorkspace(0);
        $this->failOn(SecretDeletedEvent::class);

        $this->actionService->modifyRecord(self::TABLE, $liveUid, ['api_key' => $this->cleared($liveId)]);

        self::assertFalse($this->vaultService->exists($liveId));
        self::assertSame('', $this->fieldOf($liveUid));
        self::assertSame('', $this->fieldOf($versionUid));
    }

    #[Test]
    public function aNewSecretWhoseListenerThrowsStaysInItsField(): void
    {
        $this->failOn(SecretCreatedEvent::class);

        $uid        = $this->createRecord(self::TABLE, ['api_key' => 'new-value']);
        $identifier = $this->fieldOf($uid);

        self::assertNotSame('', $identifier);
        self::assertSame('new-value', $this->vaultService->retrieve($identifier));
        self::assertSame(1, $this->logEntriesLike('%was saved, but%'));
    }

    #[Test]
    public function aCopyWhoseListenerThrowsKeepsItsOwnSecret(): void
    {
        $uid = $this->createRecord(self::TABLE, ['api_key' => 'source-value']);
        $this->failOn(SecretCreatedEvent::class);

        $copied = $this->actionService->copyRecord(self::TABLE, $uid, 1);
        $copies = $copied[self::TABLE] ?? null;
        self::assertIsArray($copies);
        $copyUid = $copies[$uid] ?? null;
        self::assertIsInt($copyUid);

        $copyId = $this->fieldOf($copyUid);
        self::assertNotSame('', $copyId);
        self::assertNotSame($this->fieldOf($uid), $copyId);
        self::assertSame('source-value', $this->vaultService->retrieve($copyId));
    }

    #[Test]
    public function aNewFlexFormSecretWhoseListenerThrowsIsReportedAsSaved(): void
    {
        $this->failOn(SecretCreatedEvent::class);

        $this->createRecord(self::FLEX_TABLE, ['settings' => ['data' => ['sDEF' => ['lDEF' => ['apiKey' => ['vDEF' => ['value' => 'flex-value']]]]]]]);

        self::assertCount(1, $this->vaultService->list());
        self::assertSame(0, $this->logEntriesLike('%Vault error%'));
        self::assertSame(1, $this->logEntriesLike('%was saved, but%'));
    }

    /**
     * A copy that cannot be written deletes the secrets it created. A listener
     * that throws on that delete is told apart from a delete that failed.
     */
    #[Test]
    public function aFailedFlexFormCopyReportsAListenerFailureOfItsCleanup(): void
    {
        $uid = $this->createRecord(self::FLEX_TABLE, ['settings' => ['data' => ['sDEF' => ['lDEF' => ['apiKey' => ['vDEF' => ['value' => 'flex-value']]]]]]]);
        $this->listen(SecretCreatedEvent::class, function (): void {
            $this->rename(self::FLEX_TABLE, 'flex_away');
        });
        $this->listen(SecretDeletedEvent::class, function (): never {
            $this->rename('flex_away', self::FLEX_TABLE);

            throw new UnexpectedValueException(self::LISTENER_MESSAGE, 1798052492);
        });

        $this->actionService->copyRecord(self::FLEX_TABLE, $uid, 1);

        self::assertCount(1, $this->vaultService->list(), 'Only the secret of the source is left');
        self::assertSame(1, $this->logEntriesLike('%was saved, but%under reference%'));
    }

    /**
     * The form of the secret itself: the row and its value are kept.
     */
    #[Test]
    public function aSecretRecordWhoseListenerThrowsIsNotTakenBack(): void
    {
        $this->failOn(SecretCreatedEvent::class);

        $this->actionService->createNewRecord(self::SECRET_TABLE, 0, ['identifier' => 'form_secret', 'secret_input' => 'form-value']);

        self::assertSame('form-value', $this->vaultService->retrieve('form_secret'));
        self::assertSame(1, $this->logEntriesLike('%was saved, but%under reference%'));
        self::assertSame(0, $this->logEntriesLike('%' . self::LISTENER_MESSAGE . '%'), 'The editor does not see what the listener said');
    }

    #[Test]
    public function aDeletedSecretRecordWhoseListenerThrowsIsNotReportedAsKept(): void
    {
        $this->vaultService->store('form_secret', 'form-value');
        $uid = $this->secret('form_secret')->getUid();
        self::assertIsInt($uid);
        $this->failOn(SecretDeletedEvent::class);

        $this->actionService->deleteRecord(self::SECRET_TABLE, $uid);

        self::assertFalse($this->vaultService->exists('form_secret'));
        self::assertSame(0, $this->logEntriesLike('%the record was preserved%'));
        self::assertSame(1, $this->logEntriesLike('%was saved, but%under reference%'));
        self::assertSame(0, $this->logEntriesLike('%' . self::LISTENER_MESSAGE . '%'));
    }

    private function publishAndExpectLiveValue(int $liveUid, string $value): void
    {
        $this->actionService->publishRecord(self::TABLE, $liveUid);
        $GLOBALS['BE_USER']->setWorkspace(0);

        self::assertSame($value, $this->vaultService->retrieve($this->fieldOf($liveUid)));
    }

    /**
     * @param class-string $event
     */
    private function failOn(string $event): void
    {
        $this->listen($event, static function (): never {
            throw new UnexpectedValueException(self::LISTENER_MESSAGE, 1798052490);
        });
    }

    /**
     * A soft-deleted secret is one the vault does not find.
     */
    private function hideFromTheVault(string $identifier, bool $hide): void
    {
        $this->getConnectionPool()->getConnectionForTable(self::SECRET_TABLE)->update(self::SECRET_TABLE, ['deleted' => $hide ? 1 : 0], ['identifier' => $identifier]);
    }

    private function rename(string $from, string $to): void
    {
        $this->getConnectionPool()->getConnectionForTable(self::AUDIT_TABLE)->executeStatement('ALTER TABLE ' . $from . ' RENAME TO ' . $to);
    }

    /**
     * @return array{int, int, string} live uid, version uid, live identifier
     */
    private function createSharingVersion(string $liveValue): array
    {
        $liveUid = $this->createRecord(self::TABLE, ['api_key' => $liveValue]);
        $liveId  = $this->fieldOf($liveUid);
        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $this->actionService->modifyRecord(self::TABLE, $liveUid, ['title' => 'Workspace record']);

        return [$liveUid, $this->versionOf($liveUid, self::WORKSPACE), $liveId];
    }

    /**
     * @return array{int, int, string, string} live uid, version uid, live identifier, draft identifier
     */
    private function createStagedDraft(): array
    {
        [$liveUid, $versionUid, $liveId] = $this->createSharingVersion('live-value');
        $this->actionService->modifyRecord(self::TABLE, $versionUid, ['api_key' => $this->changed('draft-value', $liveId, 'live-value')]);

        return [$liveUid, $versionUid, $liveId, $this->fieldOf($versionUid)];
    }

    private function createVersionIn(int $liveUid, int $workspace): int
    {
        $this->getConnectionPool()->getConnectionForTable('sys_workspace')->insert('sys_workspace', ['uid' => $workspace, 'pid' => 0, 'title' => 'Second workspace']);
        $GLOBALS['BE_USER']->setWorkspace($workspace);
        $this->actionService->modifyRecord(self::TABLE, $liveUid, ['title' => 'Other version']);

        return $this->versionOf($liveUid, $workspace);
    }

    /**
     * The version holds a secret of its own that is no recorded draft.
     */
    private function giveOwnSecret(int $liveUid, int $versionUid, string $value): string
    {
        $ownId = $this->generateUuidV7();
        $this->vaultService->store($ownId, $value, ['metadata' => SecretRecordLink::forField(SecretRecordLink::SOURCE_RECORD_COPY, self::TABLE, 'api_key', $liveUid)]);
        $this->getConnectionPool()->getConnectionForTable(self::TABLE)->update(self::TABLE, ['api_key' => $ownId], ['uid' => $versionUid]);

        return $ownId;
    }

    /**
     * @param array<string, mixed> $values
     */
    private function createRecord(string $table, array $values): int
    {
        $created = $this->actionService->createNewRecord($table, 1, ['title' => 'Record'] + $values);
        $uids    = $created[$table] ?? null;
        self::assertIsArray($uids);
        $uid = $uids[0] ?? null;
        self::assertIsInt($uid);

        return $uid;
    }

    /**
     * @return array{value: string, _vault_identifier: string, _vault_checksum: string}
     */
    private function changed(string $value, string $identifier, string $storedValue): array
    {
        return ['value' => $value, '_vault_identifier' => $identifier, '_vault_checksum' => $this->get(EncryptionServiceInterface::class)->calculateChecksum($storedValue)];
    }

    /**
     * @return array{value: string, _vault_identifier: string, _vault_checksum: string}
     */
    private function cleared(string $identifier): array
    {
        return ['value' => '', '_vault_identifier' => $identifier, '_vault_checksum' => ''];
    }

    private function secret(string $identifier): Secret
    {
        $secret = $this->get(SecretRepositoryInterface::class)->findByIdentifierIncludingDisabled($identifier);
        self::assertInstanceOf(Secret::class, $secret);

        return $secret;
    }

    private function recordedFor(int $liveUid): ?string
    {
        return $this->get(WorkspaceSecretDrafts::class)->recorded(self::TABLE, $liveUid, 'api_key', self::WORKSPACE);
    }

    private function fieldOf(int $uid): string
    {
        $value = $this->firstValue('api_key', ['uid' => $uid]);
        self::assertIsString($value);

        return $value;
    }

    private function versionOf(int $liveUid, int $workspace): int
    {
        $uid = $this->firstValue('uid', ['t3ver_oid' => $liveUid, 't3ver_wsid' => $workspace]);
        self::assertIsNumeric($uid);

        return (int) $uid;
    }

    /**
     * @param array<string, int> $conditions
     */
    private function firstValue(string $column, array $conditions): mixed
    {
        $queryBuilder = $this->getConnectionPool()->getQueryBuilderForTable(self::TABLE);
        $queryBuilder->getRestrictions()->removeAll();
        $queryBuilder->select($column)->from(self::TABLE);
        foreach ($conditions as $name => $value) {
            $queryBuilder->andWhere($queryBuilder->expr()->eq($name, $queryBuilder->createNamedParameter($value, Connection::PARAM_INT)));
        }

        return $queryBuilder->executeQuery()->fetchOne();
    }

    private function logEntriesLike(string $pattern): int
    {
        $queryBuilder = $this->getConnectionPool()->getQueryBuilderForTable('sys_log');

        return (int) $queryBuilder
            ->count('uid')
            ->from('sys_log')
            ->where(
                $queryBuilder->expr()->gt('error', $queryBuilder->createNamedParameter(0, Connection::PARAM_INT)),
                $queryBuilder->expr()->like('details', $queryBuilder->createNamedParameter($pattern)),
            )
            ->executeQuery()
            ->fetchOne();
    }
}
