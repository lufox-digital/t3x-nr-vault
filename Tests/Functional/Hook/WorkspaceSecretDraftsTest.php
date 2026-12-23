<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Functional\Hook;

use Netresearch\NrVault\Audit\AuditLogServiceInterface;
use Netresearch\NrVault\Domain\Model\Secret;
use Netresearch\NrVault\Domain\Repository\SecretRepositoryInterface;
use Netresearch\NrVault\Exception\AccessDeniedException;
use Netresearch\NrVault\Exception\AuditWriteException;
use Netresearch\NrVault\Exception\ConcurrentModificationException;
use Netresearch\NrVault\Hook\WorkspaceSecretDrafts;
use Netresearch\NrVault\Service\VaultServiceInterface;
use Netresearch\NrVault\Tests\Functional\AbstractVaultFunctionalTestCase;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;

/**
 * What a publish may do with the secrets of a staged workspace change.
 *
 * The publishing user has no vault rights at all. Rotating the live secret to
 * the draft's value and deleting the draft work for exactly the identifiers
 * the workspace recorded for the field being published, and for nothing else.
 */
#[CoversClass(WorkspaceSecretDrafts::class)]
final class WorkspaceSecretDraftsTest extends AbstractVaultFunctionalTestCase
{
    private const TABLE = 'tx_nrvaulttest_versioned';

    private const FIELD = 'api_key';

    private const WORKSPACE = 1;

    /** The version the recorded change belongs to. */
    private const VERSION = 77;

    /** @var list<string> */
    protected array $testExtensionsToLoad = [
        'netresearch/nr-vault',
        __DIR__ . '/../Fixtures/Extensions/nr_vault_test',
    ];

    protected ?string $backendUserFixture = __DIR__ . '/Fixtures/be_users_publisher.csv';

    protected ?int $backendUserUid = 1;

    /** @var array<string, mixed> */
    protected array $extensionConfiguration = [
        'auditHmacEpoch' => 1,
    ];

    #[Test]
    public function aPublisherWithoutVaultRightsAppliesARecordedChange(): void
    {
        [$liveUid, $liveId, $draftId] = $this->stagedChange();
        $vault                        = $this->get(VaultServiceInterface::class);
        $this->setUpBackendUser(2);

        $this->expectDeniedOutsideTheScope($liveId);

        $drafts = $this->get(WorkspaceSecretDrafts::class);
        $drafts->rotateLiveToDraft(self::TABLE, $liveUid, self::FIELD, self::WORKSPACE, self::VERSION, $liveId, $draftId);
        $drafts->deleteDraft(self::TABLE, $liveUid, self::FIELD, self::WORKSPACE, self::VERSION, $draftId);

        $this->setUpBackendUser(1);
        self::assertSame('draft-value', $vault->retrieve($liveId), 'The live secret takes the draft value');
        self::assertFalse($vault->exists($draftId), 'The draft is deleted');
        self::assertSame(2, $this->actorOfLastEntry($liveId, 'rotate'), 'The audit names the publishing user');
    }

    #[Test]
    public function aChangeThatIsNotRecordedIsDeniedAndTheVaultIsUntouched(): void
    {
        [$liveUid, $liveId, $draftId] = $this->stagedChange();
        $vault                        = $this->get(VaultServiceInterface::class);
        $this->get(WorkspaceSecretDrafts::class)->forget(self::TABLE, $liveUid, self::WORKSPACE);
        $this->setUpBackendUser(2);

        $this->expectException(AccessDeniedException::class);

        try {
            $this->get(WorkspaceSecretDrafts::class)->rotateLiveToDraft(self::TABLE, $liveUid, self::FIELD, self::WORKSPACE, self::VERSION, $liveId, $draftId);
        } finally {
            $this->setUpBackendUser(1);
            self::assertSame('live-value', $vault->retrieve($liveId), 'The live secret is not rotated');
            self::assertTrue($vault->exists($draftId), 'The draft stays');
        }
    }

    #[Test]
    public function aRecordedDraftOpensNoOtherIdentifier(): void
    {
        [$liveUid, $liveId, $draftId] = $this->stagedChange();
        $vault                        = $this->get(VaultServiceInterface::class);
        $foreignId                    = $this->generateUuidV7();
        $vault->store($foreignId, 'foreign-value');
        $this->setUpBackendUser(2);

        $this->expectException(AccessDeniedException::class);

        try {
            $this->get(WorkspaceSecretDrafts::class)->rotateLiveToDraft(self::TABLE, $liveUid, self::FIELD, self::WORKSPACE, self::VERSION, $foreignId, $draftId);
        } finally {
            $this->setUpBackendUser(1);
            self::assertSame('foreign-value', $vault->retrieve($foreignId), 'A foreign secret is not rotated');
            self::assertSame('live-value', $vault->retrieve($liveId));
        }
    }

    #[Test]
    public function aDraftOfAnotherFieldRecordCannotBeDeleted(): void
    {
        [$liveUid, $liveId, $draftId] = $this->stagedChange();
        $vault                        = $this->get(VaultServiceInterface::class);
        $this->setUpBackendUser(2);

        $this->expectException(AccessDeniedException::class);

        try {
            $this->get(WorkspaceSecretDrafts::class)->deleteDraft(self::TABLE, $liveUid, self::FIELD, self::WORKSPACE, self::VERSION, $liveId);
        } finally {
            $this->setUpBackendUser(1);
            self::assertTrue($vault->exists($liveId), 'The live secret is not deleted through the draft path');
            self::assertTrue($vault->exists($draftId));
        }
    }

    #[Test]
    public function aClearScopeNeedsARecordedClear(): void
    {
        [$liveUid, $liveId] = $this->stagedChange();
        $this->setUpBackendUser(2);
        $drafts = $this->get(WorkspaceSecretDrafts::class);

        $this->expectException(AccessDeniedException::class);

        try {
            $drafts->underClearScope(self::TABLE, $liveUid, self::FIELD, self::WORKSPACE, self::VERSION, $liveId, fn (): bool => true);
        } finally {
            $this->setUpBackendUser(1);
            self::assertTrue($this->get(VaultServiceInterface::class)->exists($liveId));
        }
    }

    #[Test]
    public function aRecordedClearOpensTheLiveSecretForItsDeletionOnly(): void
    {
        [$liveUid, $liveId] = $this->stagedChange();
        $vault              = $this->get(VaultServiceInterface::class);
        $drafts             = $this->get(WorkspaceSecretDrafts::class);
        $drafts->record(self::TABLE, $liveUid, self::FIELD, self::WORKSPACE, '', self::VERSION, $liveId, 1);
        $this->setUpBackendUser(2);

        $this->expectDeniedOutsideTheScope($liveId);
        $drafts->underClearScope(self::TABLE, $liveUid, self::FIELD, self::WORKSPACE, self::VERSION, $liveId, function () use ($vault, $liveId): void {
            $vault->delete($liveId, 'Workspace version published with a staged clear');
        });

        $this->setUpBackendUser(1);
        self::assertFalse($vault->exists($liveId), 'The live secret is deleted inside the scope');
    }

    #[Test]
    public function aRecordOfAnotherVersionIsNeitherAppliedNorOpensTheScope(): void
    {
        [$liveUid, $liveId, $draftId] = $this->stagedChange();
        $vault                        = $this->get(VaultServiceInterface::class);
        $drafts                       = $this->get(WorkspaceSecretDrafts::class);
        $this->setUpBackendUser(2);

        $this->expectException(AccessDeniedException::class);

        try {
            $drafts->rotateLiveToDraft(self::TABLE, $liveUid, self::FIELD, self::WORKSPACE, self::VERSION + 1, $liveId, $draftId);
        } finally {
            $this->setUpBackendUser(1);
            self::assertSame('live-value', $vault->retrieve($liveId), 'The live secret is not rotated');
        }
    }

    #[Test]
    public function aRecordOfAnotherVersionIsIgnoredAndDeletedAtPublish(): void
    {
        [$liveUid, $liveId] = $this->stagedChange();
        $drafts             = $this->get(WorkspaceSecretDrafts::class);

        self::assertSame($drafts->recorded(self::TABLE, $liveUid, self::FIELD, self::WORKSPACE), $drafts->recordedForVersion(self::TABLE, $liveUid, self::FIELD, self::WORKSPACE, self::VERSION, $liveId, 1), 'The row of the version is read');
        self::assertNull($drafts->recordedForVersion(self::TABLE, $liveUid, self::FIELD, self::WORKSPACE, self::VERSION + 1, $liveId, 1), 'The row of another version is ignored');
        self::assertNull($drafts->recorded(self::TABLE, $liveUid, self::FIELD, self::WORKSPACE), 'and deleted');
    }

    #[Test]
    public function aRecordStagedOverAnotherLiveSecretIsIgnoredDeletedAndNeverApplied(): void
    {
        [$liveUid, $liveId, $draftId] = $this->stagedChange();
        $vault                        = $this->get(VaultServiceInterface::class);
        $drafts                       = $this->get(WorkspaceSecretDrafts::class);
        $replacedLiveId               = $this->generateUuidV7();
        $drafts->record(self::TABLE, $liveUid, self::FIELD, self::WORKSPACE, $draftId, self::VERSION, $replacedLiveId, 1);

        $dropped = '';
        self::assertNull($drafts->recordedForVersion(self::TABLE, $liveUid, self::FIELD, self::WORKSPACE, self::VERSION, $liveId, 1, $dropped), 'The row is ignored');
        self::assertNotSame('', $dropped, 'and the reason is named');
        self::assertNull($drafts->recorded(self::TABLE, $liveUid, self::FIELD, self::WORKSPACE), 'and deleted');

        $drafts->record(self::TABLE, $liveUid, self::FIELD, self::WORKSPACE, $draftId, self::VERSION, $replacedLiveId, 1);
        $this->setUpBackendUser(2);

        try {
            $drafts->rotateLiveToDraft(self::TABLE, $liveUid, self::FIELD, self::WORKSPACE, self::VERSION, $liveId, $draftId);
            self::fail('A change staged over another live secret must not be applied');
        } catch (AccessDeniedException) {
            $this->setUpBackendUser(1);
        }

        self::assertSame('live-value', $vault->retrieve($liveId), 'The live secret is not rotated');
    }

    #[Test]
    public function aRecordStagedOverAnEarlierVersionOfTheLiveSecretIsIgnoredAndDeleted(): void
    {
        [$liveUid, $liveId] = $this->stagedChange();
        $drafts             = $this->get(WorkspaceSecretDrafts::class);
        $this->get(VaultServiceInterface::class)->rotate($liveId, 'rotated-after-staging', 'test');

        $dropped = '';
        self::assertNull($drafts->recordedForVersion(self::TABLE, $liveUid, self::FIELD, self::WORKSPACE, self::VERSION, $liveId, $drafts->liveVersionOf($liveId), $dropped), 'The row is ignored');
        self::assertStringContainsString('rotated', $dropped);
        self::assertNull($drafts->recorded(self::TABLE, $liveUid, self::FIELD, self::WORKSPACE), 'and deleted');
    }

    #[Test]
    public function aRecordIsForgottenOnlyForTheVersionItNames(): void
    {
        [$liveUid] = $this->stagedChange();
        $drafts    = $this->get(WorkspaceSecretDrafts::class);

        $drafts->forget(self::TABLE, $liveUid, self::WORKSPACE, self::FIELD, self::VERSION + 1);
        self::assertNotNull($drafts->recorded(self::TABLE, $liveUid, self::FIELD, self::WORKSPACE), 'The row of another version stays');

        $drafts->forget(self::TABLE, $liveUid, self::WORKSPACE, self::FIELD, self::VERSION);
        self::assertNull($drafts->recorded(self::TABLE, $liveUid, self::FIELD, self::WORKSPACE), 'The row of the version goes');
    }

    #[Test]
    public function aDraftTakesOwnerGroupsAndFrontendFlagOfTheLiveSecret(): void
    {
        $vault   = $this->get(VaultServiceInterface::class);
        $liveId  = $this->generateUuidV7();
        $draftId = $this->generateUuidV7();
        $vault->store($liveId, 'live-value', ['owner' => 5, 'groups' => [3], 'frontendAccessible' => true]);
        $vault->store($draftId, 'draft-value');

        $this->get(WorkspaceSecretDrafts::class)->copyAccess($liveId, $draftId);

        $repository = $this->get(SecretRepositoryInterface::class);
        $live       = $repository->findByIdentifier($liveId);
        $draft      = $repository->findByIdentifier($draftId);
        self::assertInstanceOf(Secret::class, $live);
        self::assertInstanceOf(Secret::class, $draft);
        self::assertSame(5, $draft->getOwnerUid(), 'The draft has the owner of the live secret');
        self::assertSame($live->getAllowedGroups(), $draft->getAllowedGroups(), 'and its read groups');
        self::assertSame($live->getWriteGroups(), $draft->getWriteGroups(), 'and its write groups');
        self::assertTrue($draft->isFrontendAccessible(), 'and its frontend flag');
        self::assertSame([3], $draft->getAllowedGroups());
        self::assertSame(1, $this->getConnectionPool()->getConnectionForTable('tx_nrvault_audit_log')->count('*', 'tx_nrvault_audit_log', ['secret_identifier' => $draftId, 'action' => 'metadata_update']), 'The change of access is audited');
    }

    /**
     * #681: the access of a secret never changes without its audit entry.
     */
    #[Test]
    public function anAccessCopyThatCannotBeAuditedChangesNothing(): void
    {
        $draftId    = $this->draftOfAnotherOwner();
        $before     = $this->get(SecretRepositoryInterface::class)->findByIdentifier($draftId);
        $connection = $this->getConnectionPool()->getConnectionForTable('tx_nrvault_audit_log');
        $connection->executeStatement('ALTER TABLE tx_nrvault_audit_log RENAME TO audit_away');
        $failure = null;

        try {
            $this->get(WorkspaceSecretDrafts::class)->copyAccess('live_secret', $draftId);
        } catch (AuditWriteException $e) {
            $failure = $e;
        } finally {
            $connection->executeStatement('ALTER TABLE audit_away RENAME TO tx_nrvault_audit_log');
        }

        self::assertInstanceOf(AuditWriteException::class, $failure);
        self::assertSame([1, [], [], false], $this->accessOf($draftId));
        self::assertSame($before?->getRevision(), $this->get(SecretRepositoryInterface::class)->findByIdentifier($draftId)?->getRevision(), 'The write itself is rolled back');
        self::assertFalse($connection->isTransactionActive());
    }

    #[Test]
    public function aCopiedAccessCanBeTakenBack(): void
    {
        $draftId = $this->draftOfAnotherOwner();

        $takeBack = $this->get(WorkspaceSecretDrafts::class)->copyAccess('live_secret', $draftId);
        self::assertSame([5, [3], [4], true], $this->accessOf($draftId));
        $takeBack();

        self::assertSame([1, [], [], false], $this->accessOf($draftId));
        self::assertTrue($this->get(AuditLogServiceInterface::class)->verifyHashChain()->isValid());
    }

    /**
     * Another request rotated the secret meanwhile: its value must not be
     * overwritten with the one read before the copy.
     */
    #[Test]
    public function aCopiedAccessIsNotTakenBackOverALaterWrite(): void
    {
        $draftId  = $this->draftOfAnotherOwner();
        $vault    = $this->get(VaultServiceInterface::class);
        $takeBack = $this->get(WorkspaceSecretDrafts::class)->copyAccess('live_secret', $draftId);
        $vault->rotate($draftId, 'later-value', 'test');

        try {
            $takeBack();
            self::fail('The later write must be kept');
        } catch (ConcurrentModificationException) {
            self::assertSame('later-value', $vault->retrieve($draftId));
        }
    }

    /**
     * A draft with the default access and a live secret 'live_secret' with
     * another owner, one group per tier and the frontend flag.
     */
    private function draftOfAnotherOwner(): string
    {
        $vault      = $this->get(VaultServiceInterface::class);
        $repository = $this->get(SecretRepositoryInterface::class);
        $draftId    = $this->generateUuidV7();
        $vault->store('live_secret', 'live-value');
        $vault->store($draftId, 'draft-value');
        $live = $repository->findByIdentifier('live_secret');
        self::assertInstanceOf(Secret::class, $live);
        $repository->save($live->withAccess(5, [3], [4], true));

        return $draftId;
    }

    /**
     * @return array{int, int[], int[], bool} owner, read groups, write groups, frontend flag
     */
    private function accessOf(string $identifier): array
    {
        $secret = $this->get(SecretRepositoryInterface::class)->findByIdentifier($identifier);
        self::assertInstanceOf(Secret::class, $secret);

        return [$secret->getOwnerUid(), $secret->getAllowedGroups(), $secret->getWriteGroups(), $secret->isFrontendAccessible()];
    }

    /**
     * Without the scope the publisher is refused the same call.
     */
    private function expectDeniedOutsideTheScope(string $identifier): void
    {
        $denied = false;

        try {
            $this->get(VaultServiceInterface::class)->retrieve($identifier);
        } catch (AccessDeniedException) {
            $denied = true;
        }

        self::assertTrue($denied, 'Outside the scope the publisher may not read the secret');
    }

    /**
     * A live record holding a secret, a draft of it, and the workspace's
     * record of the change.
     *
     * @return array{int, string, string} live uid, live identifier, draft identifier
     */
    private function stagedChange(): array
    {
        $vault   = $this->get(VaultServiceInterface::class);
        $liveId  = $this->generateUuidV7();
        $draftId = $this->generateUuidV7();
        $vault->store($liveId, 'live-value');
        $vault->store($draftId, 'draft-value');

        $connection = $this->getConnectionPool()->getConnectionForTable(self::TABLE);
        $connection->insert(self::TABLE, ['pid' => 0, 'title' => 'Live', self::FIELD => $liveId]);
        $liveUid = (int) $connection->lastInsertId();
        $this->get(WorkspaceSecretDrafts::class)->record(self::TABLE, $liveUid, self::FIELD, self::WORKSPACE, $draftId, self::VERSION, $liveId, 1);

        return [$liveUid, $liveId, $draftId];
    }

    private function actorOfLastEntry(string $identifier, string $action): int
    {
        $queryBuilder = $this->getConnectionPool()->getQueryBuilderForTable('tx_nrvault_audit_log');
        $uid          = $queryBuilder
            ->select('actor_uid')
            ->from('tx_nrvault_audit_log')
            ->where(
                $queryBuilder->expr()->eq('secret_identifier', $queryBuilder->createNamedParameter($identifier)),
                $queryBuilder->expr()->eq('action', $queryBuilder->createNamedParameter($action)),
            )
            ->orderBy('uid', 'DESC')
            ->setMaxResults(1)
            ->executeQuery()
            ->fetchOne();

        return (int) $uid;
    }
}
