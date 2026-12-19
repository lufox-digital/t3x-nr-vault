<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Functional\Task;

use Closure;
use Netresearch\NrVault\Audit\AuditLogServiceInterface;
use Netresearch\NrVault\Hook\DataHandlerHook;
use Netresearch\NrVault\Hook\VaultFailureReporter;
use Netresearch\NrVault\Hook\WorkspaceDiscardCleanup;
use Netresearch\NrVault\Hook\WorkspaceVersionLookup;
use Netresearch\NrVault\Service\VaultServiceInterface;
use Netresearch\NrVault\Tests\Functional\AbstractVaultFunctionalTestCase;
use Netresearch\NrVault\Utility\TranslationSharedSecretResolver;
use Netresearch\NrVault\Utility\VaultFieldResolver;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use TYPO3\CMS\Core\Database\Connection;
use TYPO3\CMS\Core\DataHandling\DataHandler;
use TYPO3\CMS\Core\Information\Typo3Version;
use TYPO3\CMS\Core\Localization\LanguageServiceFactory;
use TYPO3\CMS\Core\Utility\GeneralUtility;

/**
 * A delete in a workspace of a record that exists only there discards the
 * record, and its secret goes with it. The vault's delete check runs before
 * core discards the record, as for a live delete: a refused secret delete
 * keeps both the record and the secret (#590). The same holds for a modified
 * version that TYPO3 13.4 discards, while TYPO3 14 turns it into a delete
 * placeholder that keeps its secret.
 */
#[CoversClass(DataHandlerHook::class)]
#[CoversClass(WorkspaceDiscardCleanup::class)]
#[CoversClass(WorkspaceVersionLookup::class)]
final class WorkspaceDeleteRefusalTest extends AbstractVaultFunctionalTestCase
{
    private const TABLE = 'tx_nrvaulttest_versioned';

    private const CHILD_TABLE = 'tx_nrvaulttest_versionedchild';

    private const PLAIN_TABLE = 'tx_nrvaulttest_versionedplain';

    private const MISSING_TABLE = 'tx_nrvaulttest_missing';

    private const WORKSPACE = 1;

    private const WORKSPACE_TITLE = 'Workspace record';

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

    /**
     * The refused delete writes an audit entry; the HMAC chain must still
     * verify afterwards (Tests/AGENTS.md). The parent cleanup runs even when
     * it does not.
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

    #[Test]
    public function aRefusedSecretDeleteKeepsTheWorkspaceOnlyRecord(): void
    {
        $this->grantDeleteOperation();
        $identifier = $this->seedSecret(owner: 2);
        $uid        = $this->seedWorkspaceOnlyRecord($identifier);

        $this->deleteInWorkspace($uid);

        self::assertSame(1, $this->getConnectionPool()->getConnectionForTable(self::TABLE)->count('*', self::TABLE, ['uid' => $uid]), 'The record must be kept');
        self::assertSame(
            0,
            $this->getConnectionPool()->getConnectionForTable('tx_nrvault_secret')->count('*', 'tx_nrvault_secret', ['identifier' => $identifier, 'deleted' => 1]),
            'The secret must be kept',
        );
        self::assertSame(
            1,
            $this->getConnectionPool()->getConnectionForTable('tx_nrvault_audit_log')->count('*', 'tx_nrvault_audit_log', ['secret_identifier' => $identifier, 'action' => 'access_denied', 'success' => 0]),
            'The vault refused the delete',
        );
    }

    /**
     * A modified version that holds a secret of its own, deleted by its own
     * uid. Either way the version row and its secret stay: TYPO3 14.3.11 and
     * later turn it into a delete placeholder; 13.4 and 14.3 before 14.3.11
     * discard it, and the refused secret delete cancels the discard.
     */
    #[Test]
    public function aDeletedModifiedVersionKeepsASecretTheUserMayNotDelete(): void
    {
        $this->grantDeleteOperation();
        $identifier = $this->seedSecret(owner: 2);
        $connection = $this->getConnectionPool()->getConnectionForTable(self::TABLE);
        $connection->insert(self::TABLE, ['pid' => 1, 'title' => 'Live record', 'api_key' => '']);

        $liveUid = (int) $connection->lastInsertId();
        $connection->insert(self::TABLE, [
            'pid'         => 1,
            'title'       => self::WORKSPACE_TITLE,
            'api_key'     => $identifier,
            't3ver_wsid'  => self::WORKSPACE,
            't3ver_oid'   => $liveUid,
            't3ver_state' => 0,
        ]);
        $versionUid = (int) $connection->lastInsertId();

        $this->deleteInWorkspace($versionUid);

        self::assertSame(1, $connection->count('*', self::TABLE, ['uid' => $versionUid]), 'The version row must be kept');
        self::assertSame(
            0,
            $this->getConnectionPool()->getConnectionForTable('tx_nrvault_secret')->count('*', 'tx_nrvault_secret', ['identifier' => $identifier, 'deleted' => 1]),
            'The secret must be kept',
        );
        if (version_compare((new Typo3Version())->getVersion(), '14.3.11', '>=')) {
            self::assertSame(2, (int) $connection->select(['t3ver_state'], self::TABLE, ['uid' => $versionUid])->fetchOne(), 'TYPO3 14.3.11 and later make the version a delete placeholder');
        }
    }

    /**
     * A delete of the live record whose version is already a delete
     * placeholder discards that placeholder. A secret only the placeholder
     * holds, which the user may not delete, cancels the command before core
     * discards anything, and the live record keeps its own secret.
     */
    #[Test]
    public function aDiscardedDeletePlaceholderKeepsASecretTheUserMayNotDelete(): void
    {
        $this->grantDeleteOperation();
        $liveId     = $this->seedSecret(owner: 1);
        $versionId  = $this->seedSecret(owner: 2);
        $connection = $this->getConnectionPool()->getConnectionForTable(self::TABLE);
        $connection->insert(self::TABLE, ['pid' => 1, 'title' => 'Live record', 'api_key' => $liveId]);

        $liveUid = (int) $connection->lastInsertId();
        $connection->insert(self::TABLE, [
            'pid'         => 1,
            'title'       => self::WORKSPACE_TITLE,
            'api_key'     => $versionId,
            't3ver_wsid'  => self::WORKSPACE,
            't3ver_oid'   => $liveUid,
            't3ver_state' => 2,
        ]);
        $versionUid = (int) $connection->lastInsertId();

        $this->deleteInWorkspace($liveUid);

        $secrets = $this->getConnectionPool()->getConnectionForTable('tx_nrvault_secret');
        self::assertSame(1, $connection->count('*', self::TABLE, ['uid' => $versionUid]), 'The placeholder must be kept');
        self::assertSame(0, $secrets->count('*', 'tx_nrvault_secret', ['identifier' => $versionId, 'deleted' => 1]), 'The secret of the placeholder must be kept');
        self::assertSame(0, $secrets->count('*', 'tx_nrvault_secret', ['identifier' => $liveId, 'deleted' => 1]), 'The live secret must be kept');
    }

    /**
     * Core discards the inline children of a discarded version with it, and
     * runs only the discard hook for each one. A child's secret the user may
     * not delete cancels the command before core discards anything: neither
     * the placeholder, nor the child version, nor any secret goes (#615).
     */
    #[Test]
    public function aDiscardedDeletePlaceholderKeepsAnInlineChildSecretTheUserMayNotDelete(): void
    {
        $this->grantDeleteOperation();
        $childSecret = $this->seedSecret(owner: 2);
        $connection  = $this->getConnectionPool()->getConnectionForTable(self::TABLE);
        $connection->insert(self::TABLE, ['pid' => 1, 'title' => 'Live record', 'api_key' => '', 'children' => 1]);

        $liveUid      = (int) $connection->lastInsertId();
        $liveChildUid = $this->seedChild($liveUid, '', 0, 0, 0);
        $connection->insert(self::TABLE, [
            'pid'         => 1,
            'title'       => self::WORKSPACE_TITLE,
            'api_key'     => '',
            'children'    => 1,
            't3ver_wsid'  => self::WORKSPACE,
            't3ver_oid'   => $liveUid,
            't3ver_state' => 2,
        ]);
        $versionUid      = (int) $connection->lastInsertId();
        $versionChildUid = $this->seedChild($liveUid, $childSecret, self::WORKSPACE, $liveChildUid, 0);

        $this->deleteInWorkspace($liveUid);

        self::assertSame(1, $connection->count('*', self::TABLE, ['uid' => $versionUid]), 'The placeholder must be kept');
        self::assertSame(1, $connection->count('*', self::CHILD_TABLE, ['uid' => $versionChildUid]), 'The child version must be kept');
        self::assertSame(
            0,
            $this->getConnectionPool()->getConnectionForTable('tx_nrvault_secret')->count('*', 'tx_nrvault_secret', ['identifier' => $childSecret, 'deleted' => 1]),
            'The secret of the child must be kept',
        );
    }

    /**
     * The same for a record that exists only in the workspace: its child
     * goes with it, and so does the child's secret the user may not delete.
     */
    #[Test]
    public function aRefusedInlineChildSecretKeepsTheWorkspaceOnlyRecord(): void
    {
        $this->grantDeleteOperation();
        $childSecret = $this->seedSecret(owner: 2);
        $uid         = $this->seedWorkspaceOnlyRecord('');
        $childUid    = $this->seedChild($uid, $childSecret, self::WORKSPACE, 0, 1);
        $connection  = $this->getConnectionPool()->getConnectionForTable(self::TABLE);
        $connection->update(self::TABLE, ['children' => 1], ['uid' => $uid]);

        $this->deleteInWorkspace($uid);

        self::assertSame(1, $connection->count('*', self::TABLE, ['uid' => $uid]), 'The record must be kept');
        self::assertSame(1, $connection->count('*', self::CHILD_TABLE, ['uid' => $childUid]), 'The child must be kept');
        self::assertSame(
            0,
            $this->getConnectionPool()->getConnectionForTable('tx_nrvault_secret')->count('*', 'tx_nrvault_secret', ['identifier' => $childSecret, 'deleted' => 1]),
            'The secret of the child must be kept',
        );
    }

    /**
     * The grant side: a child secret the user may delete does not stop the
     * discard, and goes with the child.
     */
    #[Test]
    public function aDeletableInlineChildSecretGoesWithTheDiscardedWorkspaceOnlyRecord(): void
    {
        $this->grantDeleteOperation(withCreate: true);
        $childSecret = $this->generateUuidV7();
        $this->get(VaultServiceInterface::class)->store($childSecret, 'child-' . bin2hex(random_bytes(8)));
        $uid        = $this->seedWorkspaceOnlyRecord('');
        $childUid   = $this->seedChild($uid, $childSecret, self::WORKSPACE, 0, 1);
        $connection = $this->getConnectionPool()->getConnectionForTable(self::TABLE);
        $connection->update(self::TABLE, ['children' => 1], ['uid' => $uid]);

        $this->deleteInWorkspace($uid);

        self::assertSame(0, $connection->count('*', self::TABLE, ['uid' => $uid]), 'The record must be discarded');
        self::assertSame(0, $connection->count('*', self::CHILD_TABLE, ['uid' => $childUid]), 'The child must be discarded');
        self::assertFalse($this->get(VaultServiceInterface::class)->exists($childSecret), 'The secret of the child must be deleted');
    }

    /**
     * A secret of a grandchild is reached through the child, and a secret
     * that a row outside the discard holds is not the discard's to refuse:
     * the version of the child shares the live child's secret here.
     */
    #[Test]
    public function aRefusedGrandchildSecretKeepsTheWorkspaceOnlyRecord(): void
    {
        $this->grantDeleteOperation();
        $grandchildSecret = $this->seedSecret(owner: 2);
        $uid              = $this->seedWorkspaceOnlyRecord('');
        $childUid         = $this->seedChild($uid, '', self::WORKSPACE, 0, 1);
        $grandchildUid    = $this->seedChild(0, $grandchildSecret, self::WORKSPACE, 0, 1, $childUid);
        $this->getConnectionPool()->getConnectionForTable(self::TABLE)->update(self::TABLE, ['children' => 1], ['uid' => $uid]);

        $this->deleteInWorkspace($uid);

        $connection = $this->getConnectionPool()->getConnectionForTable(self::TABLE);
        self::assertSame(1, $connection->count('*', self::TABLE, ['uid' => $uid]), 'The record must be kept');
        self::assertSame(1, $connection->count('*', self::CHILD_TABLE, ['uid' => $grandchildUid]), 'The grandchild must be kept');
    }

    #[Test]
    public function aChildSecretThatTheLiveChildHoldsDoesNotStopTheDiscardOfAPlaceholder(): void
    {
        $this->grantDeleteOperation();
        $shared     = $this->seedSecret(owner: 2);
        $connection = $this->getConnectionPool()->getConnectionForTable(self::TABLE);
        $connection->insert(self::TABLE, ['pid' => 1, 'title' => 'Live record', 'api_key' => '', 'children' => 1]);

        $liveUid      = (int) $connection->lastInsertId();
        $liveChildUid = $this->seedChild($liveUid, $shared, 0, 0, 0);
        $connection->insert(self::TABLE, [
            'pid'         => 1,
            'title'       => self::WORKSPACE_TITLE,
            'api_key'     => '',
            'children'    => 1,
            't3ver_wsid'  => self::WORKSPACE,
            't3ver_oid'   => $liveUid,
            't3ver_state' => 2,
        ]);
        $versionUid = (int) $connection->lastInsertId();
        $this->seedChild($liveUid, $shared, self::WORKSPACE, $liveChildUid, 0);

        $this->deleteInWorkspace($liveUid);

        self::assertSame(0, $connection->count('*', self::TABLE, ['uid' => $versionUid]), 'The placeholder must be discarded');
        self::assertSame(
            0,
            $this->getConnectionPool()->getConnectionForTable('tx_nrvault_secret')->count('*', 'tx_nrvault_secret', ['identifier' => $shared, 'deleted' => 1]),
            'The secret the live child holds must be kept',
        );
    }

    /**
     * Rows the same discard removes do not hold a secret for each other: two
     * children that hold one secret the user may not delete still refuse it.
     */
    #[Test]
    public function aSecretOnlyTheDiscardedChildrenHoldIsRefused(): void
    {
        $this->grantDeleteOperation();
        $childSecret = $this->seedSecret(owner: 2);
        $uid         = $this->seedWorkspaceOnlyRecord('');
        $first       = $this->seedChild($uid, $childSecret, self::WORKSPACE, 0, 1);
        $this->seedChild($uid, $childSecret, self::WORKSPACE, 0, 1);
        $connection = $this->getConnectionPool()->getConnectionForTable(self::TABLE);
        $connection->update(self::TABLE, ['children' => 2], ['uid' => $uid]);

        $this->deleteInWorkspace($uid);

        self::assertSame(1, $connection->count('*', self::TABLE, ['uid' => $uid]), 'The record must be kept');
        self::assertSame(1, $connection->count('*', self::CHILD_TABLE, ['uid' => $first]), 'The children must be kept');
    }

    /**
     * A table without a vault field of its own is checked as well, and a
     * relation with cascading delete off is not: core discards no child there.
     */
    #[Test]
    public function aRefusedChildSecretKeepsAWorkspaceOnlyRecordOfATableWithoutVaultFields(): void
    {
        $this->grantDeleteOperation();
        $childSecret = $this->seedSecret(owner: 2);
        $uid         = $this->seedPlainWorkspaceOnlyRecord();
        $childUid    = $this->seedChild($uid, $childSecret, self::WORKSPACE, 0, 1);

        $this->deleteInWorkspace($uid, self::PLAIN_TABLE);

        $connection = $this->getConnectionPool()->getConnectionForTable(self::TABLE);
        self::assertSame(1, $connection->count('*', self::PLAIN_TABLE, ['uid' => $uid]), 'The record must be kept');
        self::assertSame(1, $connection->count('*', self::CHILD_TABLE, ['uid' => $childUid]), 'The child must be kept');
    }

    #[Test]
    public function aRefusedSecretOfAChildCoreKeepsDoesNotStopTheDiscard(): void
    {
        $this->grantDeleteOperation();
        $childSecret = $this->seedSecret(owner: 2);
        $uid         = $this->seedPlainWorkspaceOnlyRecord();
        $childUid    = $this->seedChild(0, $childSecret, self::WORKSPACE, 0, 1, 0, $uid);

        $this->deleteInWorkspace($uid, self::PLAIN_TABLE);

        $connection = $this->getConnectionPool()->getConnectionForTable(self::TABLE);
        self::assertSame(0, $connection->count('*', self::PLAIN_TABLE, ['uid' => $uid]), 'The record must be discarded');
        self::assertSame(1, $connection->count('*', self::CHILD_TABLE, ['uid' => $childUid]), 'Core keeps the child');
    }

    /**
     * A lookup of the children that fails must not escape the hook: the
     * delete is cancelled, as for a refused secret.
     */
    #[Test]
    public function aFailingChildLookupKeepsTheWorkspaceOnlyRecord(): void
    {
        $this->grantDeleteOperation();
        $uid = $this->seedPlainWorkspaceOnlyRecord();
        $this->seedChild($uid, $this->seedSecret(owner: 2), self::WORKSPACE, 0, 1);

        // A workspace-aware child table with a vault field that does not exist in the database.
        $this->withTca(
            $this->childrenRelationTo(self::MISSING_TABLE, [], true),
            fn () => $this->deleteInWorkspace($uid, self::PLAIN_TABLE),
        );

        self::assertSame(1, $this->getConnectionPool()->getConnectionForTable(self::PLAIN_TABLE)->count('*', self::PLAIN_TABLE, ['uid' => $uid]), 'The record must be kept');
    }

    /**
     * A table whose inline children have no vault field is not looked up at
     * all: the children table here does not exist in the database, and the
     * delete still goes through.
     */
    #[Test]
    public function aTableWhoseInlineChildrenHaveNoVaultFieldIsNotLookedUp(): void
    {
        $this->grantDeleteOperation();
        $uid = $this->seedPlainWorkspaceOnlyRecord();

        $this->withTca(
            $this->childrenRelationTo(self::MISSING_TABLE, [], false),
            fn () => $this->deleteInWorkspace($uid, self::PLAIN_TABLE),
        );

        self::assertSame(0, $this->getConnectionPool()->getConnectionForTable(self::PLAIN_TABLE)->count('*', self::PLAIN_TABLE, ['uid' => $uid]), 'The record must be discarded');
    }

    /**
     * Only a table with an inline relation that leads to vault fields has
     * children to look up.
     */
    #[Test]
    public function onlyATableWithInlineChildrenThatHoldSecretsHasChildrenToLookUp(): void
    {
        $cleanup = $this->workspaceDiscardCleanup();

        self::assertTrue($cleanup->hasVaultInlineChildren(self::PLAIN_TABLE), 'Its children have a vault field');
        self::assertFalse($cleanup->hasVaultInlineChildren('tx_nrvaulttest_versionedl10n'), 'It has no inline relation');
    }

    /**
     * Core reads the record of a delete with the deleted restriction only: a
     * hidden parent is discarded with its children, so their secrets are
     * checked as well.
     */
    #[Test]
    public function aHiddenWorkspaceOnlyParentStillRefusesAChildSecret(): void
    {
        $this->grantDeleteOperation();
        $childSecret = $this->seedSecret(owner: 2);
        $uid         = $this->seedPlainWorkspaceOnlyRecord();
        $childUid    = $this->seedChild($uid, $childSecret, self::WORKSPACE, 0, 1);
        $connection  = $this->getConnectionPool()->getConnectionForTable(self::PLAIN_TABLE);
        $connection->update(self::PLAIN_TABLE, ['hidden' => 1], ['uid' => $uid]);

        $this->deleteInWorkspace($uid, self::PLAIN_TABLE);

        $queryBuilder = $connection->createQueryBuilder();
        $queryBuilder->getRestrictions()->removeAll();
        self::assertSame(1, (int) $queryBuilder->count('uid')->from(self::PLAIN_TABLE)->where($queryBuilder->expr()->eq('uid', $queryBuilder->createNamedParameter($uid, Connection::PARAM_INT)))->executeQuery()->fetchOne(), 'The record must be kept');
        self::assertSame(1, $connection->count('*', self::CHILD_TABLE, ['uid' => $childUid]), 'The child must be kept');
    }

    /**
     * A row of the same field that the relation does not name, by its
     * `foreign_table_field` or its `foreign_match_fields`, is not a child of
     * the discarded record and does not stop the discard.
     *
     * @param array<string, mixed> $relation
     */
    #[Test]
    #[DataProvider('relationsNamingNoChild')]
    public function aRowTheRelationDoesNotNameDoesNotStopTheDiscard(array $relation): void
    {
        $this->grantDeleteOperation();
        $uid = $this->seedPlainWorkspaceOnlyRecord();
        $this->seedChild($uid, $this->seedSecret(owner: 2), self::WORKSPACE, 0, 1);

        $this->withTca(
            $this->childrenRelationTo(self::CHILD_TABLE, $relation, true),
            fn () => $this->deleteInWorkspace($uid, self::PLAIN_TABLE),
        );

        self::assertSame(0, $this->getConnectionPool()->getConnectionForTable(self::PLAIN_TABLE)->count('*', self::PLAIN_TABLE, ['uid' => $uid]), 'The record must be discarded');
    }

    /**
     * @return iterable<string, array{array<string, mixed>}>
     */
    public static function relationsNamingNoChild(): iterable
    {
        yield 'another parent table' => [['foreign_table_field' => 'title']];
        yield 'another match field value' => [['foreign_match_fields' => ['title' => 'Another title']]];
    }

    /**
     * A soft-deleted row that holds the secret counts as a holder, as it does
     * when the discard settles: the secret is not named, so it is not refused.
     */
    #[Test]
    public function aSecretASoftDeletedRowHoldsIsNotRefused(): void
    {
        $this->grantDeleteOperation();
        $childSecret = $this->seedSecret(owner: 2);
        $uid         = $this->seedPlainWorkspaceOnlyRecord();
        $this->seedChild($uid, $childSecret, self::WORKSPACE, 0, 1);
        $recycled = $this->seedChild(0, $childSecret, 0, 0, 0);
        $this->getConnectionPool()->getConnectionForTable(self::CHILD_TABLE)->update(self::CHILD_TABLE, ['deleted' => 1], ['uid' => $recycled]);

        $this->deleteInWorkspace($uid, self::PLAIN_TABLE);

        self::assertSame(0, $this->getConnectionPool()->getConnectionForTable(self::PLAIN_TABLE)->count('*', self::PLAIN_TABLE, ['uid' => $uid]), 'The record must be discarded');
    }

    /**
     * The TCA with the `children` relation of the plain table pointing at
     * $foreignTable. The table the tests call MISSING_TABLE is not in the
     * database; it leads to the child table with the vault field, or to
     * nothing.
     *
     * @param array<string, mixed> $relation extra relation settings
     *
     * @return Closure(array<array-key, mixed>): array<array-key, mixed>
     */
    private function childrenRelationTo(string $foreignTable, array $relation, bool $leadsToVaultField): Closure
    {
        return static function (array $tca) use ($foreignTable, $relation, $leadsToVaultField): array {
            if ($foreignTable === self::MISSING_TABLE) {
                $columns = ['title' => ['config' => ['type' => 'input']]];
                if ($leadsToVaultField) {
                    $columns['subchildren'] = ['config' => ['type' => 'inline', 'foreign_table' => self::CHILD_TABLE, 'foreign_field' => 'subparent']];
                }

                $tca[self::MISSING_TABLE] = [
                    'ctrl'    => ['title' => 'Missing', 'label' => 'title', 'delete' => 'deleted', 'versioningWS' => true, 'rootLevel' => -1],
                    'columns' => $columns,
                    'types'   => ['0' => ['showitem' => 'title']],
                ];
            }

            return array_replace_recursive($tca, [self::PLAIN_TABLE => ['columns' => ['children' => ['config' => ['foreign_table' => $foreignTable] + $relation]]]]);
        };
    }

    /**
     * Runs $run with the TCA $mutate returns, and restores the TCA afterwards.
     *
     * @param Closure(array<array-key, mixed>): array<array-key, mixed> $mutate
     * @param Closure(): mixed                                          $run
     */
    private function withTca(Closure $mutate, Closure $run): void
    {
        $saved = $GLOBALS['TCA'] ?? [];
        $tca   = is_array($saved) ? $saved : [];

        $GLOBALS['TCA'] = $mutate($tca);

        try {
            $run();
        } finally {
            $GLOBALS['TCA'] = $saved;
        }
    }

    private function workspaceDiscardCleanup(): WorkspaceDiscardCleanup
    {
        return new WorkspaceDiscardCleanup(
            $this->get(VaultServiceInterface::class),
            $this->get(TranslationSharedSecretResolver::class),
            $this->get(WorkspaceVersionLookup::class),
            $this->get(VaultFailureReporter::class),
            $this->get(VaultFieldResolver::class),
        );
    }

    private function seedPlainWorkspaceOnlyRecord(): int
    {
        $connection = $this->getConnectionPool()->getConnectionForTable(self::PLAIN_TABLE);
        $connection->insert(self::PLAIN_TABLE, [
            'pid'          => 1,
            'title'        => self::WORKSPACE_TITLE,
            'children'     => 1,
            'keptchildren' => 1,
            't3ver_wsid'   => self::WORKSPACE,
            't3ver_oid'    => 0,
            't3ver_state'  => 1,
        ]);

        return (int) $connection->lastInsertId();
    }

    private function seedChild(int $parentUid, string $identifier, int $workspace, int $liveUid, int $state, int $subparentUid = 0, int $keptParentUid = 0): int
    {
        $connection = $this->getConnectionPool()->getConnectionForTable(self::CHILD_TABLE);
        $connection->insert(self::CHILD_TABLE, [
            'pid'         => 1,
            'title'       => 'Child',
            'api_key'     => $identifier,
            'parent'      => $parentUid,
            'subparent'   => $subparentUid,
            'keptparent'  => $keptParentUid,
            't3ver_wsid'  => $workspace,
            't3ver_oid'   => $liveUid,
            't3ver_state' => $state,
        ]);

        return (int) $connection->lastInsertId();
    }

    private function deleteInWorkspace(int $uid, string $table = self::TABLE): void
    {
        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $GLOBALS['LANG'] = $this->get(LanguageServiceFactory::class)->createFromUserPreferences(null);
        $dataHandler     = GeneralUtility::makeInstance(DataHandler::class);
        $dataHandler->start([], [$table => [$uid => ['delete' => 1]]]);
        $dataHandler->process_cmdmap();
        $GLOBALS['BE_USER']->setWorkspace(0);
    }

    /**
     * A record created in the workspace: a row that exists only there
     * (`t3ver_state` 1, no live counterpart).
     */
    private function seedWorkspaceOnlyRecord(string $identifier): int
    {
        $connection = $this->getConnectionPool()->getConnectionForTable(self::TABLE);
        $connection->insert(self::TABLE, [
            'pid'         => 1,
            'title'       => self::WORKSPACE_TITLE,
            'api_key'     => $identifier,
            't3ver_wsid'  => self::WORKSPACE,
            't3ver_oid'   => 0,
            't3ver_state' => 1,
        ]);

        return (int) $connection->lastInsertId();
    }

    /**
     * A secret row owned by another user, which the hardened profile does
     * not let this user delete.
     */
    private function seedSecret(int $owner): string
    {
        $identifier = $this->generateUuidV7();
        $this->getConnectionPool()->getConnectionForTable('tx_nrvault_secret')->insert('tx_nrvault_secret', [
            'pid'        => 0,
            'identifier' => $identifier,
            'owner_uid'  => $owner,
            'deleted'    => 0,
        ]);

        return $identifier;
    }

    /**
     * The delete operation itself is granted, so the refusal comes from the
     * secret's ownership, not from a missing permission. A test that stores a
     * secret as this user asks for the create operation as well.
     */
    private function grantDeleteOperation(bool $withCreate = false): void
    {
        $pool = $this->getConnectionPool();
        $pool->getConnectionForTable('be_groups')->insert('be_groups', [
            'uid'            => 21,
            'pid'            => 0,
            'title'          => 'Synthetic vault deleters',
            'custom_options' => 'tx_nrvault:secret.delete' . ($withCreate ? ',tx_nrvault:secret.create' : ''),
        ]);
        $pool->getConnectionForTable('be_users')->update('be_users', ['usergroup' => '21'], ['uid' => 1]);
        $this->setUpBackendUser(1);
    }
}
