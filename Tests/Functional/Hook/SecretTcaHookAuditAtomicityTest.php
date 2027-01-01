<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Functional\Hook;

use Closure;
use Netresearch\NrVault\Audit\AuditLogServiceInterface;
use Netresearch\NrVault\Domain\Repository\SecretRepositoryInterface;
use Netresearch\NrVault\Exception\AuditWriteException;
use Netresearch\NrVault\Exception\AwsSecretsManagerException;
use Netresearch\NrVault\Hook\SecretTcaHook;
use Netresearch\NrVault\Security\AccessControlServiceInterface;
use Netresearch\NrVault\Service\VaultServiceInterface;
use Netresearch\NrVault\Tests\Functional\AbstractVaultFunctionalTestCase;
use Netresearch\NrVault\Tests\Functional\Fixtures\RevisionColumnToggleDataHandlerHook;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use Throwable;
use TYPO3\CMS\Core\Database\Connection;
use TYPO3\CMS\Core\Database\ConnectionPool;
use TYPO3\CMS\Core\DataHandling\DataHandler;
use TYPO3\CMS\Core\Utility\GeneralUtility;

use function array_map;
use function count;
use function implode;
use function is_scalar;

/**
 * SEC-3 all-or-nothing on the FormEngine/DataHandler paths: a mutation and
 * its tamper-evident audit entry must stand or fall together. The audit
 * write is broken for real (the audit table is dropped mid-test), then the
 * review's acceptance scenarios are exercised end-to-end:
 *
 * - "AuditLogService throws on the metadata update => the database change
 *   is not kept" — SecretTcaHook's compensating rollback restores the
 *   captured pre-change values.
 * - "AuditLogService throws on the FormEngine delete => the secret
 *   survives" — the delete runs through VaultService::delete(), whose
 *   compensation re-stores the record (deleted=0).
 * - The same guarantee for the ACL group tiers, whose effective value lives
 *   in the MM relation tables rather than in the row: a reverted change must
 *   restore the relations themselves, and a reverted creation must not leave
 *   its relation rows behind.
 */
#[CoversClass(SecretTcaHook::class)]
final class SecretTcaHookAuditAtomicityTest extends AbstractVaultFunctionalTestCase
{
    private const READ_GROUPS = '10,11';

    private const ORIGINAL_DESCRIPTION = 'Original description';

    private const CHANGED_DESCRIPTION = 'Changed description';

    private const READ_GROUPS_WITH_UNKNOWN = '11,10,99';

    private const WRITE_GROUPS_WITH_UNKNOWN = '20,99';

    private const SECRET_TABLE = 'tx_nrvault_secret';

    private const AUDIT_TABLE = 'tx_nrvault_audit_log';

    private const READ_MM_TABLE = 'tx_nrvault_secret_begroups_mm';

    private const WRITE_MM_TABLE = 'tx_nrvault_secret_writegroups_mm';

    protected ?string $backendUserFixture = __DIR__ . '/Fixtures/be_users_and_groups.csv';

    /**
     * @return array<string, array{bool}>
     */
    public static function failedCompletionProvider(): array
    {
        return [
            'refused before publication' => [false],
            'unconfirmed AWS rollback'   => [true],
        ];
    }

    #[Test]
    #[DataProvider('failedCompletionProvider')]
    public function failedCompletionKeepsOnlyAPublishedPointerAndItsDeferredGroups(bool $published): void
    {
        $pool       = $this->getConnectionPool();
        $connection = $pool->getConnectionForTable(self::SECRET_TABLE);
        $identifier = 'failed_completion';
        $reference  = 'eu-central-1:typo3/' . $identifier;
        $vault      = $this->createMock(VaultServiceInterface::class);
        $vault->expects(self::once())->method('store')->willReturnCallback(static function () use ($published, $connection, $reference, $identifier): never {
            if (!$published) {
                throw AwsSecretsManagerException::requestRejected('CreateSecret', 403, 'AccessDeniedException');
            }

            // Reproduce the registry state left by an unconfirmed AWS undo.
            $connection->update(self::SECRET_TABLE, ['adapter' => 'aws', 'external_reference' => $reference], ['identifier' => $identifier]);

            throw new AuditWriteException('Audit failed', 4778462886, AwsSecretsManagerException::rollbackUnconfirmed());
        });

        $hook = new SecretTcaHook(
            $vault,
            self::createStub(AuditLogServiceInterface::class),
            $this->get(AccessControlServiceInterface::class),
            self::createStub(SecretRepositoryInterface::class),
            $pool,
        );
        $handler = GeneralUtility::makeInstance(DataHandler::class);
        $handler->start([], []);

        $fields = ['identifier' => $identifier, 'secret_input' => 'synthetic-value'];
        $hook->processDatamap_preProcessFieldArray($fields, self::SECRET_TABLE, 'NEW1', $handler);
        self::assertIsArray($fields);
        $connection->insert(self::SECRET_TABLE, ['identifier' => $identifier, 'owner_uid' => 1]);
        $uid                              = (int) $connection->lastInsertId();
        $handler->substNEWwithIDs['NEW1'] = $uid;
        $hook->processDatamap_afterDatabaseOperations('new', self::SECRET_TABLE, 'NEW1', $fields, $handler);

        // DataHandler flushes both MM tiers after the per-record hook.
        foreach ([self::READ_MM_TABLE, self::WRITE_MM_TABLE] as $table) {
            $pool->getConnectionForTable($table)->insert($table, ['uid_local' => $uid, 'uid_foreign' => 10]);
        }

        $hook->processDatamap_afterAllOperations($handler);

        self::assertSame($published ? $identifier : '', $this->readColumn($uid, 'identifier'));
        self::assertSame($published ? $reference : '', $this->readColumn($uid, 'external_reference'));
        self::assertSame($published ? [10] : [], $this->loadMmGroups(self::READ_MM_TABLE, $uid));
        self::assertSame($published ? [10] : [], $this->loadMmGroups(self::WRITE_MM_TABLE, $uid));
    }

    #[Test]
    public function metadataChangeIsRevertedWhenAuditWriteFails(): void
    {
        $identifier = 'atomic_meta_' . bin2hex(random_bytes(4));
        $recordUid  = $this->createRecord($identifier, self::ORIGINAL_DESCRIPTION);

        $this->withBrokenAuditWrites(
            function () use ($recordUid): void {
                $updateHandler = GeneralUtility::makeInstance(DataHandler::class);
                $updateHandler->start(
                    [
                        self::SECRET_TABLE => [$recordUid => ['description' => self::CHANGED_DESCRIPTION]],
                    ],
                    [],
                );
                $updateHandler->process_datamap();

                // The mutation must not survive its failed audit entry.
                self::assertSame(
                    self::ORIGINAL_DESCRIPTION,
                    $this->readColumn($recordUid, 'description'),
                    'The metadata change must be reverted when its audit write fails.',
                );

                /** @phpstan-ignore property.internal */
                $errorLog = $updateHandler->errorLog;
                self::assertNotSame(
                    [],
                    $errorLog,
                    'The reverted save must surface in the DataHandler error log.',
                );
            },
        );
    }

    /**
     * A rolled-back form edit changes the row again, so a store that read the
     * edited row must be refused: the revision moves once more.
     */
    #[Test]
    public function aRevertedFormEditAdvancesTheRevisionAgain(): void
    {
        $identifier = 'atomic_rev_' . bin2hex(random_bytes(4));
        $recordUid  = $this->createRecord($identifier, self::ORIGINAL_DESCRIPTION);
        $before     = (int) $this->readColumn($recordUid, 'revision');

        $this->withBrokenAuditWrites(
            function () use ($recordUid, $before): void {
                $updateHandler = GeneralUtility::makeInstance(DataHandler::class);
                $updateHandler->start([self::SECRET_TABLE => [$recordUid => ['description' => self::CHANGED_DESCRIPTION]]], []);
                $updateHandler->process_datamap();

                self::assertSame(self::ORIGINAL_DESCRIPTION, $this->readColumn($recordUid, 'description'));
                // before the write, after the write, after the rollback
                self::assertSame($before + 3, (int) $this->readColumn($recordUid, 'revision'));
            },
        );
    }

    #[Test]
    public function aFailingRevisionUpdateDoesNotStopTheAclEditBeforeItsAuditEntry(): void
    {
        $identifier = 'atomic_rev_fail_' . bin2hex(random_bytes(4));
        $recordUid  = $this->createRecord($identifier, 'Revision update fails');
        $this->updateAclGroups($recordUid, self::READ_GROUPS, '20');
        $before = $this->countAuditEntries($identifier);

        // The advance is `UPDATE ... SET revision = revision + 1`: without the
        // column it fails, on every database.
        $this->renameRevisionColumn('revision', 'revision_off');

        try {
            $updateHandler = GeneralUtility::makeInstance(DataHandler::class);
            $updateHandler->start([self::SECRET_TABLE => [$recordUid => ['allowed_groups' => '11,10,12']]], []);
            $updateHandler->process_datamap();
        } finally {
            $this->renameRevisionColumn('revision_off', 'revision');
        }

        self::assertEqualsCanonicalizing([10, 11, 12], $this->loadMmGroups(self::READ_MM_TABLE, $recordUid));
        self::assertGreaterThan($before, $this->countAuditEntries($identifier), 'the ACL edit that landed has its audit entry');
    }

    /**
     * An edit that changes nothing leaves no changed field behind for the advance
     * after the write to go by, so that advance depends on the datamap having been
     * submitted, not on the advance before the write having worked.
     */
    #[Test]
    public function aFailedAdvanceBeforeTheWriteStillGetsTheAdvanceAfterIt(): void
    {
        $identifier = 'atomic_rev_noop_' . bin2hex(random_bytes(4));
        $recordUid  = $this->createRecord($identifier, 'No change');
        $before     = (int) $this->readColumn($recordUid, 'revision');

        $original = $GLOBALS['TYPO3_CONF_VARS'];
        self::assertIsArray($original);
        $options = $original['SC_OPTIONS'];
        self::assertIsArray($options);
        $dataHandling = $options['t3lib/class.t3lib_tcemain.php'];
        self::assertIsArray($dataHandling);
        $handlers = $dataHandling['processDatamapClass'];
        self::assertIsArray($handlers);
        $handlers[]                               = RevisionColumnToggleDataHandlerHook::class;
        $dataHandling['processDatamapClass']      = $handlers;
        $options['t3lib/class.t3lib_tcemain.php'] = $dataHandling;
        $original['SC_OPTIONS']                   = $options;
        $GLOBALS['TYPO3_CONF_VARS']               = $original;
        GeneralUtility::addInstance(RevisionColumnToggleDataHandlerHook::class, new RevisionColumnToggleDataHandlerHook($this->get(ConnectionPool::class)));

        try {
            $updateHandler = GeneralUtility::makeInstance(DataHandler::class);
            $updateHandler->start([self::SECRET_TABLE => [$recordUid => ['description' => 'No change']]], []);
            $updateHandler->process_datamap();
        } finally {
            $GLOBALS['TYPO3_CONF_VARS'] = $original;

            // The hook renames the column back itself; this is for a failure before it ran.
            try {
                $this->renameRevisionColumn('revision_off', 'revision');
            } catch (Throwable) {
                // Already renamed back by the hook.
            }
        }

        self::assertSame($before + 1, (int) $this->readColumn($recordUid, 'revision'), 'the advance after the write ran although the one before it failed');
    }

    /**
     * The compensation of a failed audit write advances the revision again. A
     * failing advance there must neither escape the hook nor change the result
     * of the restore it follows: both halves are still reported as reverted.
     */
    #[Test]
    public function aFailingAdvanceDuringTheCompensationDoesNotChangeItsOutcome(): void
    {
        $identifier = 'atomic_rev_comp_' . bin2hex(random_bytes(4));
        $recordUid  = $this->createRecord($identifier, self::ORIGINAL_DESCRIPTION);
        $this->updateAclGroups($recordUid, self::READ_GROUPS, '20');

        $this->renameRevisionColumn('revision', 'revision_off');

        try {
            $this->withBrokenAuditWrites(
                function () use ($recordUid): void {
                    $updateHandler = GeneralUtility::makeInstance(DataHandler::class);
                    $updateHandler->start([self::SECRET_TABLE => [$recordUid => ['description' => self::CHANGED_DESCRIPTION, 'allowed_groups' => self::READ_GROUPS_WITH_UNKNOWN, 'write_groups' => self::WRITE_GROUPS_WITH_UNKNOWN]]], []);
                    $updateHandler->process_datamap();

                    self::assertSame(self::ORIGINAL_DESCRIPTION, $this->readColumn($recordUid, 'description'));
                    self::assertSame([10, 11], $this->loadMmGroups(self::READ_MM_TABLE, $recordUid));

                    /** @phpstan-ignore property.internal */
                    $errorLog = implode("\n", array_map(static fn (mixed $entry): string => is_scalar($entry) ? (string) $entry : '', $updateHandler->errorLog));
                    self::assertStringContainsString('the metadata change was reverted', $errorLog);
                },
            );
        } finally {
            $this->renameRevisionColumn('revision_off', 'revision');
        }
    }

    #[Test]
    public function aRevertedAclEditAdvancesTheRevisionAfterTheRelationsAreRestored(): void
    {
        $identifier = 'atomic_rev_acl_' . bin2hex(random_bytes(4));
        $recordUid  = $this->createRecord($identifier, 'ACL revision');
        $this->updateAclGroups($recordUid, self::READ_GROUPS, '20');
        $before = (int) $this->readColumn($recordUid, 'revision');

        $this->withBrokenAuditWrites(
            function () use ($recordUid, $before): void {
                $updateHandler = GeneralUtility::makeInstance(DataHandler::class);
                $updateHandler->start([self::SECRET_TABLE => [$recordUid => ['allowed_groups' => self::READ_GROUPS_WITH_UNKNOWN, 'write_groups' => self::WRITE_GROUPS_WITH_UNKNOWN]]], []);
                $updateHandler->process_datamap();

                self::assertSame([10, 11], $this->loadMmGroups(self::READ_MM_TABLE, $recordUid));
                // before the write, after the write, after the row rollback, after the relation restore
                self::assertSame($before + 4, (int) $this->readColumn($recordUid, 'revision'));
            },
        );
    }

    #[Test]
    public function formEngineDeleteIsRevertedWhenAuditWriteFails(): void
    {
        $identifier = 'atomic_del_' . bin2hex(random_bytes(4));
        $recordUid  = $this->createRecord($identifier, 'To be deleted');

        $this->withBrokenAuditWrites(
            function () use ($recordUid): void {
                $deleteHandler = GeneralUtility::makeInstance(DataHandler::class);
                $deleteHandler->start(
                    [],
                    [self::SECRET_TABLE => [$recordUid => ['delete' => 1]]],
                );
                $deleteHandler->process_cmdmap();

                // VaultService::delete() compensated the failed audit write by
                // re-storing the record, and the hook cancelled core's deleteAction.
                self::assertSame(
                    0,
                    (int) $this->readColumn($recordUid, 'deleted'),
                    'The secret must survive a delete whose audit write failed.',
                );
                self::assertNotSame(
                    '',
                    $this->readColumn($recordUid, 'encrypted_value'),
                    'The encrypted value must remain intact after the reverted delete.',
                );
            },
        );
    }

    /**
     * The regression this test pins: the rollback used to restore only the
     * main row, whose ACL columns hold nothing but the relation COUNT. The
     * widened MM rows — the ones the ACL is actually read from — survived,
     * leaving a record that claimed the old number of groups while granting
     * the new ones.
     */
    #[Test]
    public function aclGroupRelationsAreRevertedWhenAuditWriteFails(): void
    {
        $identifier = 'atomic_acl_' . bin2hex(random_bytes(4));
        $recordUid  = $this->createRecord($identifier, 'ACL rollback');

        // Seed the ACL tiers through a separate, still-audited edit, so the
        // rollback under test faces relations written on the UPDATE path —
        // the one whose MM writes land during checkValue(), before this hook
        // runs, and therefore the one the snapshot/restore has to cope with.
        // (A create-path seed is covered by
        // SecretTcaHookCreateAclPreservationTest.)
        $this->updateAclGroups($recordUid, self::READ_GROUPS, '20');

        // Precondition: DataHandler really wrote the seeded relations, and
        // the count columns agree with them.
        self::assertSame(
            [10, 11],
            $this->loadMmGroups(self::READ_MM_TABLE, $recordUid),
        );
        self::assertSame(
            [20],
            $this->loadMmGroups(self::WRITE_MM_TABLE, $recordUid),
        );
        self::assertSame('2', $this->readColumn($recordUid, 'allowed_groups'));
        self::assertSame('1', $this->readColumn($recordUid, 'write_groups'));

        $this->withBrokenAuditWrites(
            function () use ($recordUid): void {
                $updateHandler = GeneralUtility::makeInstance(DataHandler::class);
                $updateHandler->start(
                    [
                        self::SECRET_TABLE => [
                            $recordUid => [
                                // Widen BOTH tiers with group 99, and reorder the read
                                // tier so a restore that ignored `sorting` would show.
                                'allowed_groups' => self::READ_GROUPS_WITH_UNKNOWN,
                                'write_groups'   => self::WRITE_GROUPS_WITH_UNKNOWN,
                            ],
                        ],
                    ],
                    [],
                );
                $updateHandler->process_datamap();

                self::assertSame(
                    [10, 11],
                    $this->loadMmGroups(self::READ_MM_TABLE, $recordUid),
                    'The read-tier MM relations must be restored exactly, order included.',
                );
                self::assertSame(
                    [20],
                    $this->loadMmGroups(self::WRITE_MM_TABLE, $recordUid),
                    'The write-tier MM relations must be restored exactly.',
                );

                // The count columns must agree with the restored relations — the
                // inconsistency the old rollback produced was precisely a restored
                // count over a widened relation set.
                self::assertSame(
                    '2',
                    $this->readColumn($recordUid, 'allowed_groups'),
                );
                self::assertSame(
                    '1',
                    $this->readColumn($recordUid, 'write_groups'),
                );

                /** @phpstan-ignore property.internal */
                $errorLog = $updateHandler->errorLog;
                self::assertNotSame(
                    [],
                    $errorLog,
                    'The reverted save must surface in the DataHandler error log.',
                );
            },
        );
    }

    /**
     * Another edit, with its own audit entry, lands after core wrote this edit
     * and before the audit write of this edit fails. The rollback takes back
     * what this edit changed and leaves what the other edit decided.
     *
     * @param array<string, int|string> $failedEdit
     * @param array<string, int|string> $laterEdit
     * @param list<int>                 $expectedReadGroups
     * @param list<string>              $keptFields
     */
    #[Test]
    #[DataProvider('laterEditProvider')]
    public function theRollbackLeavesWhatALaterEditDecided(
        array $failedEdit,
        array $laterEdit,
        bool $whileTheValueIsStored,
        array $expectedReadGroups,
        string $expectedContext,
        array $keptFields,
    ): void {
        $this->verifiesAuditChain = true;

        $recordUid = $this->createRecord('atomic_later_' . bin2hex(random_bytes(4)), self::ORIGINAL_DESCRIPTION);
        $this->updateAclGroups($recordUid, self::READ_GROUPS, '20');

        $vault = self::createStub(VaultServiceInterface::class);
        if ($whileTheValueIsStored) {
            $vault->method('rotate')->willReturnCallback(fn () => $this->saveRecord($recordUid, $laterEdit));
        }

        $errorLog = $this->saveWithFailingAudit(
            $recordUid,
            ['description' => self::CHANGED_DESCRIPTION, ...$failedEdit],
            $vault,
            fn () => $whileTheValueIsStored || $laterEdit === [] ? null : $this->saveRecord($recordUid, $laterEdit),
        );

        $readGroups = $this->loadMmGroups(self::READ_MM_TABLE, $recordUid);
        self::assertSame($expectedReadGroups, $readGroups);
        self::assertSame((string) count($readGroups), $this->readColumn($recordUid, 'allowed_groups'));
        self::assertSame([20], $this->loadMmGroups(self::WRITE_MM_TABLE, $recordUid));
        self::assertSame($expectedContext, $this->readColumn($recordUid, 'context'));
        self::assertSame(self::ORIGINAL_DESCRIPTION, $this->readColumn($recordUid, 'description'));

        if ($keptFields === []) {
            self::assertStringContainsString('the metadata change was reverted', $errorLog);

            return;
        }

        self::assertStringNotContainsString('was reverted', $errorLog);
        self::assertStringContainsString('was not reverted in full', $errorLog);
        self::assertStringContainsString('changed these fields since: ' . implode(', ', $keptFields) . '.', $errorLog);
    }

    /**
     * The secret starts with the read groups 10 and 11 and an empty context.
     *
     * @return array<string, array{array<string, int|string>, array<string, int|string>, bool, list<int>, string, list<string>}>
     */
    public static function laterEditProvider(): array
    {
        $addsGroup    = ['allowed_groups' => '10,11,12'];
        $removesGroup = ['allowed_groups' => '11'];
        $setsContext  = ['context' => 'failed_edit'];
        $laterContext = ['context' => 'later_edit'];

        return [
            'a group is added, then another is revoked'           => [$addsGroup, ['allowed_groups' => '11'], false, [11], '', ['allowed_groups']],
            'a group is added, then all are set anew'             => [$addsGroup, ['allowed_groups' => '11,12,13'], false, [11, 13], '', ['allowed_groups']],
            'a group is added, then removed again'                => [$addsGroup, ['allowed_groups' => '10,11'], false, [10, 11], '', ['allowed_groups']],
            'a group is removed, then the groups are set anew'    => [$removesGroup, ['allowed_groups' => '11,13'], false, [11, 13], '', ['allowed_groups']],
            'a group is removed, then the context is set'         => [$removesGroup, $laterContext, false, [10, 11], 'later_edit', []],
            'the context is set twice'                            => [$setsContext, $laterContext, false, [10, 11], 'later_edit', ['context']],
            'the context is set again while a value is stored'    => [[...$setsContext, 'secret_input' => 'new-value'], $laterContext, true, [10, 11], 'later_edit', ['context']],
            'the groups are saved unchanged, then one is revoked' => [[...$setsContext, 'allowed_groups' => self::READ_GROUPS], ['allowed_groups' => '11'], false, [11], '', []],
            'groups and context are set, then nothing is'         => [[...$addsGroup, ...$setsContext], [], false, [10, 11], '', []],
        ];
    }

    /**
     * Storing the value of the same edit writes the row again. That is no later
     * edit.
     * The value has an audit entry of its own, so it stays.
     */
    #[Test]
    public function theRollbackTakesTheWholeEditBackWhenItStoredAValueToo(): void
    {
        $this->verifiesAuditChain = true;

        $identifier = 'atomic_value_' . bin2hex(random_bytes(4));
        $recordUid  = $this->createRecord($identifier, self::ORIGINAL_DESCRIPTION);
        $this->updateAclGroups($recordUid, self::READ_GROUPS, '20');
        $this->saveRecord($recordUid, ['metadata' => '{"team": "a"}', 'context' => 'original']);

        $vault    = $this->get(VaultServiceInterface::class);
        $errorLog = $this->saveWithFailingAudit(
            $recordUid,
            [
                'description'    => self::CHANGED_DESCRIPTION,
                'context'        => 'failed_edit',
                'metadata'       => '{"team": "b"}',
                'allowed_groups' => '11,12',
                'write_groups'   => '',
                'secret_input'   => 'new-value',
            ],
            $vault,
            static fn (): null => null,
        );

        self::assertStringContainsString('the metadata change was reverted', $errorLog);
        self::assertSame([10, 11], $this->loadMmGroups(self::READ_MM_TABLE, $recordUid));
        self::assertSame([20], $this->loadMmGroups(self::WRITE_MM_TABLE, $recordUid));
        self::assertSame('2', $this->readColumn($recordUid, 'allowed_groups'));
        self::assertSame('1', $this->readColumn($recordUid, 'write_groups'));
        self::assertSame(self::ORIGINAL_DESCRIPTION, $this->readColumn($recordUid, 'description'));
        self::assertSame('original', $this->readColumn($recordUid, 'context'));
        self::assertSame('{"team": "a"}', $this->readColumn($recordUid, 'metadata'));
        self::assertSame('new-value', $vault->retrieve($identifier));
    }

    /**
     * Create path: DataHandler defers a new record's MM writes until after
     * every afterDatabaseOperations() hook has run, so the compensating
     * delete of the record happens BEFORE its relation rows are written.
     * Without the deferred purge, a reverted creation left MM rows pointing
     * at a uid that no longer exists.
     */
    #[Test]
    public function revertedRecordCreationLeavesNoOrphanedAclRelations(): void
    {
        $this->withBrokenAuditWrites(
            function (): void {
                $dataHandler = GeneralUtility::makeInstance(DataHandler::class);
                $dataHandler->start(
                    [
                        self::SECRET_TABLE => [
                            'NEW1' => [
                                'pid'         => 0,
                                'identifier'  => 'atomic_orphan_' . bin2hex(random_bytes(4)),
                                'description' => 'Value-less create with ACL groups',
                                // No secret_input: the hook itself audits this
                                // creation, so its failure triggers the hook's own
                                // compensating delete.
                                'allowed_groups' => self::READ_GROUPS,
                                'write_groups'   => '20',
                            ],
                        ],
                    ],
                    [],
                );
                $dataHandler->process_datamap();

                $recordUid = (int) ($dataHandler->substNEWwithIDs['NEW1'] ?? 0);
                self::assertGreaterThan(
                    0,
                    $recordUid,
                    'The record must have been inserted before being reverted.',
                );

                self::assertSame(
                    '',
                    $this->readColumn($recordUid, 'identifier'),
                    'The record creation must be reverted when its audit write fails.',
                );
                self::assertSame(
                    [],
                    $this->loadMmGroups(self::READ_MM_TABLE, $recordUid),
                    'A reverted creation must leave no orphaned read-tier relations.',
                );
                self::assertSame(
                    [],
                    $this->loadMmGroups(self::WRITE_MM_TABLE, $recordUid),
                    'A reverted creation must leave no orphaned write-tier relations.',
                );
            },
        );
    }

    /**
     * An edit that only swaps one group for another can reach the hook after the
     * write with an empty field array, because DataHandler drops a count column
     * that did not change. The revision advanced before the write still has to
     * advance again after it.
     */
    #[Test]
    public function anEditWhoseFieldArrayIsEmptyAfterTheWriteStillAdvancesTheRevisionTwice(): void
    {
        $recordUid = $this->createRecord('revision_swap_' . bin2hex(random_bytes(4)), 'Group swap');
        $before    = (int) $this->readColumn($recordUid, 'revision');

        $hook = $this->get(SecretTcaHook::class);
        self::assertInstanceOf(SecretTcaHook::class, $hook);
        $dataHandler = GeneralUtility::makeInstance(DataHandler::class);
        $dataHandler->start([], []);

        $fieldArray           = ['allowed_groups' => '11'];
        $dataHandler->datamap = [self::SECRET_TABLE => [$recordUid => $fieldArray]];
        $hook->processDatamap_postProcessFieldArray('update', self::SECRET_TABLE, $recordUid, $fieldArray, $dataHandler);
        self::assertSame($before + 1, (int) $this->readColumn($recordUid, 'revision'));

        $hook->processDatamap_afterDatabaseOperations('update', self::SECRET_TABLE, $recordUid, [], $dataHandler);

        self::assertSame($before + 2, (int) $this->readColumn($recordUid, 'revision'));
    }

    /**
     * Set both ACL group tiers through the real DataHandler while the audit
     * log is still healthy, so the edit is accepted and persisted.
     */
    private function renameRevisionColumn(string $from, string $to): void
    {
        $this->getConnectionPool()
            ->getConnectionForTable(self::SECRET_TABLE)
            ->executeStatement('ALTER TABLE ' . self::SECRET_TABLE . ' RENAME COLUMN ' . $from . ' TO ' . $to);
    }

    /**
     * Save through core with a hook whose audit write fails.
     *
     * @param array<string, int|string> $fields
     * @param Closure(): mixed          $beforeTheFailure runs inside the audit write
     *
     * @return string the error log of the save
     */
    private function saveWithFailingAudit(int $recordUid, array $fields, VaultServiceInterface $vault, Closure $beforeTheFailure): string
    {
        $audit = $this->createMock(AuditLogServiceInterface::class);
        $audit->expects(self::once())->method('log')->willReturnCallback(static function () use ($beforeTheFailure): never {
            $beforeTheFailure();

            throw new AuditWriteException('Audit failed', 1766732001);
        });

        // The next DataHandler run takes this instance, a run inside it the
        // hook of the container.
        GeneralUtility::addInstance(SecretTcaHook::class, new SecretTcaHook(
            $vault,
            $audit,
            $this->get(AccessControlServiceInterface::class),
            $this->get(SecretRepositoryInterface::class),
            $this->getConnectionPool(),
        ));
        $handler = GeneralUtility::makeInstance(DataHandler::class);
        $handler->start([self::SECRET_TABLE => [$recordUid => $fields]], []);
        $handler->process_datamap();

        /** @phpstan-ignore property.internal */
        return implode("\n", array_map(static fn (mixed $entry): string => is_scalar($entry) ? (string) $entry : '', $handler->errorLog));
    }

    /**
     * @param array<string, int|string> $fields
     */
    private function saveRecord(int $recordUid, array $fields): void
    {
        $handler = GeneralUtility::makeInstance(DataHandler::class);
        $handler->start([self::SECRET_TABLE => [$recordUid => $fields]], []);
        $handler->process_datamap();

        /** @phpstan-ignore property.internal */
        $errorLog = $handler->errorLog;
        self::assertSame([], $errorLog, 'This edit must succeed.');
    }

    private function updateAclGroups(int $recordUid, string $allowedGroups, string $writeGroups): void
    {
        $dataHandler = GeneralUtility::makeInstance(DataHandler::class);
        $dataHandler->start(
            [
                self::SECRET_TABLE => [
                    $recordUid => [
                        'allowed_groups' => $allowedGroups,
                        'write_groups'   => $writeGroups,
                    ],
                ],
            ],
            [],
        );
        $dataHandler->process_datamap();

        /** @phpstan-ignore property.internal */
        $errorLog = $dataHandler->errorLog;
        self::assertSame([], $errorLog, 'Seeding the ACL tiers must succeed without DataHandler errors.');
    }

    /**
     * Create a value-bearing secret record through the real DataHandler
     * (audit still healthy at this point).
     */
    private function createRecord(string $identifier, string $description): int
    {
        $dataHandler = GeneralUtility::makeInstance(DataHandler::class);
        $dataHandler->start(
            [
                self::SECRET_TABLE => [
                    'NEW1' => [
                        'pid'          => 0,
                        'identifier'   => $identifier,
                        'description'  => $description,
                        'secret_input' => 'atomicity-test-value',
                    ],
                ],
            ],
            [],
        );
        $dataHandler->process_datamap();

        $recordUid = $dataHandler->substNEWwithIDs['NEW1'] ?? 0;
        self::assertIsNumeric($recordUid);
        self::assertGreaterThan(0, (int) $recordUid);

        // assertSame([], ...) prints the offending entries itself on failure
        // (and sidesteps the v13 core stub typing errorLog as plain `array`,
        // which rejects implode()).
        /** @phpstan-ignore property.internal */
        $errorLog = $dataHandler->errorLog;
        self::assertSame([], $errorLog, 'Seeding must succeed without DataHandler errors.');

        return (int) $recordUid;
    }

    /**
     * Drop the audit table for a real failed write, then restore its original
     * schema before the framework reuses the database for the next test.
     *
     * @param callable(): void $assertRollback
     */
    private function withBrokenAuditWrites(callable $assertRollback): void
    {
        $connection    = $this->getConnectionPool()->getConnectionForTable(self::AUDIT_TABLE);
        $schemaManager = $connection->createSchemaManager();
        $table         = $schemaManager->introspectSchema()->getTable(self::AUDIT_TABLE);

        try {
            $connection->executeStatement('DROP TABLE ' . self::AUDIT_TABLE);
            $assertRollback();
        } finally {
            if (!$schemaManager->tablesExist([self::AUDIT_TABLE])) {
                $schemaManager->createTable($table);
            }
        }
    }

    /**
     * The secret's related group UIDs for one tier, in relation order — the
     * same `sorting` order `SecretRepository::loadGroupsForSecret()` reads
     * the effective ACL in.
     *
     * @return list<int>
     */
    private function loadMmGroups(string $mmTable, int $secretUid): array
    {
        $queryBuilder = $this->getConnectionPool()->getQueryBuilderForTable($mmTable);
        $queryBuilder->getRestrictions()->removeAll();
        $rows = $queryBuilder
            ->select('uid_foreign')
            ->from($mmTable)
            ->where($queryBuilder->expr()->eq(
                'uid_local',
                $queryBuilder->createNamedParameter($secretUid, Connection::PARAM_INT),
            ))
            ->orderBy('sorting', 'ASC')
            ->executeQuery()
            ->fetchAllAssociative();

        $groups = [];
        foreach ($rows as $row) {
            $groups[] = (int) $row['uid_foreign'];
        }

        return $groups;
    }

    private function countAuditEntries(string $identifier): int
    {
        $queryBuilder = $this->getConnectionPool()->getQueryBuilderForTable(self::AUDIT_TABLE);
        $queryBuilder->getRestrictions()->removeAll();

        return (int) $queryBuilder
            ->count('uid')
            ->from(self::AUDIT_TABLE)
            ->where($queryBuilder->expr()->eq('secret_identifier', $queryBuilder->createNamedParameter($identifier)))
            ->executeQuery()
            ->fetchOne();
    }

    private function readColumn(int $uid, string $column): string
    {
        $queryBuilder = $this->getConnectionPool()->getQueryBuilderForTable(self::SECRET_TABLE);
        $queryBuilder->getRestrictions()->removeAll();
        $value = $queryBuilder
            ->select($column)
            ->from(self::SECRET_TABLE)
            ->where($queryBuilder->expr()->eq('uid', $queryBuilder->createNamedParameter($uid, Connection::PARAM_INT)))
            ->executeQuery()
            ->fetchOne();
        // `encrypted_value` is `bytea` on PostgreSQL, which PDO returns as a stream.
        if (is_resource($value)) {
            $value = stream_get_contents($value);
        }

        return is_scalar($value) ? (string) $value : '';
    }
}
