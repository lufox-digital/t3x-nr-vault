<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Functional\Service;

use Closure;
use Netresearch\NrVault\Adapter\HashiCorpAdapter;
use Netresearch\NrVault\Adapter\LocalEncryptionAdapter;
use Netresearch\NrVault\Audit\AuditLogServiceInterface;
use Netresearch\NrVault\Configuration\ExtensionConfigurationInterface;
use Netresearch\NrVault\Crypto\EncryptionServiceInterface;
use Netresearch\NrVault\Domain\Model\Secret;
use Netresearch\NrVault\Domain\Repository\SecretRepositoryInterface;
use Netresearch\NrVault\Exception\AuditWriteException;
use Netresearch\NrVault\Exception\ConcurrentModificationException;
use Netresearch\NrVault\Http\VaultHttpClientFactoryInterface;
use Netresearch\NrVault\Security\AccessControlServiceInterface;
use Netresearch\NrVault\Service\VaultService;
use Netresearch\NrVault\Storage\ExternalStoreJournal;
use Netresearch\NrVault\Storage\InstallationMarker;
use Netresearch\NrVault\Tests\Functional\AbstractVaultFunctionalTestCase;
use Netresearch\NrVault\Tests\Functional\Fixtures\ConcurrentWriterHook;
use Netresearch\NrVault\Tests\Functional\Fixtures\DelegatingSecretRepository;
use Netresearch\NrVault\Tests\Functional\Fixtures\FileKvStore;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use Psr\Log\NullLogger;
use Throwable;
use TYPO3\CMS\Core\Database\ConnectionPool;
use TYPO3\CMS\Core\DataHandling\DataHandler;
use TYPO3\CMS\Core\Utility\GeneralUtility;

/**
 * #576: on an external storage adapter a write runs without the vault mutation
 * lock, so two writers of one secret can both read state S and both write a
 * state derived from S. The registry row carries a revision that every write
 * checks, and the loser must fail before it touches the external store.
 *
 * Each case is one process. The writer under test is held after its first read
 * of the secret (a hook in the KV double), and the other writer completes a
 * whole operation at that moment, through a second service on the same
 * database and the same KV file. The KV file logs the writer of every change,
 * so a case can assert that the loser changed nothing there.
 */
#[CoversClass(VaultService::class)]
#[CoversClass(HashiCorpAdapter::class)]
final class ExternalAdapterConcurrentWriteTest extends AbstractVaultFunctionalTestCase
{
    protected ?string $backendUserFixture = __DIR__ . '/Fixtures/be_users.csv';

    /** @var array<string, mixed> */
    protected array $extensionConfiguration = ['auditHmacEpoch' => 1];

    #[Test]
    public function aStoreThatReadItsSecretBeforeAnotherStoreCommittedIsRepeatedOnceOnTheCurrentState(): void
    {
        $identifier = 'concurrent_store';
        $this->seed($identifier);
        $other = $this->service('B');

        $loser = $this->service('A', afterFirstRead: static fn () => $other->store($identifier, 'b-value', ['description' => 'written by B']));
        $loser->store($identifier, 'a-value');

        self::assertSame('written by B', $this->row($identifier)->getDescription(), 'what the winner changed besides the value is kept');
        self::assertSame('a-value', $this->service('C')->retrieve($identifier), 'the repeated store sets its value');
    }

    #[Test]
    public function aStoreThatLosesTwiceIsRefusedAndWritesNothingExternal(): void
    {
        $identifier = 'concurrent_store_twice';
        $this->seed($identifier);
        $other = $this->service('B');
        $round = 0;

        $loser = $this->service('L1', afterFirstRead: static function () use ($other, $identifier, &$round): void {
            $other->store($identifier, 'b-value-' . ++$round, ['description' => 'written by B']);
        }, times: 2);
        $failure = $this->thrownBy(static fn () => $loser->store($identifier, 'a-value'));

        self::assertInstanceOf(ConcurrentModificationException::class, $failure, 'A second loss is not hidden');
        self::assertSame('written by B', $this->row($identifier)->getDescription());
        self::assertSame('b-value-2', $this->service('C')->retrieve($identifier));
        self::assertSame([], $this->changesBy('L1'), 'the loser changed nothing in the external store');
    }

    #[Test]
    public function aStoreThatIsOvertakenInsideACallerOwnedTransactionIsRefusedWithoutARepeat(): void
    {
        $identifier = 'concurrent_store_caller_transaction';
        $this->seed($identifier);
        $other = $this->service('B');

        $loser = $this->service('L4', afterFirstRead: static function () use ($other, $identifier): void {
            $other->store($identifier, 'b-value', ['description' => 'written by B']);
        });
        $connection = $this->get(ConnectionPool::class)->getConnectionForTable('tx_nrvault_secret');
        $connection->beginTransaction();

        try {
            $failure = $this->thrownBy(static fn () => $loser->store($identifier, 'a-value'));
        } finally {
            $connection->rollBack();
        }

        self::assertInstanceOf(ConcurrentModificationException::class, $failure, 'the refusal is thrown at once');
        self::assertSame([], $this->changesBy('L4'), 'nothing was repeated or written externally');
    }

    #[Test]
    public function aRotationThatReadItsSecretBeforeAnotherRotationCommittedIsRepeatedOnce(): void
    {
        $identifier = 'concurrent_rotate';
        $this->seed($identifier);
        $other = $this->service('B');

        $loser = $this->service('A', afterFirstRead: static fn () => $other->rotate($identifier, 'b-value'));
        $loser->rotate($identifier, 'a-value');

        self::assertSame(3, $this->row($identifier)->getVersion(), 'both rotations took a version');
        self::assertSame('a-value', $this->service('C')->retrieve($identifier));
    }

    #[Test]
    public function aRotationThatLosesTwiceIsRefused(): void
    {
        $identifier = 'concurrent_rotate_twice';
        $this->seed($identifier);
        $other = $this->service('B');
        $round = 0;

        $loser = $this->service('L2', afterFirstRead: static function () use ($other, $identifier, &$round): void {
            $other->rotate($identifier, 'b-value-' . ++$round);
        }, times: 2);
        $failure = $this->thrownBy(static fn () => $loser->rotate($identifier, 'a-value'));

        self::assertInstanceOf(ConcurrentModificationException::class, $failure);
        self::assertSame(3, $this->row($identifier)->getVersion(), 'the two winners took the versions');
        self::assertSame('b-value-2', $this->service('C')->retrieve($identifier));
        self::assertSame([], $this->changesBy('L2'));
    }

    #[Test]
    public function aStoreThatReadItsSecretBeforeItWasDeletedCreatesItAgainOnTheCurrentState(): void
    {
        $identifier = 'concurrent_delete';
        $this->seed($identifier);
        $other = $this->service('B');

        $loser = $this->service('A', afterFirstRead: static fn () => $other->delete($identifier));
        $loser->store($identifier, 'a-value');

        self::assertSame('a-value', $this->service('C')->retrieve($identifier), 'a store sets the value of a secret that is gone, as it would have after the delete');
    }

    #[Test]
    public function aStoreThatReadItsSecretBeforeItWasDisabledKeepsItDisabled(): void
    {
        $identifier = 'concurrent_disable';
        $this->seed($identifier);
        $other = $this->service('B');

        $loser = $this->service('A', afterFirstRead: static fn () => $other->setEnabled($identifier, false));
        $loser->store($identifier, 'a-value');

        self::assertTrue($this->row($identifier)->isHidden(), 'the secret stays disabled');
    }

    #[Test]
    public function aStoreThatLosesTwiceToAvailabilityChangesIsRefused(): void
    {
        $identifier = 'concurrent_disable_twice';
        $this->seed($identifier);
        $other = $this->service('B');
        $round = 0;

        $loser = $this->service('L3', afterFirstRead: static function () use ($other, $identifier, &$round): void {
            $other->setEnabled($identifier, ++$round % 2 === 0);
        }, times: 2);
        $failure = $this->thrownBy(static fn () => $loser->store($identifier, 'a-value'));

        self::assertInstanceOf(ConcurrentModificationException::class, $failure);
        self::assertSame([], $this->changesBy('L3'));
    }

    #[Test]
    public function aDeleteWhoseAuditEntryFailsIsTakenBackOnTheFallbackPath(): void
    {
        $identifier = 'fallback_delete';
        $this->seed($identifier);
        $service = $this->service('F', customRepository: true);

        $failure = $this->withoutAuditTable(static fn () => $service->delete($identifier));

        self::assertInstanceOf(AuditWriteException::class, $failure);
        self::assertTrue($this->service('C')->exists($identifier), 'the secret is back');
        self::assertSame('v0', $this->service('C')->retrieve($identifier), 'the key is back');
    }

    #[Test]
    public function aRotationWhoseAuditEntryFailsIsTakenBackOnTheFallbackPath(): void
    {
        $identifier = 'fallback_rotate';
        $this->seed($identifier);
        $service = $this->service('F', customRepository: true);

        $failure = $this->withoutAuditTable(static fn () => $service->rotate($identifier, 'rotated'));

        self::assertInstanceOf(AuditWriteException::class, $failure);
        self::assertSame(1, $this->row($identifier)->getVersion());
        self::assertSame('v0', $this->service('C')->retrieve($identifier));
    }

    #[Test]
    public function aStoreWhoseAuditEntryFailsIsTakenBackOnTheFallbackPath(): void
    {
        $identifier = 'fallback_store';
        $this->seed($identifier);
        $service = $this->service('F', customRepository: true);

        $failure = $this->withoutAuditTable(static fn () => $service->store($identifier, 'new-value'));

        self::assertInstanceOf(AuditWriteException::class, $failure);
        self::assertSame('v0', $this->service('C')->retrieve($identifier));
    }

    #[Test]
    public function aStoreThatReadItsSecretBeforeAFormEditThatOnlyReplacedAGroupKeepsTheGroup(): void
    {
        $identifier = 'concurrent_group_edit';
        $this->seed($identifier);
        $uid = (int) $this->row($identifier)->getUid();

        $groups = $this->get(ConnectionPool::class)->getConnectionForTable('be_groups');
        $groups->insert('be_groups', ['uid' => 91, 'pid' => 0, 'title' => 'first']);
        $groups->insert('be_groups', ['uid' => 92, 'pid' => 0, 'title' => 'second']);

        $edit = static function (string $group) use ($uid): void {
            $dataHandler = GeneralUtility::makeInstance(DataHandler::class);
            $dataHandler->start(['tx_nrvault_secret' => [$uid => ['allowed_groups' => $group]]], []);
            $dataHandler->process_datamap();
        };

        $edit('91');
        self::assertSame([91], $this->row($identifier)->getAllowedGroups(), 'the first group is set');
        $revisionBefore = $this->row($identifier)->getRevision();

        // The group count stays 1, so the column DataHandler writes does not change.
        $loser = $this->service('A', afterFirstRead: static fn () => $edit('92'));
        $loser->store($identifier, 'a-value');

        self::assertSame([92], $this->row($identifier)->getAllowedGroups(), 'the group the edit set is kept');
        self::assertGreaterThan($revisionBefore, $this->row($identifier)->getRevision(), 'the group change advanced the revision');
        self::assertSame('a-value', $this->service('C')->retrieve($identifier), 'the repeated store sets its value');
    }

    #[Test]
    public function aStoreThatReadItsSecretBeforeABackendFormEditIsRepeatedAndTheEditStays(): void
    {
        $identifier = 'concurrent_form_edit';
        $this->seed($identifier);
        $uid = (int) $this->row($identifier)->getUid();

        // A backend form edit goes through DataHandler and SecretTcaHook, not
        // through VaultService.
        $edit = static function () use ($uid): void {
            $dataHandler = GeneralUtility::makeInstance(DataHandler::class);
            $dataHandler->start(['tx_nrvault_secret' => [$uid => ['hidden' => 1]]], []);
            $dataHandler->process_datamap();
        };

        $loser = $this->service('A', afterFirstRead: $edit);
        $loser->store($identifier, 'a-value');

        self::assertTrue($this->row($identifier)->isHidden(), 'the edit stays');
    }

    #[Test]
    public function aStoreThatLosesTwiceToBackendFormEditsIsRefused(): void
    {
        $identifier = 'concurrent_form_edit_twice';
        $this->seed($identifier);
        $uid   = (int) $this->row($identifier)->getUid();
        $round = 0;

        $edit = static function () use ($uid, &$round): void {
            $dataHandler = GeneralUtility::makeInstance(DataHandler::class);
            $dataHandler->start(['tx_nrvault_secret' => [$uid => ['description' => 'edit ' . ++$round]]], []);
            $dataHandler->process_datamap();
        };

        $loser   = $this->service('L4', afterFirstRead: $edit, times: 2);
        $failure = $this->thrownBy(static fn () => $loser->store($identifier, 'a-value'));

        self::assertInstanceOf(ConcurrentModificationException::class, $failure);
        self::assertSame('edit 2', $this->row($identifier)->getDescription(), 'the edit stays');
        self::assertSame([], $this->changesBy('L4'));
    }

    #[Test]
    public function aStoreWhoseAuditEntryFailsIsTakenBackAndTheSecretCanBeWrittenAgain(): void
    {
        $identifier = 'compensated_store';
        $this->seed($identifier, 'seed value');
        $service = $this->service('A');

        $failure = $this->withoutAuditTable(static fn () => $service->store($identifier, 'new-value', ['description' => 'new description']));

        self::assertInstanceOf(AuditWriteException::class, $failure);
        self::assertSame('seed value', $this->row($identifier)->getDescription());
        self::assertSame('v0', $this->service('C')->retrieve($identifier), 'the value is back');

        $this->service('A')->store($identifier, 'v1');
        self::assertSame('v1', $this->service('C')->retrieve($identifier), 'the compensated secret accepts the next write');
    }

    #[Test]
    public function aRotationWhoseAuditEntryFailsIsTakenBackOnARepositoryThatAdvancesTheRevisionByMoreThanOne(): void
    {
        $identifier = 'wide_rotate';
        $this->seed($identifier);
        $service = $this->service('X2', customRepository: true, extraAdvance: 3);

        $failure = $this->withoutAuditTable(static fn () => $service->rotate($identifier, 'rotated'));

        self::assertInstanceOf(AuditWriteException::class, $failure);
        self::assertSame(1, $this->row($identifier)->getVersion());
        self::assertSame('v0', $this->service('C')->retrieve($identifier));
    }

    #[Test]
    public function aStoreWhoseAuditEntryFailsIsTakenBackOnARepositoryThatAdvancesTheRevisionByMoreThanOne(): void
    {
        $identifier = 'wide_store';
        $this->seed($identifier);
        $service = $this->service('X3', customRepository: true, extraAdvance: 3);

        $failure = $this->withoutAuditTable(static fn () => $service->store($identifier, 'new-value'));

        self::assertInstanceOf(AuditWriteException::class, $failure);
        self::assertSame('v0', $this->service('C')->retrieve($identifier));
    }

    #[Test]
    public function aBackendFormEditAdvancesTheRevisionOnceAfterDataHandlerWrites(): void
    {
        $identifier = 'form_edit_revision';
        $this->seed($identifier);
        $uid    = (int) $this->row($identifier)->getUid();
        $before = $this->row($identifier)->getRevision();

        $dataHandler = GeneralUtility::makeInstance(DataHandler::class);
        $dataHandler->start(['tx_nrvault_secret' => [$uid => ['description' => 'edited in the form']]], []);
        $dataHandler->process_datamap();

        self::assertSame('edited in the form', $this->row($identifier)->getDescription());
        self::assertSame($before + 1, $this->row($identifier)->getRevision(), 'advanced exactly once');
        /** @phpstan-ignore property.internal */
        self::assertSame([], $dataHandler->errorLog, 'no conflict is reported');
    }

    #[Test]
    public function aBackendFormEditThatAnotherWriterOvertookIsAuditedAndStoresNoValue(): void
    {
        $identifier = 'form_edit_overtaken';
        $this->seed($identifier);
        $uid    = (int) $this->row($identifier)->getUid();
        $before = $this->row($identifier)->getRevision();

        ConcurrentWriterHook::$competeOn = [$uid];
        /** @phpstan-ignore offsetAccess.nonOffsetAccessible, offsetAccess.nonOffsetAccessible, offsetAccess.nonOffsetAccessible, offsetAccess.nonOffsetAccessible */
        $GLOBALS['TYPO3_CONF_VARS']['SC_OPTIONS']['t3lib/class.t3lib_tcemain.php']['processDatamapClass'][] = ConcurrentWriterHook::class;
        GeneralUtility::addInstance(ConcurrentWriterHook::class, new ConcurrentWriterHook($this->get(ConnectionPool::class)));

        $dataHandler = GeneralUtility::makeInstance(DataHandler::class);
        $dataHandler->start(['tx_nrvault_secret' => [$uid => ['description' => 'edited in the form', 'secret_input' => 'from-the-form']]], []);
        $dataHandler->process_datamap();

        self::assertSame($before + 2, $this->row($identifier)->getRevision(), 'the other write advanced it once, the conflict once more');
        self::assertSame('v0', $this->service('C')->retrieve($identifier), 'the submitted value is not stored');
        /** @phpstan-ignore property.internal */
        $log = $dataHandler->errorLog;
        self::assertStringContainsString('changed by another process', implode(' | ', array_map(static fn (mixed $entry): string => is_string($entry) ? $entry : '', $log)));
        self::assertSame(
            1,
            $this->get(ConnectionPool::class)->getConnectionForTable('tx_nrvault_audit_log')
                ->count('*', 'tx_nrvault_audit_log', ['secret_identifier' => $identifier, 'action' => 'metadata_update', 'success' => 1]),
            'the conflict is audited',
        );
    }

    #[Test]
    public function aBackendFormSaveOfTwoSecretsAdvancesEachRevisionOnce(): void
    {
        $this->seed('multi_a');
        $this->seed('multi_b');
        $uidA    = (int) $this->row('multi_a')->getUid();
        $uidB    = (int) $this->row('multi_b')->getUid();
        $beforeA = $this->row('multi_a')->getRevision();
        $beforeB = $this->row('multi_b')->getRevision();

        $dataHandler = GeneralUtility::makeInstance(DataHandler::class);
        $dataHandler->start(['tx_nrvault_secret' => [
            $uidA => ['description' => 'edited a'],
            $uidB => ['description' => 'edited b'],
        ]], []);
        $dataHandler->process_datamap();

        self::assertSame('edited a', $this->row('multi_a')->getDescription());
        self::assertSame('edited b', $this->row('multi_b')->getDescription());
        self::assertSame($beforeA + 1, $this->row('multi_a')->getRevision());
        self::assertSame($beforeB + 1, $this->row('multi_b')->getRevision());
    }

    #[Test]
    public function aRotationWhoseAuditEntryFailsIsTakenBack(): void
    {
        $identifier = 'compensated_rotate';
        $this->seed($identifier);
        $service = $this->service('A');

        $failure = $this->withoutAuditTable(static fn () => $service->rotate($identifier, 'rotated'));

        self::assertInstanceOf(AuditWriteException::class, $failure);
        self::assertSame(1, $this->row($identifier)->getVersion());
        self::assertSame('v0', $this->service('C')->retrieve($identifier));
    }

    #[Test]
    public function aDeleteWhoseAuditEntryFailsIsTakenBack(): void
    {
        $identifier = 'compensated_delete';
        $this->seed($identifier);
        $service = $this->service('A');

        $failure = $this->withoutAuditTable(static fn () => $service->delete($identifier));

        self::assertInstanceOf(AuditWriteException::class, $failure);
        self::assertTrue($this->service('C')->exists($identifier), 'the secret is back');
        self::assertSame('v0', $this->service('C')->retrieve($identifier));
    }

    private function seed(string $identifier, string $description = ''): void
    {
        $this->service('seed')->store($identifier, 'v0', ['description' => $description]);
    }

    /**
     * A vault service on the external adapter, as another PHP process would
     * have it: the same database, the same KV file, a journal of its own.
     *
     * @param (Closure():void)|null $afterFirstRead   runs after the first read of the KV store, $times times in all
     * @param int                   $extraAdvance     makes the custom repository advance the revision that many steps more after a save, and report it
     * @param bool                  $customRepository wraps the repository, so the adapter writes Vault first and the row second
     */
    private function service(string $writer, ?Closure $afterFirstRead = null, bool $customRepository = false, int $times = 1, int $extraAdvance = 0): VaultService
    {
        $hook = null;
        if ($afterFirstRead instanceof Closure) {
            // A store or rotation reads the KV store twice per attempt, so the
            // other writer commits after the first read of each of the first $times attempts.
            $reads = 0;
            $hook  = static function () use (&$reads, $afterFirstRead, $times): void {
                if ($reads++ % 2 === 0 && intdiv($reads - 1, 2) < $times) {
                    $afterFirstRead();
                }
            };
        }

        $registry = $customRepository
            ? new LocalEncryptionAdapter(new DelegatingSecretRepository($this->get(SecretRepositoryInterface::class), $this->get(ConnectionPool::class), $extraAdvance))
            : $this->get(LocalEncryptionAdapter::class);
        $adapter = new HashiCorpAdapter(
            $registry,
            new FileKvStore($this->kvFile(), $writer, afterRead: $hook),
            $this->get(ExtensionConfigurationInterface::class),
            $this->get(InstallationMarker::class),
            /** @phpstan-ignore new.internalClass */
            new ExternalStoreJournal(),
            new NullLogger(),
        );

        return new VaultService(
            $adapter,
            $this->get(EncryptionServiceInterface::class),
            $this->get(AccessControlServiceInterface::class),
            $this->get(AuditLogServiceInterface::class),
            $this->get(ExtensionConfigurationInterface::class),
            $this->get(VaultHttpClientFactoryInterface::class),
        );
    }

    private function kvFile(): string
    {
        return $this->instancePath . '/kv-store.json';
    }

    /**
     * @return list<string> the changes one writer made in the KV file
     */
    private function changesBy(string $writer): array
    {
        return array_values(array_filter(
            (new FileKvStore($this->kvFile(), 'test'))->changes(),
            static fn (string $change): bool => str_starts_with($change, $writer . ':'),
        ));
    }

    private function row(string $identifier): Secret
    {
        $row = $this->get(SecretRepositoryInterface::class)->findByIdentifierIncludingDisabled($identifier);
        self::assertNotNull($row, 'the registry row exists');

        return $row;
    }

    /**
     * @param callable():mixed $action
     */
    private function thrownBy(callable $action): ?Throwable
    {
        try {
            $action();
        } catch (Throwable $e) {
            return $e;
        }

        return null;
    }

    /**
     * Every audit write fails while the table is gone, as in the AWS tests.
     */
    /**
     * @param callable():mixed $action
     */
    private function withoutAuditTable(callable $action): ?Throwable
    {
        $connection = $this->get(ConnectionPool::class)->getConnectionForTable('tx_nrvault_secret');
        $schema     = $connection->createSchemaManager();
        $table      = $schema->introspectSchema()->getTable('tx_nrvault_audit_log');
        $schema->dropTable('tx_nrvault_audit_log');

        try {
            return $this->thrownBy($action);
        } finally {
            $schema->createTable($table);
        }
    }
}
