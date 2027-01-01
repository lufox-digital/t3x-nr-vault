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
use Netresearch\NrVault\Exception\SecretNotFoundException;
use Netresearch\NrVault\Http\VaultHttpClientFactoryInterface;
use Netresearch\NrVault\Security\AccessControlServiceInterface;
use Netresearch\NrVault\Service\VaultService;
use Netresearch\NrVault\Storage\ExternalStoreJournal;
use Netresearch\NrVault\Storage\InstallationMarker;
use Netresearch\NrVault\Tests\Functional\AbstractVaultFunctionalTestCase;
use Netresearch\NrVault\Tests\Functional\Fixtures\FileKvStore;
use Netresearch\NrVault\Tests\Functional\Fixtures\RevisionProbeDataHandlerHook;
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
    public function aStoreThatReadItsSecretBeforeAnotherStoreCommittedIsRefusedAndWritesNothingExternal(): void
    {
        $identifier = 'concurrent_store';
        $this->seed($identifier);
        $other = $this->service('B');

        $loser   = $this->service('A', afterFirstRead: static fn () => $other->store($identifier, 'b-value', ['description' => 'written by B']));
        $failure = $this->thrownBy(static fn () => $loser->store($identifier, 'a-value'));

        self::assertNotNull($failure, 'A store that was overtaken must be refused, not silently applied');
        self::assertInstanceOf(ConcurrentModificationException::class, $failure);
        self::assertSame('written by B', $this->row($identifier)->getDescription(), 'the description of the winner is kept');
        self::assertSame('b-value', $this->service('C')->retrieve($identifier));
        self::assertSame([], $this->changesBy('A'), 'the loser changed nothing in the external store');
    }

    #[Test]
    public function aRotationThatReadItsSecretBeforeAnotherRotationCommittedIsRefused(): void
    {
        $identifier = 'concurrent_rotate';
        $this->seed($identifier);
        $other = $this->service('B');

        $loser   = $this->service('A', afterFirstRead: static fn () => $other->rotate($identifier, 'b-value'));
        $failure = $this->thrownBy(static fn () => $loser->rotate($identifier, 'a-value'));

        self::assertNotNull($failure, 'A rotation that was overtaken must be refused');
        self::assertInstanceOf(ConcurrentModificationException::class, $failure);
        self::assertSame(2, $this->row($identifier)->getVersion(), 'one rotation took the version, the other did not repeat it');
        self::assertSame('b-value', $this->service('C')->retrieve($identifier));
        self::assertSame([], $this->changesBy('A'));
    }

    #[Test]
    public function aStoreThatReadItsSecretBeforeItWasDeletedDoesNotBringTheSecretBack(): void
    {
        $identifier = 'concurrent_delete';
        $this->seed($identifier);
        $other = $this->service('B');

        $loser   = $this->service('A', afterFirstRead: static fn () => $other->delete($identifier));
        $failure = $this->thrownBy(static fn () => $loser->store($identifier, 'a-value'));

        self::assertNotNull($failure, 'A store that was overtaken by a delete must be refused');
        self::assertInstanceOf(ConcurrentModificationException::class, $failure);
        self::assertFalse($this->service('C')->exists($identifier), 'the delete holds');
        self::assertSame([], $this->changesBy('A'));
    }

    #[Test]
    public function aDeleteThatReadItsSecretBeforeAnotherStoreCommittedIsRefusedAndTheSecretStays(): void
    {
        $identifier = 'concurrent_store_then_delete';
        $this->seed($identifier);
        $other = $this->service('B');

        $loser   = $this->service('A', afterFirstRead: static fn () => $other->store($identifier, 'b-value'));
        $failure = $this->thrownBy(static fn () => $loser->delete($identifier));

        self::assertNotNull($failure, 'A delete that was overtaken must be refused');
        self::assertInstanceOf(ConcurrentModificationException::class, $failure);
        self::assertSame('b-value', $this->service('C')->retrieve($identifier), 'the newer value is not deleted');
        self::assertSame([], $this->changesBy('A'));
    }

    /**
     * Both rows are at revision 0, so only the uid tells them apart.
     */
    #[Test]
    public function aDeleteThatReadItsSecretBeforeItWasCreatedAgainLeavesTheNewOne(): void
    {
        $identifier = 'concurrent_create_again';
        $this->seed($identifier);
        $read  = $this->row($identifier);
        $other = $this->service('B');

        $loser = $this->service('A', afterFirstRead: static function () use ($other, $identifier): void {
            $other->delete($identifier);
            $other->store($identifier, 'b-value');
        });
        $failure = $this->thrownBy(static fn () => $loser->delete($identifier));

        self::assertInstanceOf(SecretNotFoundException::class, $failure, 'The secret that was read is gone');
        self::assertNotSame($read->getUid(), $this->row($identifier)->getUid());
        self::assertSame($read->getRevision(), $this->row($identifier)->getRevision());
        self::assertSame('b-value', $this->service('C')->retrieve($identifier));
        self::assertSame([], $this->changesBy('A'));
        self::assertTrue($this->get(AuditLogServiceInterface::class)->verifyHashChain()->isValid());
    }

    #[Test]
    public function aStoreThatReadItsSecretBeforeItWasDisabledIsRefused(): void
    {
        $identifier = 'concurrent_disable';
        $this->seed($identifier);
        $other = $this->service('B');

        $loser   = $this->service('A', afterFirstRead: static fn () => $other->setEnabled($identifier, false));
        $failure = $this->thrownBy(static fn () => $loser->store($identifier, 'a-value'));

        self::assertNotNull($failure, 'A store that was overtaken by an availability change must be refused');
        self::assertInstanceOf(ConcurrentModificationException::class, $failure);
        self::assertTrue($this->row($identifier)->isHidden(), 'the secret stays disabled');
        self::assertSame([], $this->changesBy('A'));
    }

    #[Test]
    public function aStoreThatReadItsSecretBeforeABackendFormEditIsRefusedAndTheEditStays(): void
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

        $loser   = $this->service('A', afterFirstRead: $edit);
        $failure = $this->thrownBy(static fn () => $loser->store($identifier, 'a-value'));

        self::assertInstanceOf(ConcurrentModificationException::class, $failure, 'A store that was overtaken by a form edit must be refused');
        self::assertTrue($this->row($identifier)->isHidden(), 'the secret stays disabled');
        self::assertSame([], $this->changesBy('A'));
    }

    /**
     * DataHandler writes the row between its pre-process and its after-database
     * hooks. A store that read before the edit and writes inside that gap would
     * pass a revision that only the after-hook advances, so the hook advances
     * it before the write too (#576). The remaining window, a store that reads
     * between the two advances, is tracked in #670.
     */
    #[Test]
    public function aFormEditAdvancesTheRevisionBeforeItWritesTheRow(): void
    {
        $identifier = 'form_edit_order';
        $this->seed($identifier);
        $before = $this->row($identifier)->getRevision();
        $uid    = (int) $this->row($identifier)->getUid();

        $original = $GLOBALS['TYPO3_CONF_VARS'];
        self::assertIsArray($original);
        $options = $original['SC_OPTIONS'];
        self::assertIsArray($options);
        $dataHandling = $options['t3lib/class.t3lib_tcemain.php'];
        self::assertIsArray($dataHandling);
        $handlers = $dataHandling['processDatamapClass'];
        self::assertIsArray($handlers);
        $handlers[]                               = RevisionProbeDataHandlerHook::class;
        $dataHandling['processDatamapClass']      = $handlers;
        $options['t3lib/class.t3lib_tcemain.php'] = $dataHandling;
        $original['SC_OPTIONS']                   = $options;
        $GLOBALS['TYPO3_CONF_VARS']               = $original;
        GeneralUtility::addInstance(RevisionProbeDataHandlerHook::class, new RevisionProbeDataHandlerHook($this->get(ConnectionPool::class)));
        RevisionProbeDataHandlerHook::$revisionAtWrite = null;

        try {
            $dataHandler = GeneralUtility::makeInstance(DataHandler::class);
            $dataHandler->start(['tx_nrvault_secret' => [$uid => ['hidden' => 1]]], []);
            $dataHandler->process_datamap();
        } finally {
            $GLOBALS['TYPO3_CONF_VARS'] = $original;
        }

        self::assertSame($before + 1, RevisionProbeDataHandlerHook::$revisionAtWrite, 'the revision moved before the row was written');
        self::assertSame($before + 2, $this->row($identifier)->getRevision(), 'and again after it');
    }

    /**
     * The valueless path reads and destroys the external value before the row
     * is written, so it must compare the revision first like every other write.
     */
    #[Test]
    public function aValuelessStoreThatReadItsSecretBeforeAnotherStoreIsRefusedAndKeepsTheNewerValue(): void
    {
        $identifier = 'concurrent_valueless';
        $this->seed($identifier);
        $stale = $this->row($identifier);
        $this->service('B')->store($identifier, 'b-value');

        $valueless = new Secret(identifier: $identifier, uid: $stale->getUid(), adapter: 'hashicorp', revision: $stale->getRevision());
        $adapter   = $this->adapter('A');
        $failure   = $this->thrownBy(static fn (): Secret => $adapter->store($valueless));

        self::assertInstanceOf(ConcurrentModificationException::class, $failure, 'A valueless store that was overtaken must be refused');
        self::assertSame([], $this->changesBy('A'));
        self::assertSame('b-value', $this->service('C')->retrieve($identifier));
    }

    #[Test]
    public function aRefusedWriteCanBeRepeatedOnTheCurrentState(): void
    {
        $identifier = 'concurrent_retry';
        $this->seed($identifier);
        $other = $this->service('B');

        $loser = $this->service('A', afterFirstRead: static fn () => $other->store($identifier, 'b-value'));
        $this->thrownBy(static fn () => $loser->store($identifier, 'a-value'));

        $this->service('A')->store($identifier, 'a-value');

        self::assertSame('a-value', $this->service('C')->retrieve($identifier));
        self::assertSame(1, $this->row($identifier)->getVersion());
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
     * @param (Closure():void)|null $afterFirstRead runs once, after the first read of the KV store
     */
    private function service(string $writer, ?Closure $afterFirstRead = null): VaultService
    {
        $hook = null;
        if ($afterFirstRead instanceof Closure) {
            $hook = static function () use (&$afterFirstRead): void {
                $run = $afterFirstRead;
                // Once: the writer under test reads again, and the other writer reads inside its own operation.
                $afterFirstRead = null;
                if ($run instanceof Closure) {
                    $run();
                }
            };
        }

        return new VaultService(
            $this->adapter($writer, $hook),
            $this->get(EncryptionServiceInterface::class),
            $this->get(AccessControlServiceInterface::class),
            $this->get(AuditLogServiceInterface::class),
            $this->get(ExtensionConfigurationInterface::class),
            $this->get(VaultHttpClientFactoryInterface::class),
            // As the container wires it: the revision fallback must not
            // weaken the check for an adapter that tracks revisions.
            secretRepository: $this->get(SecretRepositoryInterface::class),
        );
    }

    /**
     * @param (Closure():void)|null $afterRead
     */
    private function adapter(string $writer, ?Closure $afterRead = null): HashiCorpAdapter
    {
        return new HashiCorpAdapter(
            $this->get(LocalEncryptionAdapter::class),
            new FileKvStore($this->kvFile(), $writer, afterRead: $afterRead),
            $this->get(ExtensionConfigurationInterface::class),
            $this->get(InstallationMarker::class),
            /** @phpstan-ignore new.internalClass */
            new ExternalStoreJournal(),
            new NullLogger(),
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
