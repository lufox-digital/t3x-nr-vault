<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Functional\Storage\Aws;

use Doctrine\DBAL\Exception as DbalException;
use Doctrine\DBAL\Exception\UniqueConstraintViolationException;
use Netresearch\NrVault\Adapter\AwsSecretsManagerAdapter;
use Netresearch\NrVault\Adapter\LocalEncryptionAdapter;
use Netresearch\NrVault\Configuration\ExtensionConfigurationInterface;
use Netresearch\NrVault\Crypto\MasterKeyProviderInterface;
use Netresearch\NrVault\Domain\Model\Secret;
use Netresearch\NrVault\Domain\Repository\SecretRepository;
use Netresearch\NrVault\Exception\AwsSecretsManagerException;
use Netresearch\NrVault\Exception\SecretAlreadyExistsException;
use Netresearch\NrVault\Storage\Aws\AwsSecretStoreInterface;
use Netresearch\NrVault\Storage\ExternalStoreJournal;
use Netresearch\NrVault\Storage\InstallationMarker;
use Netresearch\NrVault\Tests\Functional\AbstractVaultFunctionalTestCase;
use Netresearch\NrVault\Tests\Support\SimulatedFailureException;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\MockObject\MockObject;
use Psr\Log\LoggerInterface;

/**
 * A real registry and an AWS boundary that cannot repair a published write.
 */
#[CoversClass(AwsSecretsManagerAdapter::class)]
#[CoversClass(LocalEncryptionAdapter::class)]
#[CoversClass(SecretRepository::class)]
final class AwsRegistryWriteTest extends AbstractVaultFunctionalTestCase
{
    private const NAME = 'registry_first';

    private const REFERENCE = 'eu-central-1:typo3/registry_first';

    private const AWS_REFUSAL_REACHES_CALLER = 'AWS refusal must reach the caller.';

    private const TAKEN_IDENTIFIER_REJECTED = 'The registry must reject the taken identifier.';

    protected ?string $backendUserFixture = __DIR__ . '/../../Service/Fixtures/be_users.csv';

    private SecretRepository $registry;

    private AwsSecretStoreInterface&MockObject $aws;

    private AwsSecretsManagerAdapter $adapter;

    private ExternalStoreJournal $journal;

    private LoggerInterface&MockObject $logger;

    protected function setUp(): void
    {
        parent::setUp();

        $this->registry = new SecretRepository($this->getConnectionPool());
        $this->aws      = $this->createMock(AwsSecretStoreInterface::class);
        $this->journal  = new ExternalStoreJournal();
        $this->logger   = $this->createMock(LoggerInterface::class);
        $this->aws->method('reference')->willReturn(self::REFERENCE);
        $this->aws->method('read')->willReturn(['identifier' => self::NAME, 'format' => 1]);
        $this->adapter = new AwsSecretsManagerAdapter(
            new LocalEncryptionAdapter($this->registry),
            $this->aws,
            $this->get(ExtensionConfigurationInterface::class),
            new InstallationMarker($this->get(MasterKeyProviderInterface::class)),
            $this->journal,
            $this->logger,
        );
    }

    #[Test]
    public function aRejectedRegistryInsertCannotPublishOverAnExistingAwsVersion(): void
    {
        $this->seedRow();
        $this->logger->expects(self::never())->method('critical');
        $this->aws->expects(self::never())->method('write');
        $this->aws->expects(self::never())->method('create');
        $this->aws->expects(self::never())->method('restoreIfCurrent');

        // The name is already bound to AWS, but this request has no UID.
        // On the AWS-first path it wrote a version before the unique key failed.
        try {
            $this->adapter->store($this->replacement(null));
            self::fail('The registry must reject the duplicate identifier.');
        } catch (UniqueConstraintViolationException) {
            self::assertNull($this->journal->take('aws', self::NAME));
            self::assertNotNull($this->registry->standaloneWriteConnection());
        }
    }

    #[Test]
    public function aRefusedAwsWriteRollsBackTheRowAndBothGroupTiers(): void
    {
        $existing = $this->seedRow();
        $this->logger->expects(self::never())->method('critical');
        $this->aws->expects(self::once())->method('write')->willReturnCallback(function (): never {
            self::assertNull($this->registry->standaloneWriteConnection());
            $this->assertRegistryState('new', [3], [4]);

            throw new SimulatedFailureException('AWS refused the write', 9864394461);
        });

        try {
            $this->adapter->store($this->replacement($existing->getUid()));
            self::fail(self::AWS_REFUSAL_REACHES_CALLER);
        } catch (SimulatedFailureException) {
            $this->assertRegistryState('old', [1], [2]);
            self::assertNull($this->journal->take('aws', self::NAME));
            self::assertNotNull($this->registry->standaloneWriteConnection());
        }
    }

    #[Test]
    public function aLostAwsResponseRollsBackTheRegistryAndRequestsReconciliation(): void
    {
        $existing = $this->seedRow();
        $failure  = AwsSecretsManagerException::transportFailure('PutSecretValue', 'connection lost');
        $this->aws->expects(self::once())->method('write')->willThrowException($failure);
        $this->logger->expects(self::once())->method('critical')->with(
            self::stringContains('AWS write outcome uncertain'),
            ['secret' => self::NAME],
        );

        try {
            $this->adapter->store($this->replacement($existing->getUid()));
            self::fail('An uncertain AWS write must reach the caller.');
        } catch (AwsSecretsManagerException $e) {
            self::assertSame($failure, $e);
            $this->assertRegistryState('old', [1], [2]);
            self::assertNull($this->journal->take('aws', self::NAME));
        }
    }

    #[Test]
    public function aCommitFailureIdentifiesThePublishedVersionWithoutOverwritingIt(): void
    {
        $existing   = $this->seedRow();
        $connection = $this->registry->standaloneWriteConnection();
        self::assertNotNull($connection);
        $this->aws->expects(self::never())->method('restoreIfCurrent');
        $this->aws->expects(self::once())->method('write')->willReturnCallback(static function () use ($connection): string {
            // Exercise a failed final commit after AWS accepted the write.
            $connection->setRollbackOnly();

            return 'published-version';
        });
        $this->logger->expects(self::once())->method('critical')->with(
            self::stringContains('registry commit uncertain'),
            ['secret' => self::NAME, 'publishedVersionId' => 'published-version'],
        );

        try {
            $this->adapter->store($this->replacement($existing->getUid()));
            self::fail('The failed commit must reach the caller.');
        } catch (DbalException) {
            self::assertNull($this->journal->take('aws', self::NAME));
            self::assertFalse($connection->isConnected());
        }
    }

    #[Test]
    public function aJournalWithoutAVersionCannotAuthorizeDeletingThePointer(): void
    {
        $this->seedRow();
        $this->journal->remember('aws', self::NAME, null, null);
        $this->logger->expects(self::never())->method('critical');
        $this->aws->expects(self::never())->method('destroyIfCurrent');

        try {
            $this->adapter->compensateCreate(self::NAME);
            self::fail('An incomplete journal must fail compensation.');
        } catch (AwsSecretsManagerException $e) {
            self::assertSame(1794500008, $e->getCode());
            $this->assertRegistryState('old', [1], [2]);
        }
    }

    #[Test]
    public function aSuccessfulUpdateCommitsThePointerAndRetainsTheAuditJournal(): void
    {
        $existing = $this->seedRow();
        $this->logger->expects(self::never())->method('critical');
        $this->aws->expects(self::once())->method('write')->willReturn('new-version');
        $saved = $this->adapter->store($this->replacement($existing->getUid()));

        self::assertSame('ciphertext', $saved->getEncryptedValue());
        self::assertNotNull($this->registry->standaloneWriteConnection());
        $this->assertRegistryState('new', [3], [4]);
        $entry = $this->journal->take('aws', self::NAME);
        self::assertSame('new-version', $entry['version'] ?? null);
        self::assertSame(self::NAME, $entry['previous']['identifier'] ?? null);
    }

    #[Test]
    public function anUpdateKeepsMetadataThatCannotBeWrittenBack(): void
    {
        $this->seedRow();
        $connection = $this->getConnectionPool()->getConnectionForTable('tx_nrvault_secret');
        $connection->update('tx_nrvault_secret', ['metadata' => '{"weight":1e999}'], ['identifier' => self::NAME]);
        $existing = $this->registry->findByIdentifier(self::NAME);
        self::assertNotNull($existing);
        $this->aws->expects(self::once())->method('write')->willReturn('new-version');

        $this->adapter->store($this->replacement($existing->getUid())->withMetadata($existing->getMetadata())->over($existing));

        $this->assertRegistryState('new', [3], [4]);
        self::assertSame('{"weight":1e999}', $connection->select(['metadata'], 'tx_nrvault_secret', ['identifier' => self::NAME])->fetchOne());
    }

    #[Test]
    public function aCreateOfATakenIdentifierNeverReachesAws(): void
    {
        $this->seedRow();
        $this->expectNoAwsChange();

        try {
            $this->adapter->create($this->replacement(null));
            self::fail(self::TAKEN_IDENTIFIER_REJECTED);
        } catch (SecretAlreadyExistsException) {
            $this->assertRegistryState('old', [1], [2]);
            self::assertNull($this->journal->take('aws', self::NAME));
        }
    }

    /**
     * `store()` publishes to AWS before the row when the caller owns the
     * transaction. A create must not: the name may carry the value of the
     * secret that holds the identifier.
     */
    #[Test]
    public function aCreateOfATakenIdentifierInACallersTransactionNeverReachesAws(): void
    {
        $this->seedRow();
        $this->expectNoAwsChange();
        $connection = $this->registry->standaloneWriteConnection();
        self::assertNotNull($connection);

        $connection->beginTransaction();

        try {
            $this->adapter->create($this->replacement(null));
            self::fail(self::TAKEN_IDENTIFIER_REJECTED);
        } catch (SecretAlreadyExistsException) {
            $connection->rollBack();
            $this->assertRegistryState('old', [1], [2]);
        }
    }

    #[Test]
    public function aCreateWhoseAwsWriteFailsLeavesNoRow(): void
    {
        $this->logger->expects(self::never())->method('critical');
        $this->aws->expects(self::once())->method('create')->willReturnCallback(function (): never {
            $this->assertRegistryState('new', [3], [4]);

            throw new SimulatedFailureException('AWS refused the create', 9864394462);
        });

        try {
            $this->adapter->create($this->replacement(null));
            self::fail(self::AWS_REFUSAL_REACHES_CALLER);
        } catch (SimulatedFailureException) {
            self::assertNull($this->registry->findByIdentifierIncludingDisabled(self::NAME));
            self::assertNull($this->journal->take('aws', self::NAME));
            self::assertNotNull($this->registry->standaloneWriteConnection());
        }
    }

    #[Test]
    public function aCreateWhoseCommitFailsIdentifiesThePublishedVersion(): void
    {
        $connection = $this->registry->standaloneWriteConnection();
        self::assertNotNull($connection);
        $this->aws->expects(self::never())->method('destroyIfCurrent');
        $this->aws->expects(self::once())->method('create')->willReturnCallback(static function () use ($connection): string {
            $connection->setRollbackOnly();

            return 'published-version';
        });
        $this->logger->expects(self::once())->method('critical')->with(
            self::stringContains('registry commit uncertain'),
            ['secret' => self::NAME, 'publishedVersionId' => 'published-version'],
        );

        try {
            $this->adapter->create($this->replacement(null));
            self::fail('The failed commit must reach the caller.');
        } catch (DbalException) {
            self::assertNull($this->journal->take('aws', self::NAME));
            self::assertFalse($connection->isConnected());
        }
    }

    #[Test]
    public function aSuccessfulCreateCommitsThePointerAndRetainsTheAuditJournal(): void
    {
        $this->aws->expects(self::once())->method('create')->willReturn('first-version');

        $saved = $this->adapter->create($this->replacement(null));

        self::assertNotNull($saved->getUid());
        self::assertSame('ciphertext', $saved->getEncryptedValue());
        $this->assertRegistryState('new', [3], [4]);
        self::assertSame(
            ['previous' => null, 'version' => 'first-version'],
            $this->journal->take('aws', self::NAME),
        );
    }

    /**
     * Without a transaction of its own the adapter removes the row again. A
     * soft delete would collide with an earlier deleted row of the same
     * identifier on the unique key over identifier and deleted.
     */
    #[Test]
    public function aCreateWhoseAwsWriteFailsInACallersTransactionRemovesItsRowBesideADeletedOne(): void
    {
        $this->registry->delete($this->seedRow());
        $this->logger->expects(self::never())->method('critical');
        $this->aws->expects(self::once())->method('create')->willThrowException(
            new SimulatedFailureException('AWS refused the create', 9864394463),
        );
        $connection = $this->registry->standaloneWriteConnection();
        self::assertNotNull($connection);

        $connection->beginTransaction();

        try {
            $this->adapter->create($this->replacement(null));
            self::fail(self::AWS_REFUSAL_REACHES_CALLER);
        } catch (SimulatedFailureException) {
            $connection->commit();
        } finally {
            if ($connection->isTransactionActive()) {
                $connection->rollBack();
            }
        }

        self::assertNull($this->registry->findByIdentifierIncludingDisabled(self::NAME));
        self::assertSame(1, $this->rowCount('tx_nrvault_secret', 'identifier', self::NAME));
        self::assertSame(0, $this->rowCount('tx_nrvault_secret_begroups_mm', 'uid_foreign', 3));
        self::assertSame(0, $this->rowCount('tx_nrvault_secret_writegroups_mm', 'uid_foreign', 4));
        self::assertNull($this->journal->take('aws', self::NAME));
    }

    /**
     * PostgreSQL aborts a transaction at the first failed statement. The
     * refused insert must not take the caller's transaction with it.
     */
    #[Test]
    public function aCreateOfATakenIdentifierLeavesTheCallersTransactionUsable(): void
    {
        $this->seedRow();
        $this->expectNoAwsChange();
        $connection = $this->registry->standaloneWriteConnection();
        self::assertNotNull($connection);

        $connection->beginTransaction();

        try {
            $this->adapter->create($this->replacement(null));
            self::fail(self::TAKEN_IDENTIFIER_REJECTED);
        } catch (SecretAlreadyExistsException) {
            self::assertSame(1, $this->rowCount('tx_nrvault_secret', 'identifier', self::NAME));
            $connection->commit();
        } finally {
            if ($connection->isTransactionActive()) {
                $connection->rollBack();
            }
        }

        $this->assertRegistryState('old', [1], [2]);
    }

    /**
     * Counts every row, soft-deleted ones included.
     */
    private function rowCount(string $table, string $column, int|string $value): int
    {
        $count = $this->getConnectionPool()->getConnectionForTable($table)
            ->executeQuery('SELECT COUNT(*) FROM ' . $table . ' WHERE ' . $column . ' = ?', [$value])
            ->fetchOne();

        return is_numeric($count) ? (int) $count : -1;
    }

    private function expectNoAwsChange(): void
    {
        $this->logger->expects(self::never())->method('critical');
        foreach (['create', 'write', 'restoreIfCurrent', 'destroyIfCurrent', 'destroy'] as $method) {
            $this->aws->expects(self::never())->method($method);
        }
    }

    /**
     * @param list<int> $readers
     * @param list<int> $writers
     */
    private function assertRegistryState(string $description, array $readers, array $writers): void
    {
        $row = $this->registry->findByIdentifierIncludingDisabled(self::NAME);
        self::assertNotNull($row);
        self::assertSame($description, $row->getDescription());
        self::assertSame($readers, $row->getAllowedGroups());
        self::assertSame($writers, $row->getWriteGroups());
        self::assertSame(self::REFERENCE, $row->getExternalReference());
        self::assertSame('', $row->getEncryptedValue() ?? '');
    }

    private function seedRow(): Secret
    {
        return $this->registry->save(new Secret(
            identifier: self::NAME,
            description: 'old',
            allowedGroups: [1],
            writeGroups: [2],
            adapter: 'aws',
            externalReference: self::REFERENCE,
        ));
    }

    private function replacement(?int $uid): Secret
    {
        return new Secret(
            identifier: self::NAME,
            uid: $uid,
            description: 'new',
            encryptedValue: 'ciphertext',
            encryptedDek: 'wrapped-dek',
            dekNonce: 'dek-nonce',
            valueNonce: 'value-nonce',
            valueChecksum: str_repeat('c', 64),
            allowedGroups: [3],
            writeGroups: [4],
        );
    }
}
