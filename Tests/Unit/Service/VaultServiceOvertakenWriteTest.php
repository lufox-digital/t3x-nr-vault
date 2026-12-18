<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Unit\Service;

use Netresearch\NrVault\Adapter\CreateOnlyAdapterInterface;
use Netresearch\NrVault\Adapter\TransactionAwareAdapterInterface;
use Netresearch\NrVault\Adapter\VaultAdapterInterface;
use Netresearch\NrVault\Audit\AuditLogServiceInterface;
use Netresearch\NrVault\Configuration\ExtensionConfigurationInterface;
use Netresearch\NrVault\Crypto\EncryptedData;
use Netresearch\NrVault\Crypto\EncryptionServiceInterface;
use Netresearch\NrVault\Domain\Model\Secret;
use Netresearch\NrVault\Exception\AuditWriteException;
use Netresearch\NrVault\Exception\ConcurrentModificationException;
use Netresearch\NrVault\Http\VaultHttpClientFactoryInterface;
use Netresearch\NrVault\Security\AccessControlServiceInterface;
use Netresearch\NrVault\Service\VaultService;
use Netresearch\NrVault\Tests\Unit\TestCase;
use PHPUnit\Framework\Attributes\AllowMockObjectsWithoutExpectations;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\MockObject\MockObject;

use function count;

/**
 * #576: a write that sets a value and depends on nothing it read is repeated
 * once on the current state, and the compensations restore a row at the
 * revision the adapter reports, not at a revision the service computed.
 */
#[CoversClass(VaultService::class)]
#[AllowMockObjectsWithoutExpectations]
final class VaultServiceOvertakenWriteTest extends TestCase
{
    private EncryptionServiceInterface&MockObject $encryption;

    private AccessControlServiceInterface&MockObject $access;

    private AuditLogServiceInterface&MockObject $audit;

    protected function setUp(): void
    {
        parent::setUp();

        $this->encryption = $this->createMock(EncryptionServiceInterface::class);
        $this->encryption->method('encrypt')->willReturn(new EncryptedData('enc', 'dek', 'n1', 'n2', 'cs'));
        $this->access = $this->createMock(AccessControlServiceInterface::class);
        $this->access->method('getCurrentActorUid')->willReturn(1);
        $this->access->method('getCurrentActorType')->willReturn('cli');
        $this->access->method('canCreate')->willReturn(true);
        $this->access->method('canWrite')->willReturn(true);
        $this->access->method('canRead')->willReturn(true);
        $this->access->method('isGranted')->willReturn(true);
        $this->audit = $this->createMock(AuditLogServiceInterface::class);
    }

    #[Test]
    public function aStoreThatWasOvertakenIsRepeatedOnceWithTheSameValue(): void
    {
        $adapter = $this->adapter();
        $values  = [];
        $adapter->expects(self::exactly(2))->method('store')->willReturnCallback(
            static function (Secret $secret) use (&$values): Secret {
                $values[] = $secret->getEncryptedValue();
                if (count($values) === 1) {
                    throw new ConcurrentModificationException('overtaken', 1797544803);
                }

                return $secret;
            },
        );

        $this->service($adapter)->store('key', 'plaintext');

        self::assertSame(['enc', 'enc'], $values);
    }

    #[Test]
    public function aStoreThatIsOvertakenTwiceIsRefusedAfterExactlyTwoAttempts(): void
    {
        $adapter = $this->adapter();
        $adapter->expects(self::exactly(2))->method('store')
            ->willThrowException(new ConcurrentModificationException('overtaken', 1797544803));

        $this->expectException(ConcurrentModificationException::class);

        $this->service($adapter)->store('key', 'plaintext');
    }

    #[Test]
    public function aRotationThatWasOvertakenIsRepeatedOnce(): void
    {
        $adapter  = $this->adapter($this->existing());
        $attempts = 0;
        $adapter->expects(self::exactly(2))->method('store')->willReturnCallback(
            static function (Secret $secret) use (&$attempts): Secret {
                if (++$attempts === 1) {
                    throw new ConcurrentModificationException('overtaken', 1797544803);
                }

                return $secret;
            },
        );

        $this->service($adapter)->rotate('key', 'plaintext');

        self::assertSame(2, $attempts);
    }

    #[Test]
    public function aRotationThatIsOvertakenTwiceIsRefused(): void
    {
        $adapter = $this->adapter($this->existing());
        $adapter->expects(self::exactly(2))->method('store')
            ->willThrowException(new ConcurrentModificationException('overtaken', 1797544803));

        $this->expectException(ConcurrentModificationException::class);

        $this->service($adapter)->rotate('key', 'plaintext');
    }

    #[Test]
    public function aCreationThatWasOvertakenIsNotRepeated(): void
    {
        $adapter = $this->createMockForIntersectionOfInterfaces([VaultAdapterInterface::class, CreateOnlyAdapterInterface::class]);
        $adapter->expects(self::once())->method('create')
            ->willThrowException(new ConcurrentModificationException('overtaken', 1797544803));

        $this->expectException(ConcurrentModificationException::class);

        $this->service($adapter)->create('key', 'plaintext');
    }

    #[Test]
    public function aRotationThatFailsItsAuditEntryRestoresTheRowAtTheRevisionItsWriteReturned(): void
    {
        $adapter = $this->adapter($this->existing());
        $stored  = [];
        $adapter->expects(self::exactly(2))->method('store')->willReturnCallback(
            static function (Secret $secret) use (&$stored): Secret {
                $stored[] = $secret->getRevision();

                return $secret->withRevision(9);
            },
        );
        $this->audit->method('log')->willThrowException(new AuditWriteException('audit down', 1747825331));

        try {
            $this->service($adapter)->rotate('key', 'plaintext');
            self::fail('The audit failure must reach the caller');
        } catch (AuditWriteException) {
            // expected
        }

        self::assertSame([4, 9], $stored);
    }

    #[Test]
    public function aStoreThatFailsItsAuditEntryRestoresTheRowAtTheRevisionItsWriteReturned(): void
    {
        $adapter = $this->adapter($this->existing());
        $stored  = [];
        $adapter->expects(self::exactly(2))->method('store')->willReturnCallback(
            static function (Secret $secret) use (&$stored): Secret {
                $stored[] = $secret->getRevision();

                // A repository that advanced the row by more than one step reports it.
                return $secret->withRevision(9);
            },
        );
        $this->audit->method('log')->willThrowException(new AuditWriteException('audit down', 1747825331));

        try {
            $this->service($adapter)->store('key', 'plaintext');
            self::fail('The audit failure must reach the caller');
        } catch (AuditWriteException) {
            // expected
        }

        self::assertSame([4, 9], $stored, 'the compensation expects the revision the write returned');
    }

    #[Test]
    public function aStoreThroughAnAdapterThatReturnsItsInputRestoresAtTheRevisionPlusOne(): void
    {
        $adapter = $this->adapter($this->existing());
        $stored  = [];
        $adapter->expects(self::exactly(2))->method('store')->willReturnCallback(
            static function (Secret $secret) use (&$stored): Secret {
                $stored[] = $secret->getRevision();

                // An adapter that cannot report the revision of its write.
                return $secret;
            },
        );
        $this->audit->method('log')->willThrowException(new AuditWriteException('audit down', 1747825331));

        try {
            $this->service($adapter)->store('key', 'plaintext');
            self::fail('The audit failure must reach the caller');
        } catch (AuditWriteException) {
            // expected
        }

        self::assertSame([4, 5], $stored, 'the row is taken to be one step on, not still at the revision handed in');
    }

    #[Test]
    public function aRotationThroughAnAdapterThatReturnsItsInputRestoresAtTheRevisionPlusOne(): void
    {
        $adapter = $this->adapter($this->existing());
        $stored  = [];
        $adapter->expects(self::exactly(2))->method('store')->willReturnCallback(
            static function (Secret $secret) use (&$stored): Secret {
                $stored[] = $secret->getRevision();

                return $secret;
            },
        );
        $this->audit->method('log')->willThrowException(new AuditWriteException('audit down', 1747825331));

        try {
            $this->service($adapter)->rotate('key', 'plaintext');
            self::fail('The audit failure must reach the caller');
        } catch (AuditWriteException) {
            // expected
        }

        self::assertSame([4, 5], $stored);
    }

    /**
     * Inside a caller-owned transaction a repeat reads the same snapshot and
     * would be overtaken again, so the refusal is thrown at once.
     */
    #[Test]
    public function aStoreInsideACallerOwnedTransactionIsNotRepeated(): void
    {
        $adapter = $this->transactionAwareAdapter(true);
        $adapter->expects(self::once())->method('store')
            ->willThrowException(new ConcurrentModificationException('overtaken', 1797544803));

        $this->expectException(ConcurrentModificationException::class);

        $this->service($adapter)->store('key', 'plaintext');
    }

    #[Test]
    public function aRotationInsideACallerOwnedTransactionIsNotRepeated(): void
    {
        $adapter = $this->transactionAwareAdapter(true, $this->existing());
        $adapter->expects(self::once())->method('store')
            ->willThrowException(new ConcurrentModificationException('overtaken', 1797544803));

        $this->expectException(ConcurrentModificationException::class);

        $this->service($adapter)->rotate('key', 'plaintext');
    }

    #[Test]
    public function aStoreThatOwnsItsTransactionIsRepeatedOnce(): void
    {
        $adapter  = $this->transactionAwareAdapter(false);
        $attempts = 0;
        $adapter->expects(self::exactly(2))->method('store')->willReturnCallback(
            static function (Secret $secret) use (&$attempts): Secret {
                if (++$attempts === 1) {
                    throw new ConcurrentModificationException('overtaken', 1797544803);
                }

                return $secret;
            },
        );

        $this->service($adapter)->store('key', 'plaintext');

        self::assertSame(2, $attempts);
    }

    private function transactionAwareAdapter(bool $callerTransactionActive, ?Secret $existing = null): VaultAdapterInterface&TransactionAwareAdapterInterface&MockObject
    {
        $adapter = $this->createMockForIntersectionOfInterfaces([VaultAdapterInterface::class, TransactionAwareAdapterInterface::class]);
        $adapter->method('retrieveIncludingDisabled')->willReturn($existing);
        $adapter->method('retrieve')->willReturn($existing);
        $adapter->method('isRegistryTransactionActive')->willReturn($callerTransactionActive);

        return $adapter;
    }

    private function adapter(?Secret $existing = null): VaultAdapterInterface&MockObject
    {
        $adapter = $this->createMock(VaultAdapterInterface::class);
        $adapter->method('retrieveIncludingDisabled')->willReturn($existing);
        $adapter->method('retrieve')->willReturn($existing);

        return $adapter;
    }

    private function existing(): Secret
    {
        return new Secret(
            identifier: 'key',
            uid: 42,
            encryptedValue: 'old',
            encryptedDek: 'dek',
            dekNonce: 'n1',
            valueNonce: 'n2',
            valueChecksum: 'cs',
            ownerUid: 1,
            version: 1,
            revision: 4,
        );
    }

    private function service(VaultAdapterInterface $adapter): VaultService
    {
        return new VaultService(
            $adapter,
            $this->encryption,
            $this->access,
            $this->audit,
            $this->createMock(ExtensionConfigurationInterface::class),
            $this->createMock(VaultHttpClientFactoryInterface::class),
        );
    }
}
