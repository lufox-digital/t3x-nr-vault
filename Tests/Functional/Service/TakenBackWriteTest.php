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
use Netresearch\NrVault\Crypto\MasterKeyProviderInterface;
use Netresearch\NrVault\Domain\Model\Secret;
use Netresearch\NrVault\Domain\Repository\SecretRepositoryInterface;
use Netresearch\NrVault\Exception\AuditWriteException;
use Netresearch\NrVault\Http\VaultHttpClientFactoryInterface;
use Netresearch\NrVault\Security\AccessControlServiceInterface;
use Netresearch\NrVault\Service\VaultService;
use Netresearch\NrVault\Storage\ExternalStoreJournal;
use Netresearch\NrVault\Storage\InstallationMarker;
use Netresearch\NrVault\Tests\Functional\AbstractVaultFunctionalTestCase;
use Netresearch\NrVault\Tests\Functional\Fixtures\FileKvStore;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use Psr\Log\NullLogger;
use Throwable;

use function count;

/**
 * An external store shares no transaction with the audit log: a write whose
 * audit entry fails is taken back by a second write.
 */
#[CoversClass(VaultService::class)]
final class TakenBackWriteTest extends AbstractVaultFunctionalTestCase
{
    private const IDENTIFIER = 'taken_back';

    protected ?string $backendUserFixture = __DIR__ . '/Fixtures/be_users.csv';

    /**
     * @return iterable<string, array{string}>
     */
    public static function writesOfTheValue(): iterable
    {
        yield 'store' => ['store'];
        yield 'rotate' => ['rotate'];
    }

    /**
     * The write did not touch the groups, so taking it back does not either.
     */
    #[Test]
    #[DataProvider('writesOfTheValue')]
    public function theGroupsThatTheFormHasJustChangedStay(string $operation): void
    {
        $before = $this->storeWithGroups([1, 2]);
        $vault  = $this->vault(function () use ($before): void {
            $connection = $this->getConnectionPool()->getConnectionForTable('tx_nrvault_secret');
            $connection->delete('tx_nrvault_secret_begroups_mm', ['uid_local' => $before->getUid(), 'uid_foreign' => 2]);
            $connection->update('tx_nrvault_secret', ['allowed_groups' => 1], ['uid' => $before->getUid()]);
        });

        $this->assertTakenBack($before, [1], static fn () => $operation === 'rotate'
            ? $vault->rotate(self::IDENTIFIER, 'synthetic-after')
            : $vault->store(self::IDENTIFIER, 'synthetic-after'));
    }

    #[Test]
    public function submittedGroupsAreTakenBack(): void
    {
        $before = $this->storeWithGroups([1, 2]);
        $vault  = $this->vault(static function (): void {});

        $this->assertTakenBack($before, [1, 2], static fn () => $vault->store(self::IDENTIFIER, 'synthetic-after', ['groups' => [3]]));
    }

    /**
     * @param list<int>         $groups
     * @param callable(): mixed $write
     */
    private function assertTakenBack(Secret $before, array $groups, callable $write): void
    {
        $failure = null;

        try {
            $write();
        } catch (Throwable $failure) {
            // Asserted below.
        }

        self::assertInstanceOf(AuditWriteException::class, $failure);
        $after = $this->secret();
        self::assertSame($before->getVersion(), $after->getVersion());
        self::assertGreaterThan($before->getRevision() + 1, $after->getRevision(), 'Written and taken back');
        self::assertSame($groups, $after->getAllowedGroups());
        $column = $this->getConnectionPool()->getConnectionForTable('tx_nrvault_secret')->select(['allowed_groups'], 'tx_nrvault_secret', ['uid' => $before->getUid()])->fetchOne();
        self::assertEquals(count($groups), $column, 'The number of groups fits the groups');
    }

    /**
     * @param list<int> $groups
     */
    private function storeWithGroups(array $groups): Secret
    {
        $this->vault()->store(self::IDENTIFIER, 'synthetic-before', ['groups' => $groups]);

        return $this->secret();
    }

    private function secret(): Secret
    {
        $secret = $this->get(SecretRepositoryInterface::class)->findByIdentifierIncludingDisabled(self::IDENTIFIER);
        self::assertInstanceOf(Secret::class, $secret);

        return $secret;
    }

    /**
     * @param (Closure(): void)|null $beforeTheAuditFails without it the audit entry is written
     */
    private function vault(?Closure $beforeTheAuditFails = null): VaultService
    {
        $audit = $this->get(AuditLogServiceInterface::class);
        if ($beforeTheAuditFails instanceof Closure) {
            $audit = self::createStub(AuditLogServiceInterface::class);
            $audit->method('log')->willReturnCallback(static function () use ($beforeTheAuditFails): never {
                $beforeTheAuditFails();

                throw new AuditWriteException('refused', 7718406925);
            });
        }

        $access = self::createStub(AccessControlServiceInterface::class);
        foreach (['canRead', 'canWrite', 'canCreate', 'isGranted'] as $right) {
            $access->method($right)->willReturn(true);
        }

        $configuration = $this->get(ExtensionConfigurationInterface::class);

        return new VaultService(
            new HashiCorpAdapter(
                $this->get(LocalEncryptionAdapter::class),
                new FileKvStore($this->instancePath . '/kv-taken-back.json', 'success'),
                $configuration,
                new InstallationMarker($this->get(MasterKeyProviderInterface::class)),
                new ExternalStoreJournal(),
                new NullLogger(),
            ),
            $this->get(EncryptionServiceInterface::class),
            $access,
            $audit,
            $configuration,
            $this->get(VaultHttpClientFactoryInterface::class),
        );
    }
}
