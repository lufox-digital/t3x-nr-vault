<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Functional\Service;

use Netresearch\NrVault\Adapter\LocalEncryptionAdapter;
use Netresearch\NrVault\Audit\AuditLogServiceInterface;
use Netresearch\NrVault\Configuration\ExtensionConfigurationInterface;
use Netresearch\NrVault\Crypto\EncryptionServiceInterface;
use Netresearch\NrVault\Domain\Repository\SecretRepository;
use Netresearch\NrVault\Domain\Repository\SecretRepositoryInterface;
use Netresearch\NrVault\Exception\ConcurrentModificationException;
use Netresearch\NrVault\Exception\SecretNotFoundException;
use Netresearch\NrVault\Http\VaultHttpClientFactoryInterface;
use Netresearch\NrVault\Security\AccessControlServiceInterface;
use Netresearch\NrVault\Service\VaultService;
use Netresearch\NrVault\Service\VaultServiceInterface;
use Netresearch\NrVault\Tests\Functional\AbstractVaultFunctionalTestCase;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use TYPO3\CMS\Core\DataHandling\DataHandler;
use TYPO3\CMS\Core\Utility\GeneralUtility;

/**
 * Deletes under an identifier that a deleted secret already used.
 */
#[CoversClass(SecretRepository::class)]
#[CoversClass(VaultService::class)]
final class RepeatedDeleteTest extends AbstractVaultFunctionalTestCase
{
    private const SECRET_TABLE = 'tx_nrvault_secret';

    private const GROUP_TABLES = ['tx_nrvault_secret_begroups_mm', 'tx_nrvault_secret_writegroups_mm'];

    private const IDENTIFIER = 'probe_1';

    protected ?string $backendUserFixture = __DIR__ . '/Fixtures/be_users.csv';

    protected bool $verifiesAuditChain = true;

    #[Test]
    public function aSecretCanBeDeletedTwiceUnderOneIdentifier(): void
    {
        $vault = $this->get(VaultServiceInterface::class);

        $vault->store(self::IDENTIFIER, 'first-value');
        $vault->delete(self::IDENTIFIER);
        $vault->store(self::IDENTIFIER, 'second-value');
        $vault->delete(self::IDENTIFIER);

        self::assertFalse($vault->exists(self::IDENTIFIER));
    }

    #[Test]
    public function theSecondDeleteReplacesTheRowOfTheFirst(): void
    {
        $vault = $this->get(VaultServiceInterface::class);

        $first = $this->storeWithGroups('first-value');
        $vault->store('other', 'other-value');
        $vault->delete('other');
        $vault->delete(self::IDENTIFIER);
        $second = $this->storeWithGroups('second-value');
        $vault->delete(self::IDENTIFIER);

        self::assertSame([$second => 1], $this->deletedFlagsByUid(self::IDENTIFIER));
        self::assertCount(1, $this->deletedFlagsByUid('other'), 'The deleted row of another identifier must stay');
        self::assertSame(['first' => 0, 'second' => 2], ['first' => $this->countGroupRows($first), 'second' => $this->countGroupRows($second)]);
    }

    #[Test]
    public function theAuditChainKeepsAnEntryForEveryDelete(): void
    {
        $vault = $this->get(VaultServiceInterface::class);

        $vault->store(self::IDENTIFIER, 'first-value');
        $vault->delete(self::IDENTIFIER, 'first');
        $vault->store(self::IDENTIFIER, 'second-value');
        $vault->delete(self::IDENTIFIER, 'second');

        $reasons = $this->getConnectionPool()->getConnectionForTable('tx_nrvault_audit_log')
            ->select(['reason'], 'tx_nrvault_audit_log', ['action' => 'delete', 'success' => 1], [], ['uid' => 'ASC'])
            ->fetchFirstColumn();

        self::assertSame(['first', 'second'], $reasons);
        self::assertTrue($this->get(AuditLogServiceInterface::class)->verifyHashChain()->isValid());
    }

    #[Test]
    public function aRefusedDeleteKeepsTheRowOfTheEarlierDelete(): void
    {
        $vault      = $this->get(VaultServiceInterface::class);
        $repository = $this->get(SecretRepositoryInterface::class);

        $first = $this->storeWithGroups('first-value');
        $vault->delete(self::IDENTIFIER);
        $second = $this->storeWithGroups('second-value');
        $stale  = $repository->findByIdentifier(self::IDENTIFIER);
        self::assertNotNull($stale);
        $vault->rotate(self::IDENTIFIER, 'third-value');

        try {
            $repository->delete($stale);
            self::fail('A delete of a secret that changed since it was read must be refused');
        } catch (ConcurrentModificationException) {
        }

        self::assertSame([$first => 1, $second => 0], $this->deletedFlagsByUid(self::IDENTIFIER));
        self::assertSame(2, $this->countGroupRows($first));
    }

    /**
     * The secret is deleted and created again after the delete has read it.
     * Both rows are at revision 0.
     */
    #[Test]
    public function aDeleteLeavesASecretThatWasCreatedAgainUnderTheIdentifier(): void
    {
        $vault = $this->get(VaultServiceInterface::class);
        $first = $this->storeWithGroups('first-value');

        $accessControl = self::createStub(AccessControlServiceInterface::class);
        $accessControl->method('isGranted')->willReturn(true);
        $accessControl->method('canDelete')->willReturnCallback(function () use ($vault): bool {
            $vault->delete(self::IDENTIFIER);
            $vault->store(self::IDENTIFIER, 'second-value');

            return true;
        });
        $slower = new VaultService(
            new LocalEncryptionAdapter($this->get(SecretRepositoryInterface::class)),
            $this->get(EncryptionServiceInterface::class),
            $accessControl,
            $this->get(AuditLogServiceInterface::class),
            $this->get(ExtensionConfigurationInterface::class),
            $this->get(VaultHttpClientFactoryInterface::class),
        );

        try {
            $slower->delete(self::IDENTIFIER);
            self::fail('A delete must not hit a secret it did not read');
        } catch (SecretNotFoundException) {
        }

        self::assertSame('second-value', $vault->retrieve(self::IDENTIFIER));
        self::assertSame(1, $this->deletedFlagsByUid(self::IDENTIFIER)[$first] ?? null);
    }

    #[Test]
    public function aBackendDeleteWorksUnderAnIdentifierDeletedBefore(): void
    {
        $vault = $this->get(VaultServiceInterface::class);

        $vault->store(self::IDENTIFIER, 'first-value');
        $vault->delete(self::IDENTIFIER);
        $second = $this->storeWithGroups('second-value');

        $dataHandler = GeneralUtility::makeInstance(DataHandler::class);
        $dataHandler->start([], [self::SECRET_TABLE => [$second => ['delete' => 1]]]);
        $dataHandler->process_cmdmap();

        /** @phpstan-ignore property.internal */
        $errorLog = $dataHandler->errorLog;
        self::assertSame([], $errorLog);
        self::assertSame([$second => 1], $this->deletedFlagsByUid(self::IDENTIFIER));
    }

    /**
     * @return int UID of the stored secret, which has one group in each tier
     */
    private function storeWithGroups(string $value): int
    {
        $this->get(VaultServiceInterface::class)->store(self::IDENTIFIER, $value);
        $uid = $this->get(SecretRepositoryInterface::class)->findByIdentifier(self::IDENTIFIER)?->getUid();
        self::assertNotNull($uid);

        foreach (self::GROUP_TABLES as $table) {
            $this->getConnectionPool()->getConnectionForTable($table)->insert($table, ['uid_local' => $uid, 'uid_foreign' => 1]);
        }

        return $uid;
    }

    /**
     * @return array<int, int> UID => deleted flag, for every row of the identifier
     */
    private function deletedFlagsByUid(string $identifier): array
    {
        $queryBuilder = $this->getConnectionPool()->getQueryBuilderForTable(self::SECRET_TABLE);
        $queryBuilder->getRestrictions()->removeAll();

        $rows = $queryBuilder
            ->select('uid', 'deleted')
            ->from(self::SECRET_TABLE)
            ->where($queryBuilder->expr()->eq('identifier', $queryBuilder->createNamedParameter($identifier)))
            ->orderBy('uid')
            ->executeQuery()
            ->fetchAllKeyValue();

        $flags = [];
        foreach ($rows as $uid => $deleted) {
            self::assertIsNumeric($deleted);
            $flags[(int) $uid] = (int) $deleted;
        }

        return $flags;
    }

    private function countGroupRows(int $uid): int
    {
        $count = 0;
        foreach (self::GROUP_TABLES as $table) {
            $count += $this->getConnectionPool()->getConnectionForTable($table)->count('*', $table, ['uid_local' => $uid]);
        }

        return $count;
    }
}
