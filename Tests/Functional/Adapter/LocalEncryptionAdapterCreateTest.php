<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Functional\Adapter;

use Doctrine\DBAL\Exception\UniqueConstraintViolationException;
use Netresearch\NrVault\Adapter\LocalEncryptionAdapter;
use Netresearch\NrVault\Domain\Model\Secret;
use Netresearch\NrVault\Domain\Repository\SecretRepositoryInterface;
use Netresearch\NrVault\Service\VaultServiceInterface;
use PHPUnit\Framework\Attributes\Test;
use Throwable;
use TYPO3\CMS\Core\Database\ConnectionPool;
use TYPO3\TestingFramework\Core\Functional\FunctionalTestCase;

/**
 * The group relation tables carry the primary key TYPO3 adds to every MM
 * table (uid_local, uid_foreign), so a unique violation during a create is
 * not always the identifier.
 */
final class LocalEncryptionAdapterCreateTest extends FunctionalTestCase
{
    protected array $testExtensionsToLoad = [
        'netresearch/nr-vault',
    ];

    protected array $coreExtensionsToLoad = [
        'backend',
    ];

    protected function setUp(): void
    {
        parent::setUp();

        $this->importCSVDataSet(__DIR__ . '/../Fixtures/Users/be_users.csv');
        $this->setUpBackendUser(1);
    }

    #[Test]
    public function aCreateThatNamesAGroupTwiceStoresItOnce(): void
    {
        $this->get(VaultServiceInterface::class)->create('repeated_group', 'value', ['groups' => [3, '3']]);

        $secret = $this->get(SecretRepositoryInterface::class)->findByIdentifier('repeated_group');
        self::assertInstanceOf(Secret::class, $secret);
        self::assertSame([3], array_values($secret->getAllowedGroups()));
    }

    #[Test]
    public function aGroupRowConflictIsNotReportedAsATakenIdentifier(): void
    {
        $adapter = new LocalEncryptionAdapter($this->get(SecretRepositoryInterface::class));

        $this->expectException(UniqueConstraintViolationException::class);

        $this->get(ConnectionPool::class)->getConnectionForTable('tx_nrvault_secret')->transactional(
            static fn (): Secret => $adapter->create(new Secret(identifier: 'group_conflict', allowedGroups: [3, 3])),
        );
    }

    /**
     * Outside a transaction, as with the relation tables on another
     * connection, a group row that fails after the row insert must not leave
     * the row behind: it would hold the identifier with nothing behind it.
     */
    #[Test]
    public function aCreateWhoseGroupRowsFailLeavesNoRow(): void
    {
        $adapter = new LocalEncryptionAdapter($this->get(SecretRepositoryInterface::class));

        try {
            $adapter->create(new Secret(identifier: 'group_failure', allowedGroups: [3, 3]));
            self::fail('The group row failure must reach the caller.');
        } catch (Throwable $e) {
            self::assertInstanceOf(UniqueConstraintViolationException::class, $e);
        }

        self::assertSame(0, (int) $this->get(ConnectionPool::class)->getConnectionForTable('tx_nrvault_secret')
            ->executeQuery('SELECT COUNT(*) FROM tx_nrvault_secret WHERE identifier = ?', ['group_failure'])
            ->fetchOne());
    }
}
