<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Functional\Service;

use Doctrine\DBAL\Platforms\AbstractMySQLPlatform;
use Netresearch\NrVault\Adapter\LocalEncryptionAdapter;
use Netresearch\NrVault\Audit\AuditLogService;
use Netresearch\NrVault\Audit\VaultMutationTransaction;
use Netresearch\NrVault\Domain\Repository\SecretRepository;
use Netresearch\NrVault\Domain\Repository\SecretRepositoryInterface;
use Netresearch\NrVault\Service\VaultService;
use Netresearch\NrVault\Service\VaultServiceInterface;
use Netresearch\NrVault\Tests\Functional\AbstractVaultFunctionalTestCase;
use PDO;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\RequiresPhpExtension;
use PHPUnit\Framework\Attributes\Test;
use TYPO3\CMS\Core\Database\Connection;
use TYPO3\CMS\Core\Database\ConnectionPool;
use TYPO3\CMS\Core\Utility\ArrayUtility;

/**
 * The vault on MySQL and MariaDB with the driver pdo_mysql, which refuses a
 * query while the result of the one before it is open. The test selects the
 * driver itself, so it runs in every job with one of these databases.
 */
#[CoversClass(AuditLogService::class)]
#[CoversClass(LocalEncryptionAdapter::class)]
#[CoversClass(SecretRepository::class)]
#[CoversClass(VaultMutationTransaction::class)]
#[CoversClass(VaultService::class)]
#[RequiresPhpExtension('pdo_mysql')]
final class PdoMysqlDriverTest extends AbstractVaultFunctionalTestCase
{
    private const DRIVER = 'TYPO3_CONF_VARS/DB/Connections/Default/driver';

    private const IDENTIFIER = 'pdo_mysql_secret';

    protected ?string $backendUserFixture = __DIR__ . '/Fixtures/be_users.csv';

    protected bool $verifiesAuditChain = true;

    private string $configuredDriver = '';

    protected function setUp(): void
    {
        parent::setUp();
        if (!$this->connection()->getDatabasePlatform() instanceof AbstractMySQLPlatform) {
            self::markTestSkipped('The driver pdo_mysql needs MySQL or MariaDB.');
        }

        $driver = ArrayUtility::getValueByPath($GLOBALS, self::DRIVER);
        self::assertIsString($driver);
        $this->configuredDriver = $driver;
        $this->get(VaultServiceInterface::class)->store(self::IDENTIFIER, 'synthetic-before');
        $this->useDriver('pdo_mysql');
    }

    protected function tearDown(): void
    {
        if ($this->configuredDriver !== '') {
            $this->useDriver($this->configuredDriver);
        }

        parent::tearDown();
    }

    /**
     * @return iterable<string, array{string, string|null}>
     */
    public static function operations(): iterable
    {
        yield 'read' => ['read', 'synthetic-before'];
        yield 'store' => ['store', 'synthetic-after'];
        yield 'rotate' => ['rotate', 'synthetic-after'];
        yield 'disable' => ['disable', null];
        yield 'delete' => ['delete', null];
    }

    #[Test]
    #[DataProvider('operations')]
    public function theOperationIsDoneAndTheConnectionTakesTheNextQuery(string $operation, ?string $value): void
    {
        $vault = $this->get(VaultServiceInterface::class);

        match ($operation) {
            'read'    => $vault->retrieve(self::IDENTIFIER),
            'store'   => $vault->store(self::IDENTIFIER, 'synthetic-after'),
            'rotate'  => $vault->rotate(self::IDENTIFIER, 'synthetic-after'),
            'disable' => $vault->setEnabled(self::IDENTIFIER, false),
            default   => $vault->delete(self::IDENTIFIER, 'synthetic'),
        };

        self::assertInstanceOf(PDO::class, $this->connection()->getNativeConnection());
        self::assertEquals(1, $this->connection()->fetchOne('SELECT IS_FREE_LOCK("nr_vault_audit")'), 'The lock of the audit log is released');
        $secret = $this->get(SecretRepositoryInterface::class)->findByIdentifierIncludingDisabled(self::IDENTIFIER);
        self::assertSame($operation !== 'delete', $secret !== null);
        self::assertSame($operation === 'disable', $secret?->isHidden() ?? false);
        if ($value !== null) {
            self::assertSame($value, $vault->retrieve(self::IDENTIFIER));
        }
    }

    private function useDriver(string $driver): void
    {
        $GLOBALS['TYPO3_CONF_VARS'] = ArrayUtility::setValueByPath($GLOBALS, self::DRIVER, $driver)['TYPO3_CONF_VARS'];
        $this->get(ConnectionPool::class)->resetConnections();
    }

    private function connection(): Connection
    {
        return $this->get(ConnectionPool::class)->getConnectionForTable('tx_nrvault_secret');
    }
}
