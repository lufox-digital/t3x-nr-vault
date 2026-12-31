<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Functional\Service;

use Doctrine\DBAL\Connection as DbalConnection;
use Doctrine\DBAL\DriverManager;
use Doctrine\DBAL\Exception\CommitFailedRollbackOnly;
use Doctrine\DBAL\Exception\DriverException;
use Doctrine\DBAL\Platforms\MariaDBPlatform;
use Doctrine\DBAL\Platforms\PostgreSQLPlatform;
use Doctrine\DBAL\Platforms\SQLitePlatform;
use GuzzleHttp\Psr7\Response;
use Netresearch\NrVault\Adapter\HashiCorpAdapter;
use Netresearch\NrVault\Adapter\LocalEncryptionAdapter;
use Netresearch\NrVault\Adapter\VaultAdapterInterface;
use Netresearch\NrVault\Audit\AuditAction;
use Netresearch\NrVault\Audit\AuditLogService;
use Netresearch\NrVault\Audit\AuditLogServiceInterface;
use Netresearch\NrVault\Audit\VaultMutationTransaction;
use Netresearch\NrVault\Configuration\ExtensionConfigurationInterface;
use Netresearch\NrVault\Crypto\EncryptionServiceInterface;
use Netresearch\NrVault\Crypto\MasterKeyProviderInterface;
use Netresearch\NrVault\Domain\Model\Secret;
use Netresearch\NrVault\Domain\Repository\SecretRepository;
use Netresearch\NrVault\Domain\Repository\SecretRepositoryInterface;
use Netresearch\NrVault\Exception\AuditWriteException;
use Netresearch\NrVault\Exception\ConcurrentModificationException;
use Netresearch\NrVault\Http\OAuth\OAuthConfig;
use Netresearch\NrVault\Http\OAuth\OAuthTokenManager;
use Netresearch\NrVault\Http\SecureHttpClientFactory;
use Netresearch\NrVault\Http\VaultHttpClientFactoryInterface;
use Netresearch\NrVault\Security\AccessControlServiceInterface;
use Netresearch\NrVault\Service\VaultService;
use Netresearch\NrVault\Service\VaultServiceInterface;
use Netresearch\NrVault\Storage\ExternalStoreJournal;
use Netresearch\NrVault\Storage\InstallationMarker;
use Netresearch\NrVault\Tests\Functional\AbstractVaultFunctionalTestCase;
use Netresearch\NrVault\Tests\Functional\Fixtures\FileKvStore;
use Netresearch\NrVault\Utility\OvertakenTransaction;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use Psr\Http\Client\ClientInterface;
use Psr\Log\NullLogger;
use Throwable;
use TYPO3\CMS\Core\Database\Connection;
use TYPO3\CMS\Core\Database\ConnectionPool;

use function is_numeric;

/**
 * A second database session changes the row of a secret between the read and
 * the write of a vault operation.
 */
#[CoversClass(AuditLogService::class)]
#[CoversClass(OvertakenTransaction::class)]
#[CoversClass(SecretRepository::class)]
#[CoversClass(VaultMutationTransaction::class)]
#[CoversClass(VaultService::class)]
#[CoversClass(OAuthTokenManager::class)]
final class OvertakenWriteTest extends AbstractVaultFunctionalTestCase
{
    private const TABLE = 'tx_nrvault_secret';

    private const DELETE_AGAIN = 'delete again';

    /** What a retrieve() of the secret writes. */
    private const READ = 'UPDATE tx_nrvault_secret SET read_count = read_count + 1 WHERE identifier = ? AND deleted = 0';

    /** What a write of the secret changes at least. */
    private const WRITE = 'UPDATE tx_nrvault_secret SET revision = revision + 1 WHERE identifier = ? AND deleted = 0';

    protected ?string $backendUserFixture = __DIR__ . '/Fixtures/be_users.csv';

    protected bool $verifiesAuditChain = true;

    private DbalConnection $otherSession;

    /** @var list<array{string, list<mixed>}> */
    private array $waiting = [];

    private ?VaultAdapterInterface $adapter = null;

    protected function setUp(): void
    {
        parent::setUp();
        $connection = $this->connection();
        if ($connection->getDatabasePlatform() instanceof SQLitePlatform) {
            self::markTestSkipped('SQLite has one writer at a time: the second session waits until the first has ended.');
        }

        // The same server and database, as a session of its own.
        /** @phpstan-ignore method.internal */
        $this->otherSession = DriverManager::getConnection($connection->getParams());
        $this->otherSession->executeStatement($connection->getDatabasePlatform() instanceof PostgreSQLPlatform ? "SET lock_timeout = '1s'" : 'SET SESSION innodb_lock_wait_timeout = 1');
    }

    protected function tearDown(): void
    {
        if (isset($this->otherSession)) {
            $this->otherSession->close();
        }

        parent::tearDown();
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function operations(): iterable
    {
        yield 'store' => ['store'];
        yield 'rotate' => ['rotate'];
        yield 'delete' => ['delete'];
        yield 'delete that replaces the row of an earlier delete' => [self::DELETE_AGAIN];
        yield 'disable' => ['disable'];
        yield 'enable' => ['enable'];
    }

    /**
     * Whatever another session does with the secret meanwhile, it waits until
     * the write is done.
     */
    #[Test]
    #[DataProvider('operations')]
    public function aWriteIsDoneWhileAnotherSessionUsesTheSecret(string $operation): void
    {
        $plain = $this->get(VaultServiceInterface::class);
        if ($operation === self::DELETE_AGAIN) {
            $plain->store('overtaken_secret', 'synthetic-earlier');
            $plain->delete('overtaken_secret');
        }

        $plain->store('overtaken_secret', 'synthetic-before');
        if ($operation === 'enable') {
            $plain->setEnabled('overtaken_secret', false);
        }

        $before = $this->stateOf('overtaken_secret');
        $vault  = $this->vaultMeeting(
            [self::READ, ['overtaken_secret']],
            [self::WRITE, ['overtaken_secret']],
        );
        if ($operation === self::DELETE_AGAIN) {
            $vault = $this->vaultMeeting(
                [self::READ, ['overtaken_secret']],
                ['UPDATE tx_nrvault_secret SET read_count = read_count + 1 WHERE identifier = ? AND deleted = 1', ['overtaken_secret']],
            );
        }

        $failure = $this->failureOf(static fn () => match ($operation) {
            'store'                      => $vault->store('overtaken_secret', 'synthetic-after'),
            'rotate'                     => $vault->rotate('overtaken_secret', 'synthetic-after'),
            'delete', self::DELETE_AGAIN => $vault->delete('overtaken_secret'),
            'disable'                    => $vault->setEnabled('overtaken_secret', false),
            'enable'                     => $vault->setEnabled('overtaken_secret', true),
            default                      => self::fail('Unknown operation'),
        });

        self::assertNull($failure);
        self::assertNotSame($before, $this->stateOf('overtaken_secret'));
        self::assertCount(2, $this->waiting);
        self::assertTrue($this->get(AuditLogServiceInterface::class)->verifyHashChain()->valid);
    }

    /**
     * @return iterable<string, array{string, bool}> operation, whether the value is kept in an external store
     */
    public static function valueWrites(): iterable
    {
        yield 'store' => ['store', false];
        yield 'rotate' => ['rotate', false];
        yield 'store, external store' => ['store', true];
        yield 'rotate, external store' => ['rotate', true];
    }

    /**
     * The value is the only thing that a write without options changes.
     */
    #[Test]
    #[DataProvider('valueWrites')]
    public function aWriteOfTheValueKeepsWhatTheFormHasJustChanged(string $operation, bool $external): void
    {
        $this->adapter = $external ? $this->externalStore() : null;
        $this->vaultMeeting()->store('overtaken_form', 'synthetic-before', ['owner' => 1, 'groups' => [1, 2], 'frontendAccessible' => true]);
        $before  = $this->secret('overtaken_form');
        $uid     = $before->getUid();
        $version = $before->getVersion();
        $written = $before->getRevision();
        $vault   = $this->vaultMeeting(
            [self::READ, ['overtaken_form']],
            ['DELETE FROM tx_nrvault_secret_begroups_mm WHERE uid_local = ? AND uid_foreign = 2', [$uid]],
            ['UPDATE tx_nrvault_secret SET owner_uid = 7, allowed_groups = 1, frontend_accessible = 0, hidden = 1 WHERE uid = ?', [$uid]],
        );

        $operation === 'rotate' ? $vault->rotate('overtaken_form', 'synthetic-after') : $vault->store('overtaken_form', 'synthetic-after');
        $this->letTheOtherSessionGoOn();

        $secret = $this->secret('overtaken_form');
        self::assertSame([7, [1], false, true], [$secret->getOwnerUid(), $secret->getAllowedGroups(), $secret->isFrontendAccessible(), $secret->isHidden()]);
        self::assertSame(1, $secret->getReadCount(), 'A read that was counted meanwhile stays counted');
        self::assertEquals(1, $this->otherSession->fetchOne('SELECT allowed_groups FROM ' . self::TABLE . ' WHERE uid = ?', [$uid]), 'The number of groups fits the groups');
        self::assertSame($written + 1, $secret->getRevision(), 'The value is written');
        self::assertSame($version + ($operation === 'rotate' ? 1 : 0), $secret->getVersion());
    }

    /**
     * Outside a shared transaction the write is taken back, with the settings
     * it changed.
     */
    #[Test]
    public function aStoreWithoutItsAuditEntryIsTakenBack(): void
    {
        $this->adapter = $this->externalStore();
        $this->vaultMeeting()->store('overtaken_audit', 'synthetic-before', ['description' => 'before', 'context' => 'one']);
        $audit = self::createStub(AuditLogServiceInterface::class);
        $audit->method('log')->willThrowException(new AuditWriteException('refused', 4175527703));

        $failure = $this->failureOf(fn () => $this->vaultMeeting(audit: $audit)->store('overtaken_audit', 'synthetic-after', ['description' => 'after', 'context' => 'two']));

        self::assertInstanceOf(AuditWriteException::class, $failure);
        $secret = $this->secret('overtaken_audit');
        self::assertSame(['before', 'one'], [$secret->getDescription(), $secret->getContext()]);
    }

    #[Test]
    public function aRenewedRefreshTokenIsStoredWhenTheStoreMeetsARead(): void
    {
        $vault = $this->get(VaultServiceInterface::class);
        $vault->store('overtaken_client', 'synthetic-client');
        $vault->store('overtaken_client_secret', 'synthetic-client-secret');
        $vault->store('overtaken_refresh', 'synthetic-old');

        $client = self::createStub(ClientInterface::class);
        $client->method('sendRequest')->willReturn(new Response(200, ['Content-Type' => 'application/json'], json_encode([
            'access_token'  => 'synthetic-access',
            'expires_in'    => 3600,
            'refresh_token' => 'synthetic-new',
        ], JSON_THROW_ON_ERROR)));
        $manager = new OAuthTokenManager(
            $this->vaultMeeting([self::READ, ['overtaken_refresh']]),
            $client,
            new SecureHttpClientFactory(),
        );

        self::assertSame('synthetic-access', $manager->getAccessToken(new OAuthConfig(
            'https://example.com/token',
            'overtaken_client',
            'overtaken_client_secret',
            'refresh_token',
            'overtaken_refresh',
        )));
        self::assertSame('synthetic-new', $vault->retrieve('overtaken_refresh'));
    }

    /**
     * @return iterable<string, array{int, string, string}> transaction level, repository operation, what the other session changes
     */
    public static function writesInACallersTransaction(): iterable
    {
        $groups  = 'UPDATE tx_nrvault_secret_begroups_mm SET sorting = sorting + 1 WHERE uid_local = (SELECT uid FROM tx_nrvault_secret WHERE identifier = ? AND deleted = 0)';
        $earlier = 'UPDATE tx_nrvault_secret SET read_count = read_count + 1 WHERE identifier = ? AND deleted = 1';

        yield 'availability' => [1, 'hide', self::READ];
        yield 'availability, nested' => [2, 'hide', self::READ];
        yield 'save' => [1, 'save', self::READ];
        yield 'save, groups changed' => [1, 'save', $groups];
        yield 'delete' => [1, 'delete', self::READ];
        yield 'delete, nested' => [2, 'delete', self::READ];
        yield 'delete, earlier deleted row changed' => [1, 'delete', $earlier];
        yield 'read counter' => [1, 'count', self::READ];
    }

    /**
     * The server ends the whole transaction of the caller. What the caller
     * wrote before is gone, so what it writes afterwards must not stay either.
     */
    #[Test]
    #[DataProvider('writesInACallersTransaction')]
    public function aCallersTransactionCannotBeCommittedAfterTheServerEndedIt(int $level, string $operation, string $change): void
    {
        $this->skipUnlessServerRefusesChangedRows();
        $vault = $this->get(VaultServiceInterface::class);
        $vault->store('overtaken_row', 'synthetic-earlier');
        $vault->delete('overtaken_row');
        foreach (['overtaken_before', 'overtaken_row', 'overtaken_after'] as $identifier) {
            $vault->store($identifier, 'synthetic-value', ['groups' => [1]]);
        }

        $repository = $this->get(SecretRepositoryInterface::class);
        $connection = $this->connection();
        for ($begun = 0; $begun < $level; ++$begun) {
            $connection->beginTransaction();
        }

        $repository->setHidden($this->secret('overtaken_before')->getUid() ?? 0, true);
        $secret = $this->secret('overtaken_row');
        $uid    = $secret->getUid() ?? 0;
        $this->otherSession->executeStatement($change, ['overtaken_row']);

        self::assertInstanceOf(ConcurrentModificationException::class, $this->failureOf(static fn () => match ($operation) {
            'hide'   => $repository->setHidden($uid, true),
            'save'   => $repository->save($secret),
            'delete' => $repository->delete($secret),
            'count'  => $repository->incrementReadCount($uid),
            default  => self::fail('Unknown operation'),
        }));
        $repository->setHidden($this->secret('overtaken_after')->getUid() ?? 0, true);
        self::assertInstanceOf(CommitFailedRollbackOnly::class, $this->failureOf($connection->commit(...)));
        for ($open = $level; $open > 0; --$open) {
            $connection->rollBack();
        }

        self::assertSame(0, $this->hiddenSecrets(), 'Neither the write before nor the one after stays');
        $connection->transactional(static fn () => $repository->setHidden($uid, true));
        self::assertSame(1, $this->hiddenSecrets(), 'The connection works again');
    }

    /**
     * Each audited read moves the tip anchor of the audit chain.
     */
    #[Test]
    public function anAuditEntryInACallersTransactionThatTheServerEndsIsRefused(): void
    {
        $this->skipUnlessServerRefusesChangedRows();
        $audit = $this->get(AuditLogServiceInterface::class);
        $audit->log('overtaken_audit', AuditAction::Read->value, true);
        $this->connection()->beginTransaction();
        $this->connection()->fetchOne('SELECT COUNT(*) FROM sys_registry');
        $this->otherSession->executeStatement("UPDATE sys_registry SET entry_value = CONCAT(entry_value, '') , entry_key = CONCAT(entry_key, 'x') WHERE entry_namespace LIKE '%vault%'");
        $this->otherSession->executeStatement("UPDATE sys_registry SET entry_key = SUBSTR(entry_key, 1, LENGTH(entry_key) - 1) WHERE entry_namespace LIKE '%vault%'");

        self::assertInstanceOf(AuditWriteException::class, $this->failureOf(static fn () => $audit->log('overtaken_audit', AuditAction::Read->value, true)));
        self::assertInstanceOf(CommitFailedRollbackOnly::class, $this->failureOf($this->connection()->commit(...)));
        $this->connection()->rollBack();
        self::assertTrue($audit->verifyHashChain()->valid);
    }

    private function skipUnlessServerRefusesChangedRows(): void
    {
        if (!$this->refusesChangedRows($this->otherSession)) {
            self::markTestSkipped('Only MariaDB with innodb_snapshot_isolation ends the transaction.');
        }
    }

    private function hiddenSecrets(): int
    {
        $count = $this->otherSession->fetchOne('SELECT COUNT(*) FROM ' . self::TABLE . ' WHERE hidden = 1');

        return is_numeric($count) ? (int) $count : -1;
    }

    private function externalStore(): HashiCorpAdapter
    {
        return new HashiCorpAdapter(
            $this->get(LocalEncryptionAdapter::class),
            new FileKvStore($this->instancePath . '/kv-overtaken.json', 'success'),
            $this->get(ExtensionConfigurationInterface::class),
            new InstallationMarker($this->get(MasterKeyProviderInterface::class)),
            new ExternalStoreJournal(),
            new NullLogger(),
        );
    }

    /**
     * The stock service. Its first right check of a write lets the other
     * session run the statements: after the secret was read and before it is
     * written.
     *
     * @param array{string, list<mixed>}|null $first
     * @param array{string, list<mixed>}|null $second
     * @param array{string, list<mixed>}|null $third
     */
    private function vaultMeeting(?array $first = null, ?array $second = null, ?array $third = null, ?AuditLogServiceInterface $audit = null): VaultService
    {
        $statements = array_filter([$first, $second, $third]);
        $met        = false;
        $check      = function () use ($statements, &$met): bool {
            foreach ($met ? [] : $statements as $statement) {
                try {
                    $this->otherSession->executeStatement(...$statement);
                } catch (DriverException) {
                    // The row is locked: a session without the short timeout
                    // of this one waits until the write is done.
                    $this->waiting[] = $statement;
                }
            }

            $met = true;

            return true;
        };
        $access = self::createStub(AccessControlServiceInterface::class);
        $access->method('canRead')->willReturn(true);
        $access->method('canCreate')->willReturn(true);
        $access->method('isGranted')->willReturn(true);
        $access->method('canWrite')->willReturnCallback($check);
        $access->method('canDelete')->willReturnCallback($check);

        return new VaultService(
            $this->adapter ?? $this->get(LocalEncryptionAdapter::class),
            $this->get(EncryptionServiceInterface::class),
            $access,
            $audit ?? $this->get(AuditLogServiceInterface::class),
            $this->get(ExtensionConfigurationInterface::class),
            $this->get(VaultHttpClientFactoryInterface::class),
            mutationTransaction: $this->get(VaultMutationTransaction::class),
        );
    }

    private function letTheOtherSessionGoOn(): void
    {
        foreach ($this->waiting as $statement) {
            $this->otherSession->executeStatement(...$statement);
        }

        $this->waiting = [];
    }

    /**
     * @param callable(): mixed $operation
     */
    private function failureOf(callable $operation): ?Throwable
    {
        try {
            $operation();
        } catch (Throwable $failure) {
            return $failure;
        }

        return null;
    }

    private function refusesChangedRows(DbalConnection $session): bool
    {
        if (!$session->getDatabasePlatform() instanceof MariaDBPlatform) {
            return false;
        }

        $variable = $session->fetchAssociative("SHOW SESSION VARIABLES LIKE 'innodb_snapshot_isolation'");

        return $variable !== false && $variable['Value'] === 'ON';
    }

    /**
     * @return array<string, mixed>|false
     */
    private function stateOf(string $identifier): array|false
    {
        return $this->otherSession->fetchAssociative(
            'SELECT uid, value_checksum, version, hidden, deleted FROM ' . self::TABLE . ' WHERE identifier = ? ORDER BY deleted',
            [$identifier],
        );
    }

    private function secret(string $identifier): Secret
    {
        $secret = $this->get(SecretRepositoryInterface::class)->findByIdentifierIncludingDisabled($identifier);
        self::assertInstanceOf(Secret::class, $secret);

        return $secret;
    }

    private function connection(): Connection
    {
        return $this->get(ConnectionPool::class)->getConnectionForTable(self::TABLE);
    }
}
