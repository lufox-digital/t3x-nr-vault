<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Functional\Service;

use Doctrine\DBAL\Platforms\PostgreSQLPlatform;
use Doctrine\DBAL\Platforms\SQLitePlatform;
use Netresearch\NrVault\Audit\AuditLogServiceInterface;
use Netresearch\NrVault\Crypto\EncryptionServiceInterface;
use Netresearch\NrVault\Domain\Repository\SecretRepositoryInterface;
use Netresearch\NrVault\Exception\ConcurrentModificationException;
use Netresearch\NrVault\Exception\SecretAlreadyExistsException;
use Netresearch\NrVault\Service\VaultServiceInterface;
use Netresearch\NrVault\Tests\Functional\AbstractVaultFunctionalTestCase;
use Netresearch\NrVault\Tests\Functional\Fixtures\FileKvStore;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use TYPO3\CMS\Core\Core\Environment;
use TYPO3\CMS\Core\Database\ConnectionPool;

/**
 * Real process death must not leave an unaudited, durable mutation.
 */
final class AtomicVaultCrashTest extends AbstractVaultFunctionalTestCase
{
    /** Suffix of the barrier file a worker writes when it reaches its audit write. */
    private const AUDIT_SIGNAL = '.audit';

    protected ?string $backendUserFixture = __DIR__ . '/Fixtures/be_users.csv';

    /** @var array<string, mixed> */
    protected array $extensionConfiguration = [
        'masterKeyProvider'    => 'file',
        'allowCliAccess'       => true,
        'cliAllowedOperations' => 'secret.use,secret.create,secret.rotate,secret.delete',
        'auditHmacEpoch'       => 3,
    ];

    /** @var list<array{process: resource, pipes: array<int, resource>, signal: string, release: string}> */
    private array $workers = [];

    protected function setUp(): void
    {
        parent::setUp();
        if (!function_exists('proc_open') || !function_exists('posix_kill')) {
            self::markTestSkipped(
                'Process-death regression requires proc_open and POSIX signals.',
            );
        }
    }

    protected function tearDown(): void
    {
        foreach ($this->workers as $worker) {
            if (is_resource($worker['process'])) {
                $status = proc_get_status($worker['process']);
                if ($status['running']) {
                    proc_terminate($worker['process'], 9);
                }

                foreach ($worker['pipes'] as $pipe) {
                    if (is_resource($pipe)) {
                        fclose($pipe);
                    }
                }

                proc_close($worker['process']);
            }
        }

        $this->workers = [];
        parent::tearDown();
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function mutationProvider(): iterable
    {
        yield 'creation' => ['store'];
        yield 'rotation' => ['rotate'];
        yield 'deletion' => ['delete'];
    }

    #[Test]
    #[DataProvider('mutationProvider')]
    public function processKilledAfterMutationBeforeAuditCommitLeavesOriginalState(
        string $operation,
    ): void {
        $identifier = 'atomic_crash_' . $operation;
        if ($operation !== 'store') {
            $this
                ->get(VaultServiceInterface::class)
                ->store($identifier, 'synthetic-before');
        }

        $before     = $this->secretRow($identifier);
        $auditCount = $this->successfulAuditCount($identifier);

        $worker = $this->startWorker($identifier, $operation, 'crash');
        $this->waitForSignal($worker, self::AUDIT_SIGNAL, $operation);
        self::assertNotSame(
            $this->secretState($before),
            json_decode(
                (string) file_get_contents($worker['signal'] . '.evidence'),
                true,
                512,
                JSON_THROW_ON_ERROR,
            ),
            'The kill must land after the mutation was written inside the open transaction',
        );
        $status = $this->waitForExit($worker);
        self::assertTrue(
            $status['signaled'],
            'The worker must die by signal, not by a bootstrap error.',
        );
        self::assertSame(9, $status['termsig']);

        self::assertSame($before, $this->secretRow($identifier));
        self::assertSame($auditCount, $this->successfulAuditCount($identifier));
        self::assertTrue(
            $this->get(AuditLogServiceInterface::class)->verifyHashChain()->valid,
        );
    }

    #[Test]
    public function competingRotationCommitsAfterAnotherWriterIsKilled(): void
    {
        $identifier = 'atomic_competing_crash';
        $this
            ->get(VaultServiceInterface::class)
            ->store($identifier, 'synthetic-before');
        $before = $this
            ->get(SecretRepositoryInterface::class)
            ->findByIdentifier($identifier);
        self::assertNotNull($before);
        $auditCount = $this->successfulAuditCount($identifier);

        $first = $this->startWorker($identifier, 'rotate', 'pause-crash');
        $this->waitForSignal($first, self::AUDIT_SIGNAL, 'rotate');
        $second = $this->startWorker($identifier, 'rotate', 'success');
        $this->waitForSignal($second, '.started', 'rotate');
        if ($this
            ->get(ConnectionPool::class)
            ->getConnectionForTable('tx_nrvault_secret')
            ->getDatabasePlatform() instanceof SQLitePlatform) {
            $this->waitForSignal($second, '.busy', 'rotate');
        }

        file_put_contents($first['release'], 'release');

        $firstStatus = $this->waitForExit($first);
        self::assertTrue($firstStatus['signaled']);
        self::assertSame(9, $firstStatus['termsig']);
        $secondStatus = $this->waitForExit($second);
        self::assertSame(
            0,
            $secondStatus['exitcode'],
            $this->workerOutput($second),
        );
        self::assertFileExists($second['signal'] . '.completed');

        $after = $this
            ->get(SecretRepositoryInterface::class)
            ->findByIdentifier($identifier);
        self::assertNotNull($after);
        self::assertSame($before->getVersion() + 1, $after->getVersion());
        self::assertSame(
            'synthetic-success',
            $this
                ->get(EncryptionServiceInterface::class)
                ->decrypt(
                    $after->getEncryptedValue() ?? '',
                    $after->getEncryptedDek(),
                    $after->getDekNonce(),
                    $after->getValueNonce(),
                    $identifier,
                    $after->getEncryptionVersion(),
                    $after->getEncryptionAlgorithm(),
                ),
        );
        self::assertSame(
            $auditCount + 1,
            $this->successfulAuditCount($identifier),
        );
        self::assertTrue(
            $this->get(AuditLogServiceInterface::class)->verifyHashChain()->valid,
        );
    }

    /**
     * Two processes create the same identifier on the stock local wiring. The
     * first holds its uncommitted INSERT open when the second starts.
     */
    #[Test]
    public function ofTwoProcessesThatCreateTheSameSecretTheSecondIsRefused(): void
    {
        $identifier = 'create_race_local';

        $first = $this->startWorker($identifier, 'create', 'pause');
        $this->waitForSignal($first, self::AUDIT_SIGNAL, 'create');
        $second = $this->startWorker($identifier, 'create', 'success');
        $this->waitForSignal($second, '.started', 'create');
        file_put_contents($first['release'], 'release');

        $this->assertFirstCreateWon($identifier, $first, $second);
        self::assertSame(
            'synthetic-pause',
            $this->get(VaultServiceInterface::class)->retrieve($identifier),
        );
    }

    /**
     * An external adapter runs without the mutation lock, so here the insert
     * is all that separates the two processes. The second one is proven to wait
     * inside its INSERT before the first may publish its value. It must fail
     * there: the log of the shared KV store shows that it changed nothing at
     * any time, not only that the first value is there in the end (#599).
     */
    #[Test]
    public function aCreateThatLosesTheInsertNeverWritesToTheExternalStore(): void
    {
        $identifier = 'create_race_external';
        $kvFile     = $this->instancePath . '/kv-store.json';

        $first = $this->startWorker($identifier, 'create', 'pause', $kvFile);
        $this->waitForSignal($first, '.publishing', 'create');
        $second = $this->startWorker($identifier, 'create', 'success', $kvFile);
        $this->waitUntilInsertBlocks($second);
        file_put_contents($first['release'], 'release');

        $this->assertFirstCreateWon($identifier, $first, $second);
        self::assertSame(
            ['pause:create:' . $identifier],
            (new FileKvStore($kvFile, 'test'))->changes(),
        );
    }

    /**
     * Two processes store the same existing secret through an external adapter
     * at once (#576). The first holds its row update open inside its
     * transaction, before it writes the key. The second is proven to wait for
     * that row lock, so both hold the revision they read. After the first
     * commits, the second finds its revision replaced and is refused with the
     * retryable ConcurrentModificationException. The log of the shared KV store
     * shows that it never changed the key, and a repeated store then succeeds.
     */
    #[Test]
    public function ofTwoProcessesThatStoreTheSameSecretOneWinsAndTheOtherIsRefusedRetryably(): void
    {
        $platform = $this->get(ConnectionPool::class)->getConnectionForTable('tx_nrvault_secret')->getDatabasePlatform();
        if ($platform instanceof SQLitePlatform) {
            self::markTestSkipped('SQLite has no row lock to wait for: its worker retries the whole store with a fresh read.');
        }

        $identifier = 'store_race_external';
        $kvFile     = $this->instancePath . '/kv-store-store-race.json';
        $kv         = new FileKvStore($kvFile, 'test');

        $seed = $this->startWorker($identifier, 'create', 'success', $kvFile);
        self::assertSame(0, $this->waitForExit($seed)['exitcode'], $this->workerOutput($seed));
        $revisionBefore = $this->secretRevision($identifier);

        $first = $this->startWorker($identifier, 'store', 'pause', $kvFile);
        $this->waitForSignal($first, '.publishing', 'store');
        $second = $this->startWorker($identifier, 'store', 'success', $kvFile);
        $this->waitUntilInsertBlocks($second, 'UPDATE', 'store');
        file_put_contents($first['release'], 'release');

        self::assertSame(0, $this->waitForExit($first)['exitcode'], $this->workerOutput($first));
        self::assertSame(17, $this->waitForExit($second)['exitcode'], 'The second store must be refused');
        self::assertStringContainsString(ConcurrentModificationException::class, $this->workerOutput($second));

        self::assertSame(
            ['success:create:' . $identifier, 'pause:write:' . $identifier],
            $kv->changes(),
            'The refused store never changed the key',
        );
        self::assertSame($revisionBefore + 1, $this->secretRevision($identifier), 'Only the first store advanced the revision');
        self::assertSame(2, $this->successfulAuditCount($identifier), 'The create and the first store are audited, the refused store is not');
        self::assertSame('synthetic-pause', $this->retrieveThroughWorker($identifier, $kvFile));

        $retry = $this->startWorker($identifier, 'store', 'success', $kvFile);
        self::assertSame(0, $this->waitForExit($retry)['exitcode'], $this->workerOutput($retry));
        self::assertSame($revisionBefore + 2, $this->secretRevision($identifier));
        self::assertSame('synthetic-success', $this->retrieveThroughWorker($identifier, $kvFile));
    }

    /**
     * The test process has no external store, so a value kept there is read by
     * a worker that has.
     */
    private function retrieveThroughWorker(string $identifier, string $kvFile): string
    {
        $reader = $this->startWorker($identifier, 'retrieve', 'success', $kvFile);
        self::assertSame(0, $this->waitForExit($reader)['exitcode'], $this->workerOutput($reader));

        return (string) file_get_contents($reader['signal'] . '.value');
    }

    /**
     * @param array{process: resource, pipes: array<int, resource>, signal: string, release: string} $first
     * @param array{process: resource, pipes: array<int, resource>, signal: string, release: string} $second
     */
    private function assertFirstCreateWon(string $identifier, array $first, array $second): void
    {
        self::assertSame(0, $this->waitForExit($first)['exitcode'], $this->workerOutput($first));
        self::assertSame(17, $this->waitForExit($second)['exitcode'], 'The second create must fail');
        self::assertStringContainsString(SecretAlreadyExistsException::class, $this->workerOutput($second));

        $row = $this->secretRow($identifier);
        self::assertIsArray($row);
        self::assertSame(1, $this->successfulAuditCount($identifier), 'Only the first create is audited');
        self::assertSame(1, is_numeric($row['version']) ? (int) $row['version'] : null);
        self::assertTrue(
            $this->get(AuditLogServiceInterface::class)->verifyHashChain()->valid,
        );
    }

    /**
     * Wait until the database reports the worker's INSERT as waiting. SQLite
     * has no waiting statement: it refuses the write, which the worker signals.
     *
     * @param array{process: resource, pipes: array<int, resource>, signal: string, release: string} $worker
     */
    private function waitUntilInsertBlocks(array $worker, string $statement = 'INSERT INTO', string $operation = 'create'): void
    {
        $connection = $this->get(ConnectionPool::class)->getConnectionForTable('tx_nrvault_secret');
        $platform   = $connection->getDatabasePlatform();
        if ($platform instanceof SQLitePlatform) {
            $this->waitForSignal($worker, '.busy', $operation);

            return;
        }

        $query = $platform instanceof PostgreSQLPlatform
            ? "SELECT COUNT(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock' AND query LIKE '" . $statement . "%tx_nrvault_secret%'"
            : "SELECT COUNT(*) FROM information_schema.PROCESSLIST WHERE INFO LIKE '" . $statement . "%tx_nrvault_secret%'";
        $deadline = microtime(true) + 10;
        do {
            $waiting = $connection->executeQuery($query)->fetchOne();
            if (is_numeric($waiting) && (int) $waiting === 1) {
                return;
            }

            usleep(10000);
        } while (microtime(true) < $deadline);

        self::fail('The second ' . $statement . ' never waited for the first: ' . $this->workerOutput($worker));
    }

    /**
     * @return array<string, mixed>|false
     */
    private function secretRow(string $identifier): array|false
    {
        return $this
            ->get(ConnectionPool::class)
            ->getConnectionForTable('tx_nrvault_secret')
            ->select(['*'], 'tx_nrvault_secret', ['identifier' => $identifier])
            ->fetchAssociative();
    }

    /**
     * Rows come from Connection::select(), which applies TYPO3's default
     * restrictions: a soft-deleted secret reads as absent, so a deletion shows
     * up as `exists` turning false. The worker reads its evidence the same way.
     *
     * @param array<string, mixed>|false $row
     *
     * @return array{exists: bool, version: int|null}
     */
    private function secretState(array|false $row): array
    {
        return [
            'exists'  => $row !== false,
            'version' => $row !== false && is_numeric($row['version'] ?? null) ? (int) $row['version'] : null,
        ];
    }

    private function secretRevision(string $identifier): int
    {
        $row = $this->secretRow($identifier);
        self::assertIsArray($row);
        self::assertIsNumeric($row['revision']);

        return (int) $row['revision'];
    }

    private function successfulAuditCount(string $identifier): int
    {
        return (int) $this
            ->get(ConnectionPool::class)
            ->getConnectionForTable('tx_nrvault_audit_log')
            ->count(
                '*',
                'tx_nrvault_audit_log',
                ['secret_identifier' => $identifier, 'success' => 1],
            );
    }

    /**
     * @return array{process: resource, pipes: array<int, resource>, signal: string, release: string}
     */
    private function startWorker(
        string $identifier,
        string $operation,
        string $mode,
        string $kvFile = '',
    ): array {
        $globalConfiguration = $GLOBALS['TYPO3_CONF_VARS'] ?? null;
        self::assertIsArray($globalConfiguration);
        $databaseConfiguration = $globalConfiguration['DB'] ?? null;
        self::assertIsArray($databaseConfiguration);
        $extensions = $globalConfiguration['EXTENSIONS'] ?? null;
        self::assertIsArray($extensions);
        $extension = $extensions['nr_vault'] ?? null;
        self::assertIsArray($extension);
        $signal            = $this->instancePath . '/atomic-worker-' . bin2hex(random_bytes(6));
        $configurationFile = $signal . '.json';
        $configuration     = [
            'autoload'    => dirname(__DIR__, 3) . '/.Build/vendor/autoload.php',
            'environment' => [
                'project' => Environment::getProjectPath(),
                'public'  => Environment::getPublicPath(),
                'var'     => Environment::getVarPath(),
                'config'  => Environment::getConfigPath(),
            ],
            'database'   => $databaseConfiguration,
            'extension'  => $extension,
            'identifier' => $identifier,
            'operation'  => $operation,
            'mode'       => $mode,
            'signal'     => $signal,
            'release'    => $signal . '.release',
            'atomic'     => getenv('NR_VAULT_TEST_LEGACY') !== '1',
            'kvFile'     => $kvFile,
        ];
        file_put_contents(
            $configurationFile,
            json_encode($configuration, JSON_THROW_ON_ERROR),
        );
        chmod($configurationFile, 0o600);
        // nosemgrep: netresearch.php.lang.security.exec-use.exec-use - argv array, no shell; fixed PHP_BINARY and worker path, test-generated isolated configuration path
        $process = proc_open(
            [
                PHP_BINARY,
                __DIR__ . '/Fixtures/atomic-vault-worker.php',
                $configurationFile,
            ],
            [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
            $pipes,
        );
        self::assertIsResource($process);
        fclose($pipes[0]);
        unset($pipes[0]);
        foreach ($pipes as $pipe) {
            stream_set_blocking($pipe, false);
        }

        $worker = [
            'process' => $process,
            'pipes'   => $pipes,
            'signal'  => $signal,
            'release' => $signal . '.release',
        ];
        $this->workers[] = $worker;

        return $worker;
    }

    /**
     * @param array{process: resource, pipes: array<int, resource>, signal: string, release: string} $worker
     */
    private function waitForSignal(
        array $worker,
        string $suffix,
        string $expected,
    ): void {
        $deadline = microtime(true) + 10;
        do {
            clearstatcache(true, $worker['signal'] . $suffix);
            if (is_file($worker['signal'] . $suffix)) {
                self::assertSame(
                    $expected,
                    file_get_contents($worker['signal'] . $suffix),
                );

                return;
            }

            $status = proc_get_status($worker['process']);
            if (!$status['running']) {
                self::fail(
                    'Worker stopped before its barrier: ' . $this->workerOutput($worker),
                );
            }

            usleep(10000);
        } while (microtime(true) < $deadline);

        self::fail(
            'Worker never reached the expected barrier: ' . $this->workerOutput($worker),
        );
    }

    /**
     * @param array{process: resource, pipes: array<int, resource>, signal: string, release: string} $worker
     *
     * @return array{command: string, pid: int, running: bool, signaled: bool, stopped: bool, exitcode: int, termsig: int, stopsig: int}
     */
    private function waitForExit(array $worker): array
    {
        $deadline = microtime(true) + 10;
        do {
            $status = proc_get_status($worker['process']);
            if (!$status['running']) {
                $this
                    ->get(ConnectionPool::class)
                    ->getConnectionForTable('tx_nrvault_secret')
                    ->close();

                return $status;
            }

            usleep(10000);
        } while (microtime(true) < $deadline);

        self::fail(
            'Worker did not finish within the deadline: ' . $this->workerOutput($worker),
        );
    }

    /**
     * @param array{process: resource, pipes: array<int, resource>, signal: string, release: string} $worker
     */
    private function workerOutput(array $worker): string
    {
        $output = '';
        foreach ($worker['pipes'] as $pipe) {
            $output .= stream_get_contents($pipe);
        }

        return $output;
    }
}
