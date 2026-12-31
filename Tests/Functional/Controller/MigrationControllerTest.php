<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Functional\Controller;

use Doctrine\DBAL\Schema\Table;
use Doctrine\DBAL\Types\Types;
use GuzzleHttp\Psr7\ServerRequest;
use Netresearch\NrVault\Audit\AuditLogEntry;
use Netresearch\NrVault\Audit\AuditLogFilter;
use Netresearch\NrVault\Audit\AuditLogServiceInterface;
use Netresearch\NrVault\Controller\MigrationController;
use Netresearch\NrVault\Domain\Dto\MigrationResult;
use Netresearch\NrVault\Domain\Dto\SecretRecordLink;
use Netresearch\NrVault\Event\SecretCreatedEvent;
use Netresearch\NrVault\Exception\VaultException;
use Netresearch\NrVault\Hook\RecordLinkFactoryInterface;
use Netresearch\NrVault\Service\Detection\DatabaseSecretFinding;
use Netresearch\NrVault\Service\SecretDetectionService;
use Netresearch\NrVault\Service\SecretDetectionServiceInterface;
use Netresearch\NrVault\Service\UncheckedColumnsInterface;
use Netresearch\NrVault\Service\VaultServiceInterface;
use Netresearch\NrVault\Tests\Functional\AbstractVaultFunctionalTestCase;
use Netresearch\NrVault\Tests\Functional\Fixtures\EventListenerTrait;
use Netresearch\NrVault\Utility\IdentifierValidator;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\Attributes\TestWith;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use ReflectionClass;
use ReflectionMethod;
use TYPO3\CMS\Backend\Routing\Route;
use TYPO3\CMS\Core\Core\SystemEnvironmentBuilder;
use TYPO3\CMS\Core\Database\Connection;
use TYPO3\CMS\Core\Database\ConnectionPool;
use TYPO3\CMS\Core\Http\NormalizedParams;
use TYPO3\CMS\Core\Localization\LanguageServiceFactory;
use TYPO3\CMS\Core\Schema\TcaSchemaFactory;

use function is_array;

/**
 * Functional tests for MigrationController.
 *
 * Tests the backend module controller for secret detection and migration.
 * These tests verify that the controller's dependencies are properly configured.
 */
#[CoversClass(MigrationController::class)]
#[CoversClass(SecretDetectionService::class)]
final class MigrationControllerTest extends AbstractVaultFunctionalTestCase
{
    use EventListenerTrait;

    private const FIXTURE_TABLE = 'tx_nrvault_test_migration';

    private const TABLE_WITHOUT_UID = 'tx_nrvault_test_no_uid';

    private const FIXTURE_COLUMN = 'secret_value';

    private const SECOND_COLUMN = 'second_secret';

    private const CLEANUP_REASON = 'test cleanup';

    protected ?string $backendUserFixture = __DIR__ . '/Fixtures/be_users.csv';

    /**
     * The migrations write audit entries (store, retrieve, delete); the HMAC
     * chain must still verify afterwards (Tests/AGENTS.md). The fixture table
     * and the parent cleanup run even when it does not.
     */
    protected function tearDown(): void
    {
        try {
            if (isset($GLOBALS['TYPO3_CONF_VARS'])) {
                self::assertTrue(
                    $this->get(AuditLogServiceInterface::class)->verifyHashChain()->isValid(),
                    'The audit chain must verify after the scenario',
                );
            }
        } finally {
            try {
                $tca = $GLOBALS['TCA'] ?? null;
                if (is_array($tca) && isset($tca[self::FIXTURE_TABLE])) {
                    unset($tca[self::FIXTURE_TABLE]);
                    $GLOBALS['TCA'] = $tca;

                    /** @phpstan-ignore method.internal */
                    $this->get(TcaSchemaFactory::class)->rebuild($tca);
                }

                if (isset($GLOBALS['TYPO3_CONF_VARS'])) {
                    $schemaManager = $this->get(ConnectionPool::class)
                        ->getConnectionForTable(self::FIXTURE_TABLE)
                        ->createSchemaManager();
                    if ($schemaManager->tablesExist([self::FIXTURE_TABLE])) {
                        $schemaManager->dropTable(self::FIXTURE_TABLE);
                    }
                }
            } finally {
                parent::tearDown();
            }
        }
    }

    #[Test]
    public function secretDetectionServiceIsInjectable(): void
    {
        $detectionService = $this->get(SecretDetectionServiceInterface::class);

        self::assertInstanceOf(SecretDetectionServiceInterface::class, $detectionService);
    }

    #[Test]
    public function secretDetectionServiceCanScanWithNoResults(): void
    {
        $detectionService = $this->get(SecretDetectionServiceInterface::class);

        // With a clean database, scan should return empty results
        $findings = $detectionService->scan();

        self::assertIsArray($findings);
    }

    #[Test]
    public function secretDetectionServiceCountsDetectedSecrets(): void
    {
        $detectionService = $this->get(SecretDetectionServiceInterface::class);

        // First scan to populate findings
        $detectionService->scan();

        // Count should be 0 or more
        $count = $detectionService->getDetectedSecretsCount();

        self::assertGreaterThanOrEqual(0, $count);
    }

    #[Test]
    public function secretDetectionServiceGroupsBySeverity(): void
    {
        $detectionService = $this->get(SecretDetectionServiceInterface::class);

        // First scan to populate findings
        $detectionService->scan();

        // Get grouped findings
        $grouped = $detectionService->getDetectedSecretsBySeverity();

        self::assertIsArray($grouped);
    }

    /**
     * Changing the hidden table and column after configuration cannot replace
     * the server-approved target. The whole request is refused before either
     * the approved fixture column or the attacker-selected user column changes.
     */
    #[Test]
    public function executeRejectsATargetChangedAfterConfiguration(): void
    {
        $this->createMigrationFixtureTable();
        $this->registerFixtureTca();
        $connectionPool = $this->get(ConnectionPool::class);
        $fixture        = $connectionPool->getConnectionForTable(self::FIXTURE_TABLE);
        $fixture->insert(self::FIXTURE_TABLE, [self::SECOND_COLUMN => 'approved-plaintext']);

        $fixtureUid = (int) $fixture->lastInsertId();

        $nonce    = $this->approveMigrationTargets('database:' . self::FIXTURE_TABLE . '.' . self::SECOND_COLUMN);
        $response = $this->invokeExecute([[
            'table'             => 'be_users',
            'column'            => 'username',
            'identifierPattern' => 'tampered_{uid}',
        ]], $nonce);

        self::assertSame(403, $response->getStatusCode());
        self::assertSame(
            'admin',
            $connectionPool->getConnectionForTable('be_users')->select(['username'], 'be_users', ['uid' => 1])->fetchOne(),
            'The attacker-selected column stays unchanged',
        );
        self::assertSame(
            'approved-plaintext',
            $fixture->select([self::SECOND_COLUMN], self::FIXTURE_TABLE, ['uid' => $fixtureUid])->fetchOne(),
            'No approved target is processed after a tampered entry',
        );
        self::assertFalse($this->get(VaultServiceInterface::class)->exists('tampered_1'), 'No attacker-selected value is stored');
    }

    /**
     * A scanner finding is not sufficient authority: a delegated backend user
     * also needs Core read and write access to its table before execution.
     */
    #[Test]
    public function executeRejectsAScannerTargetWithoutCoreTableAuthority(): void
    {
        $this->createMigrationFixtureTable();
        $this->registerFixtureTca();
        $connection = $this->get(ConnectionPool::class)->getConnectionForTable(self::FIXTURE_TABLE);
        $connection->insert(self::FIXTURE_TABLE, [self::SECOND_COLUMN => 'delegated-plaintext']);

        $uid = (int) $connection->lastInsertId();

        $this->get(ConnectionPool::class)->getConnectionForTable('be_groups')->update(
            'be_groups',
            [
                'custom_options' => 'tx_nrvault:vault.configure,tx_nrvault:secret.create',
                'tables_select'  => self::FIXTURE_TABLE,
            ],
            ['uid' => 10],
        );

        $user = $this->setUpBackendUser(3);

        try {
            self::assertTrue($user->check('tables_select', self::FIXTURE_TABLE));
            self::assertFalse($user->check('tables_modify', self::FIXTURE_TABLE));

            $nonce    = $this->approveMigrationTargets('database:' . self::FIXTURE_TABLE . '.' . self::SECOND_COLUMN);
            $response = $this->invokeExecute([[
                'table'             => self::FIXTURE_TABLE,
                'column'            => self::SECOND_COLUMN,
                'identifierPattern' => 'delegated_{uid}',
            ]], $nonce);
        } finally {
            $this->setUpBackendUser(1);
        }

        self::assertSame(403, $response->getStatusCode());
        self::assertSame(
            'delegated-plaintext',
            $connection->select([self::SECOND_COLUMN], self::FIXTURE_TABLE, ['uid' => $uid])->fetchOne(),
            'The unauthorized source value stays unchanged',
        );
        self::assertFalse($this->get(VaultServiceInterface::class)->exists('delegated_' . $uid), 'No unauthorized value is stored');
    }

    /**
     * An unchanged server-approved scanner target remains migratable for an
     * actor with Core table and field authority.
     */
    #[Test]
    public function executeMigratesAnApprovedAuthorizedTarget(): void
    {
        $this->createMigrationFixtureTable();
        $this->registerFixtureTca();
        $connection = $this->get(ConnectionPool::class)->getConnectionForTable(self::FIXTURE_TABLE);
        $connection->insert(self::FIXTURE_TABLE, [self::SECOND_COLUMN => 'authorized-plaintext']);

        $uid = (int) $connection->lastInsertId();

        $nonce    = $this->approveMigrationTargets('database:' . self::FIXTURE_TABLE . '.' . self::SECOND_COLUMN);
        $response = $this->invokeExecute([[
            'table'             => self::FIXTURE_TABLE,
            'column'            => self::SECOND_COLUMN,
            'identifierPattern' => 'authorized_{uid}',
        ]], $nonce);

        $identifier = 'authorized_' . $uid;
        self::assertSame(302, $response->getStatusCode());
        self::assertSame(
            $identifier,
            $connection->select([self::SECOND_COLUMN], self::FIXTURE_TABLE, ['uid' => $uid])->fetchOne(),
            'The approved column holds its vault identifier',
        );
        $vaultService = $this->get(VaultServiceInterface::class);
        self::assertSame('authorized-plaintext', $vaultService->retrieve($identifier));
        $vaultService->delete($identifier, self::CLEANUP_REASON);
    }

    /**
     * End-to-end migration: a plaintext column value is stored in the vault and
     * the column is rewritten to a VALID vault identifier.
     *
     * This is the regression guard for the `{{uid}}` double-brace bug in the
     * configure step (`MigrationController::configureAction`): the migration
     * substitutes `{uid}` in the identifier pattern via `str_replace`. A
     * double-brace pattern (`table__column__{{uid}}`) leaves literal braces
     * after substitution, which `IdentifierValidator` rejects — so
     * `VaultService::store()` throws and EVERY column migration fails. Here we
     * drive the (private) `migrateColumn` with the single-brace pattern the
     * fixed controller produces and assert the secret is actually stored and
     * the column now holds a syntactically valid identifier.
     */
    #[Test]
    public function migrateColumnStoresSecretAndRewritesColumnWithValidIdentifier(): void
    {
        $this->createMigrationFixtureTable();
        $connectionPool = $this->get(ConnectionPool::class);
        $connection     = $connectionPool->getConnectionForTable(self::FIXTURE_TABLE);
        $connection->insert(self::FIXTURE_TABLE, [self::FIXTURE_COLUMN => 'plaintext-api-key']);

        $uid = (int) $connection->lastInsertId();

        // Pattern exactly as the fixed configureAction builds it: single braces.
        $pattern = self::FIXTURE_TABLE . '__' . self::FIXTURE_COLUMN . '__{uid}';
        $result  = $this->invokeMigrateColumn(self::FIXTURE_TABLE, self::FIXTURE_COLUMN, $pattern);

        self::assertSame(1, $result->migrated, 'Expected exactly one row to be migrated');
        self::assertSame(0, $result->failed, 'Migration must not report failures: ' . ($result->error ?? ''));

        // The column now holds the substituted identifier, which must be valid.
        $expectedIdentifier = self::FIXTURE_TABLE . '__' . self::FIXTURE_COLUMN . '__' . $uid;
        self::assertTrue(
            IdentifierValidator::isValid($expectedIdentifier),
            'The substituted identifier must pass IdentifierValidator',
        );

        $storedColumn = $connection
            ->select([self::FIXTURE_COLUMN], self::FIXTURE_TABLE, ['uid' => $uid])
            ->fetchOne();
        self::assertSame($expectedIdentifier, $storedColumn, 'Column must be rewritten with the vault identifier');

        // The secret is actually retrievable from the vault under that identifier.
        $vaultService = $this->get(VaultServiceInterface::class);
        self::assertTrue($vaultService->exists($expectedIdentifier));
        self::assertSame('plaintext-api-key', $vaultService->retrieve($expectedIdentifier));

        // The record link is stored under metadata with the keys orphan
        // cleanup reads (#565), not as originalTable/originalColumn/originalUid.
        $metadataJson = $connectionPool->getConnectionForTable('tx_nrvault_secret')
            ->select(['metadata'], 'tx_nrvault_secret', ['identifier' => $expectedIdentifier])
            ->fetchOne();
        self::assertIsString($metadataJson);
        self::assertSame(
            ['source' => 'migration', 'table' => self::FIXTURE_TABLE, 'field' => self::FIXTURE_COLUMN, 'uid' => $uid],
            json_decode($metadataJson, true),
        );

        $vaultService->delete($expectedIdentifier, self::CLEANUP_REASON);
    }

    /**
     * The secret is stored when a listener of its event throws, so the column
     * must name it: it would keep the plaintext otherwise.
     */
    #[Test]
    public function aRowWhoseListenerThrowsIsMigrated(): void
    {
        $this->createMigrationFixtureTable();
        $connection = $this->get(ConnectionPool::class)->getConnectionForTable(self::FIXTURE_TABLE);
        $connection->insert(self::FIXTURE_TABLE, [self::FIXTURE_COLUMN => 'plaintext-api-key']);
        $this->listen(SecretCreatedEvent::class, static function (): never {
            throw new VaultException('Internal detail of a listener', 1798052493);
        });

        $result = $this->invokeMigrateColumn(self::FIXTURE_TABLE, self::FIXTURE_COLUMN, self::FIXTURE_TABLE . '__' . self::FIXTURE_COLUMN . '__{uid}');

        self::assertSame([1, 0], [$result->migrated, $result->failed]);
        $identifier = $connection->select([self::FIXTURE_COLUMN], self::FIXTURE_TABLE, [])->fetchOne();
        self::assertIsString($identifier);
        self::assertSame('plaintext-api-key', $this->get(VaultServiceInterface::class)->retrieve($identifier));
    }

    /**
     * Bug characterisation: the OLD double-brace pattern leaves literal braces
     * after `{uid}` substitution, producing an INVALID identifier so the row
     * fails to migrate and nothing is stored. This documents precisely why the
     * `{{uid}}` regression broke every backend column migration.
     */
    #[Test]
    public function migrateColumnWithDoubleBracePatternFailsAndStoresNothing(): void
    {
        $this->createMigrationFixtureTable();
        $connectionPool = $this->get(ConnectionPool::class);
        $connection     = $connectionPool->getConnectionForTable(self::FIXTURE_TABLE);
        $connection->insert(self::FIXTURE_TABLE, [self::FIXTURE_COLUMN => 'plaintext-api-key']);

        $uid = (int) $connection->lastInsertId();

        // The buggy pattern: double braces around uid.
        $buggyPattern = self::FIXTURE_TABLE . '__' . self::FIXTURE_COLUMN . '__{{uid}}';
        $result       = $this->invokeMigrateColumn(self::FIXTURE_TABLE, self::FIXTURE_COLUMN, $buggyPattern);

        self::assertSame(0, $result->migrated, 'A literal-brace identifier must not migrate');
        self::assertSame(1, $result->failed, 'The row must be reported as failed');

        // Column is untouched and nothing landed in the vault.
        $storedColumn = $connection
            ->select([self::FIXTURE_COLUMN], self::FIXTURE_TABLE, ['uid' => $uid])
            ->fetchOne();
        self::assertSame('plaintext-api-key', $storedColumn, 'Failed migration must leave the column unchanged');

        $vaultService     = $this->get(VaultServiceInterface::class);
        $brokenIdentifier = self::FIXTURE_TABLE . '__' . self::FIXTURE_COLUMN . '__{' . $uid . '}';
        self::assertFalse($vaultService->exists($brokenIdentifier));
    }

    /**
     * A pattern without {uid} gives every row the same identifier. With more
     * than one row to migrate, the module refuses before it stores anything:
     * each store would overwrite the previous row's secret, and the record
     * link would name only the last row.
     */
    #[Test]
    public function migrateColumnRefusesAPatternWithoutUidForSeveralRows(): void
    {
        $this->createMigrationFixtureTable();
        $connection = $this->get(ConnectionPool::class)->getConnectionForTable(self::FIXTURE_TABLE);
        $connection->insert(self::FIXTURE_TABLE, [self::FIXTURE_COLUMN => 'first-plaintext']);
        $connection->insert(self::FIXTURE_TABLE, [self::FIXTURE_COLUMN => 'second-plaintext']);

        $result = $this->invokeMigrateColumn(self::FIXTURE_TABLE, self::FIXTURE_COLUMN, 'shared_api_key');

        self::assertNotNull($result->error, 'The pattern must be refused');
        self::assertStringContainsString('{uid}', $result->error);
        self::assertFalse($this->get(VaultServiceInterface::class)->exists('shared_api_key'), 'Nothing may be stored');
        self::assertSame(
            ['first-plaintext', 'second-plaintext'],
            $connection->select([self::FIXTURE_COLUMN], self::FIXTURE_TABLE, [], [], ['uid' => 'ASC'])->fetchFirstColumn(),
            'The columns stay unchanged',
        );
    }

    /**
     * A single row may still get a fixed identifier.
     */
    #[Test]
    public function migrateColumnAcceptsAPatternWithoutUidForOneRow(): void
    {
        $this->createMigrationFixtureTable();
        $connection = $this->get(ConnectionPool::class)->getConnectionForTable(self::FIXTURE_TABLE);
        $connection->insert(self::FIXTURE_TABLE, [self::FIXTURE_COLUMN => 'only-plaintext']);

        $result = $this->invokeMigrateColumn(self::FIXTURE_TABLE, self::FIXTURE_COLUMN, 'single_api_key');

        self::assertSame(1, $result->migrated, 'Expected the one row to be migrated: ' . ($result->error ?? ''));
        $vaultService = $this->get(VaultServiceInterface::class);
        self::assertSame('only-plaintext', $vaultService->retrieve('single_api_key'));
        $vaultService->delete('single_api_key', self::CLEANUP_REASON);
    }

    /**
     * Two columns migrated with the same `{uid}` pattern give their row the
     * same identifier. store() on that identifier would rotate the first
     * secret: its value and record link would become the second column's.
     * The second column's row fails instead, names the identifier, and keeps
     * its plaintext; the first secret keeps its value and link.
     */
    #[Test]
    public function migrateColumnRefusesAnIdentifierAnotherColumnAlreadyHolds(): void
    {
        $this->createMigrationFixtureTable();
        $connectionPool = $this->get(ConnectionPool::class);
        $connection     = $connectionPool->getConnectionForTable(self::FIXTURE_TABLE);
        $connection->insert(self::FIXTURE_TABLE, [self::FIXTURE_COLUMN => 'first-column-secret', self::SECOND_COLUMN => 'second-column-secret']);

        $uid = (int) $connection->lastInsertId();

        $first  = $this->invokeMigrateColumn(self::FIXTURE_TABLE, self::FIXTURE_COLUMN, 'collide_{uid}');
        $second = $this->invokeMigrateColumn(self::FIXTURE_TABLE, self::SECOND_COLUMN, 'collide_{uid}');

        self::assertSame(1, $first->migrated, 'The first column migrates: ' . ($first->error ?? ''));
        self::assertSame(0, $second->migrated, 'The second column must not reuse the identifier');
        self::assertSame(1, $second->failed);
        self::assertStringContainsString('collide_' . $uid, (string) $second->error);

        $row = $connection->select([self::FIXTURE_COLUMN, self::SECOND_COLUMN], self::FIXTURE_TABLE, ['uid' => $uid])->fetchAssociative();
        self::assertSame(['collide_' . $uid, 'second-column-secret'], [$row[self::FIXTURE_COLUMN] ?? null, $row[self::SECOND_COLUMN] ?? null]);

        $vaultService = $this->get(VaultServiceInterface::class);
        self::assertSame('first-column-secret', $vaultService->retrieve('collide_' . $uid), 'The first secret keeps its value');
        $metadataJson = $connectionPool->getConnectionForTable('tx_nrvault_secret')
            ->select(['metadata'], 'tx_nrvault_secret', ['identifier' => 'collide_' . $uid])
            ->fetchOne();
        self::assertIsString($metadataJson);
        self::assertSame(
            ['source' => 'migration', 'table' => self::FIXTURE_TABLE, 'field' => self::FIXTURE_COLUMN, 'uid' => $uid],
            json_decode($metadataJson, true),
            'The first secret keeps its record link',
        );

        $vaultService->delete('collide_' . $uid, self::CLEANUP_REASON);
    }

    /**
     * A secret that another request creates after the migration started this
     * row and before it writes (#599). The record link is built in exactly
     * that window, so the factory stands in for the other request. The row
     * must lose against the insert: the other secret keeps its value and its
     * version, and the column keeps its plaintext.
     */
    #[Test]
    public function aSecretCreatedWhileTheRowIsMigratedIsNotRotated(): void
    {
        $this->createMigrationFixtureTable();
        $connection = $this->get(ConnectionPool::class)->getConnectionForTable(self::FIXTURE_TABLE);
        $connection->insert(self::FIXTURE_TABLE, [self::FIXTURE_COLUMN => 'row-plaintext']);

        $uid          = (int) $connection->lastInsertId();
        $identifier   = 'race_' . $uid;
        $vaultService = $this->get(VaultServiceInterface::class);

        $linkFactory = $this->createMock(RecordLinkFactoryInterface::class);
        $linkFactory->expects(self::once())->method('forField')->willReturnCallback(
            static function () use ($vaultService, $identifier): array {
                $vaultService->store($identifier, 'other-request-secret');

                return ['source' => 'migration'];
            },
        );

        $result = $this->invokeMigrateColumn(
            self::FIXTURE_TABLE,
            self::FIXTURE_COLUMN,
            'race_{uid}',
            $this->controllerWithLinkFactory($linkFactory),
        );

        self::assertSame('other-request-secret', $vaultService->retrieve($identifier), 'The other secret keeps its value');
        self::assertSame([], $vaultService->getMetadata($identifier)->metadata, 'The other secret gets no record link of this row');
        self::assertSame([0, 1], [$result->migrated, $result->failed]);
        self::assertStringContainsString('Identifier already in use, row left unchanged: ' . $identifier, (string) $result->error);
        self::assertSame('row-plaintext', $this->fixtureValue($uid), 'The row keeps its plaintext');

        $vaultService->delete($identifier, self::CLEANUP_REASON);
    }

    /**
     * A rerun after a run that created the secret but did not rewrite the
     * column. The collision is reported as before and is no access denial:
     * the pre-check finds the identifier, so create() is not reached.
     */
    #[Test]
    public function aRerunOverASecretAnEarlierRunCreatedWritesNoDenial(): void
    {
        $this->createMigrationFixtureTable();
        $connection = $this->get(ConnectionPool::class)->getConnectionForTable(self::FIXTURE_TABLE);
        $connection->insert(self::FIXTURE_TABLE, [self::FIXTURE_COLUMN => 'half-done-plaintext']);

        $uid          = (int) $connection->lastInsertId();
        $identifier   = 'half_' . $uid;
        $vaultService = $this->get(VaultServiceInterface::class);
        $vaultService->store($identifier, 'half-done-plaintext');

        $result = $this->invokeMigrateColumn(self::FIXTURE_TABLE, self::FIXTURE_COLUMN, 'half_{uid}');

        self::assertSame([0, 1], [$result->migrated, $result->failed]);
        self::assertStringContainsString('Identifier already in use, row left unchanged: ' . $identifier, (string) $result->error);
        $denials = array_filter(
            $this->get(AuditLogServiceInterface::class)->query(AuditLogFilter::forSecret($identifier)),
            static fn (AuditLogEntry $entry): bool => $entry->action === 'access_denied',
        );
        self::assertSame([], $denials, 'A migration collision is no access denial');

        $vaultService->delete($identifier, self::CLEANUP_REASON);
    }

    /**
     * A row that already holds a vault identifier is skipped: nothing is
     * stored and the column stays as it is.
     */
    #[Test]
    public function migrateColumnSkipsARowThatAlreadyHoldsAnIdentifier(): void
    {
        $this->createMigrationFixtureTable();
        $connection = $this->get(ConnectionPool::class)->getConnectionForTable(self::FIXTURE_TABLE);
        $existing   = IdentifierValidator::generateUuid();
        $connection->insert(self::FIXTURE_TABLE, [self::FIXTURE_COLUMN => $existing]);
        $uid = (int) $connection->lastInsertId();

        $result = $this->invokeMigrateColumn(self::FIXTURE_TABLE, self::FIXTURE_COLUMN, 'skip_{uid}');

        self::assertSame([0, 1, 0], [$result->migrated, $result->skipped, $result->failed]);
        self::assertFalse($this->get(VaultServiceInterface::class)->exists('skip_' . $uid), 'Nothing may be stored');
        self::assertSame($existing, $connection->select([self::FIXTURE_COLUMN], self::FIXTURE_TABLE, ['uid' => $uid])->fetchOne());
    }

    /**
     * A second run over a migrated column (#594). The column holds the
     * identifier the default pattern gave it, which is no UUID, so the
     * identifier check does not recognise it. The row is skipped, counted as
     * skipped and not as failed, and the secret keeps the original value
     * instead of becoming its own identifier.
     */
    #[Test]
    public function aSecondRunSkipsTheRowsTheFirstRunMigrated(): void
    {
        $this->createMigrationFixtureTable();
        $connection = $this->get(ConnectionPool::class)->getConnectionForTable(self::FIXTURE_TABLE);
        $connection->insert(self::FIXTURE_TABLE, [self::FIXTURE_COLUMN => 'rerun-plaintext']);

        $uid        = (int) $connection->lastInsertId();
        $pattern    = self::FIXTURE_TABLE . '__' . self::FIXTURE_COLUMN . '__{uid}';
        $identifier = self::FIXTURE_TABLE . '__' . self::FIXTURE_COLUMN . '__' . $uid;

        $first  = $this->invokeMigrateColumn(self::FIXTURE_TABLE, self::FIXTURE_COLUMN, $pattern);
        $second = $this->invokeMigrateColumn(self::FIXTURE_TABLE, self::FIXTURE_COLUMN, $pattern);

        self::assertSame([1, 0, 0], [$first->migrated, $first->skipped, $first->failed], 'First run: ' . ($first->error ?? ''));
        self::assertSame([0, 1, 0], [$second->migrated, $second->skipped, $second->failed], 'Second run: ' . ($second->error ?? ''));
        self::assertNull($second->error);
        self::assertSame($identifier, $connection->select([self::FIXTURE_COLUMN], self::FIXTURE_TABLE, ['uid' => $uid])->fetchOne());

        $vaultService = $this->get(VaultServiceInterface::class);
        self::assertSame('rerun-plaintext', $vaultService->retrieve($identifier), 'The secret keeps its value');
        $vaultService->delete($identifier, self::CLEANUP_REASON);
    }

    /**
     * A second run with another identifier pattern (#610). The row holds the
     * identifier the first pattern gave it. The secret's record link names
     * the row, so the value is no plaintext: the row stays as it is and no
     * second secret is created.
     */
    #[Test]
    public function aSecondRunWithAnotherPatternLeavesTheMigratedRow(): void
    {
        $this->createMigrationFixtureTable();
        $uid        = $this->insertFixtureRow('first-pattern-plaintext');
        $identifier = self::FIXTURE_TABLE . '__' . self::FIXTURE_COLUMN . '__' . $uid;

        $this->invokeMigrateColumn(self::FIXTURE_TABLE, self::FIXTURE_COLUMN, self::FIXTURE_TABLE . '__' . self::FIXTURE_COLUMN . '__{uid}');
        $second = $this->invokeMigrateColumn(self::FIXTURE_TABLE, self::FIXTURE_COLUMN, 'api_{uid}');

        self::assertSame([0, 1, 0], [$second->migrated, $second->skipped, $second->failed], (string) $second->error);
        self::assertSame($identifier, $this->fixtureValue($uid), 'The row keeps the identifier of the first run');
        $vaultService = $this->get(VaultServiceInterface::class);
        self::assertFalse($vaultService->exists('api_' . $uid), 'No second secret is created');
        self::assertSame('first-pattern-plaintext', $vaultService->retrieve($identifier));
    }

    /**
     * The record link counts, not the read access of the migrating user: a
     * user who may not read the secret of the first run would otherwise
     * store its identifier as a new secret.
     */
    #[Test]
    public function aSecondRunByAUserWithoutReadAccessLeavesTheMigratedRow(): void
    {
        $this->createMigrationFixtureTable();
        $uid = $this->insertFixtureRow('admin-plaintext');
        $this->invokeMigrateColumn(self::FIXTURE_TABLE, self::FIXTURE_COLUMN, 'admin_{uid}');
        $this->get(ConnectionPool::class)->getConnectionForTable('be_groups')->update(
            'be_groups',
            ['custom_options' => 'tx_nrvault:vault.configure,tx_nrvault:secret.create,tx_nrvault:secret.use'],
            ['uid' => 10],
        );

        $user = $this->setUpBackendUser(3);

        try {
            self::assertFalse($user->isAdmin());
            self::assertSame([], $this->get(VaultServiceInterface::class)->list(), 'The user sees no secret');
            $second = $this->invokeMigrateColumn(self::FIXTURE_TABLE, self::FIXTURE_COLUMN, 'editor_{uid}');
        } finally {
            $this->setUpBackendUser(1);
        }

        self::assertSame([0, 1, 0], [$second->migrated, $second->skipped, $second->failed], (string) $second->error);
        self::assertSame('admin_' . $uid, $this->fixtureValue($uid));
        self::assertFalse($this->get(VaultServiceInterface::class)->exists('editor_' . $uid));
    }

    /**
     * A column with a migrated and a new row: the new row is migrated with
     * the new pattern, the migrated one keeps its identifier. The migrated
     * row does not count towards the "pattern needs {uid}" limit either.
     */
    #[Test]
    public function aSecondRunMigratesOnlyTheNewRowsOfAMixedColumn(): void
    {
        $this->createMigrationFixtureTable();
        $migratedUid = $this->insertFixtureRow('old-plaintext');
        $this->invokeMigrateColumn(self::FIXTURE_TABLE, self::FIXTURE_COLUMN, 'old_{uid}');
        $newUid = $this->insertFixtureRow('new-plaintext');

        $second = $this->invokeMigrateColumn(self::FIXTURE_TABLE, self::FIXTURE_COLUMN, 'fixed_new_key');

        self::assertSame([1, 1, 0], [$second->migrated, $second->skipped, $second->failed], (string) $second->error);
        self::assertSame(['old_' . $migratedUid, 'fixed_new_key'], [$this->fixtureValue($migratedUid), $this->fixtureValue($newUid)]);
        $vaultService = $this->get(VaultServiceInterface::class);
        self::assertSame('old-plaintext', $vaultService->retrieve('old_' . $migratedUid));
        self::assertSame('new-plaintext', $vaultService->retrieve('fixed_new_key'));
    }

    /**
     * The identifier of a deleted or disabled secret is no plaintext either:
     * storing it would give the row a secret that holds an identifier.
     */
    #[Test]
    #[TestWith(['deleted'])]
    #[TestWith(['disabled'])]
    public function aRowWhoseSecretIsNotAvailableKeepsItsIdentifier(string $state): void
    {
        $this->createMigrationFixtureTable();
        $uid = $this->insertFixtureRow('gone-plaintext');
        $this->invokeMigrateColumn(self::FIXTURE_TABLE, self::FIXTURE_COLUMN, 'gone_{uid}');
        $vaultService = $this->get(VaultServiceInterface::class);
        if ($state === 'deleted') {
            $vaultService->delete('gone_' . $uid, self::CLEANUP_REASON);
        } else {
            $vaultService->setEnabled('gone_' . $uid, false);
        }

        $second = $this->invokeMigrateColumn(self::FIXTURE_TABLE, self::FIXTURE_COLUMN, 'again_{uid}');

        self::assertSame([0, 1, 0], [$second->migrated, $second->skipped, $second->failed], (string) $second->error);
        self::assertSame('gone_' . $uid, $this->fixtureValue($uid));
        self::assertFalse($vaultService->exists('again_' . $uid));
    }

    /**
     * Rows that hold the identifier of another row of the column: the row
     * itself has no secret, but its value is no plaintext. Storing it would
     * give the row a secret that holds an identifier.
     *
     * @param array<string, int> $flags what core writes into such a row beside the value
     */
    #[Test]
    #[DataProvider('sharingRowProvider')]
    public function aRowWithTheIdentifierOfAnotherRowIsLeftAlone(array $flags): void
    {
        $this->createMigrationFixtureTable();
        $connection = $this->get(ConnectionPool::class)->getConnectionForTable(self::FIXTURE_TABLE);
        $originalId = $this->insertFixtureRow('original-plaintext');
        self::assertSame(1, $originalId, 'The flags name this row');
        $this->invokeMigrateColumn(self::FIXTURE_TABLE, self::FIXTURE_COLUMN, 'first_{uid}');
        $connection->insert(self::FIXTURE_TABLE, [self::FIXTURE_COLUMN => 'first_1'] + $flags);
        $uid = (int) $connection->lastInsertId();

        $second = $this->invokeMigrateColumn(self::FIXTURE_TABLE, self::FIXTURE_COLUMN, 'second_{uid}');

        self::assertSame([0, 2, 0], [$second->migrated, $second->skipped, $second->failed], (string) $second->error);
        self::assertSame('first_1', $this->fixtureValue($uid));
        $vaultService = $this->get(VaultServiceInterface::class);
        self::assertFalse($vaultService->exists('second_' . $uid), 'No second secret is created');
        self::assertSame('original-plaintext', $vaultService->retrieve('first_1'));
    }

    /**
     * @return iterable<string, array{array<string, int>}>
     */
    public static function sharingRowProvider(): iterable
    {
        yield 'translation that shares the value of its parent' => [['sys_language_uid' => 1, 'l10n_parent' => 1]];
        yield 'copied record' => [['t3_origuid' => 1]];
        yield 'workspace version' => [['t3ver_oid' => 1, 't3ver_wsid' => 1]];
    }

    /**
     * Only a secret linked to this column of this table protects a value. A
     * value that has the shape of an identifier, or names a secret of another
     * column or table, is migrated as plaintext.
     */
    #[Test]
    public function aValueThatIsNoIdentifierOfTheColumnIsMigrated(): void
    {
        $this->createMigrationFixtureTable();
        $vaultService = $this->get(VaultServiceInterface::class);
        $vaultService->store('other_column', 'secret', [
            'metadata' => SecretRecordLink::forField(SecretRecordLink::SOURCE_MIGRATION, self::FIXTURE_TABLE, self::SECOND_COLUMN, 1),
        ]);
        $vaultService->store('other_table', 'secret', [
            'metadata' => SecretRecordLink::forField(SecretRecordLink::SOURCE_MIGRATION, self::FIXTURE_TABLE . '_child', self::FIXTURE_COLUMN, 1),
        ]);
        $values = [self::FIXTURE_TABLE . '__' . self::FIXTURE_COLUMN . '__4711', 'other_column', 'other_table'];
        $uids   = array_map(fn (string $value): int => $this->insertFixtureRow($value), $values);

        $result = $this->invokeMigrateColumn(self::FIXTURE_TABLE, self::FIXTURE_COLUMN, 'new_{uid}');

        self::assertSame([3, 0, 0], [$result->migrated, $result->skipped, $result->failed], (string) $result->error);
        foreach ($uids as $index => $uid) {
            self::assertSame('new_' . $uid, $this->fixtureValue($uid), $values[$index]);
            self::assertSame($values[$index], $vaultService->retrieve('new_' . $uid));
        }
    }

    /**
     * A migrated row does not count towards the "pattern needs {uid}" limit:
     * a fixed identifier that already sits in its row and one new row are a
     * single row to migrate. The new row then meets the taken identifier and
     * fails; the first secret is untouched.
     */
    #[Test]
    public function aRowThatHoldsItsOwnIdentifierDoesNotCountAsARowToMigrate(): void
    {
        $this->createMigrationFixtureTable();
        $connection = $this->get(ConnectionPool::class)->getConnectionForTable(self::FIXTURE_TABLE);
        $connection->insert(self::FIXTURE_TABLE, [self::FIXTURE_COLUMN => 'fixed-plaintext']);
        $this->invokeMigrateColumn(self::FIXTURE_TABLE, self::FIXTURE_COLUMN, 'fixed_api_key');
        $connection->insert(self::FIXTURE_TABLE, [self::FIXTURE_COLUMN => 'later-plaintext']);

        $result = $this->invokeMigrateColumn(self::FIXTURE_TABLE, self::FIXTURE_COLUMN, 'fixed_api_key');

        self::assertSame([0, 1, 1], [$result->migrated, $result->skipped, $result->failed], (string) $result->error);
        self::assertStringContainsString('fixed_api_key', (string) $result->error);
        $vaultService = $this->get(VaultServiceInterface::class);
        self::assertSame('fixed-plaintext', $vaultService->retrieve('fixed_api_key'));
        $vaultService->delete('fixed_api_key', self::CLEANUP_REASON);
    }

    /**
     * The wizard migrates hidden and time-scheduled rows (#595): it used to
     * read with the default restrictions, so only the visible row was
     * migrated and the others kept their plaintext without a failure or a
     * skip. A soft-deleted row stays out and keeps its value.
     */
    #[Test]
    public function migrateColumnMigratesHiddenAndTimeScheduledRows(): void
    {
        $this->createMigrationFixtureTable();
        $this->registerFixtureTca();
        $connection = $this->get(ConnectionPool::class)->getConnectionForTable(self::FIXTURE_TABLE);
        $now        = time();
        $rows       = [
            'visible'         => [],
            'hidden'          => ['hidden' => 1],
            'ended'           => ['endtime' => $now - 86400],
            'not yet started' => ['starttime' => $now + 86400],
            'soft-deleted'    => ['deleted' => 1],
        ];
        $uids = [];
        foreach ($rows as $name => $flags) {
            $connection->insert(self::FIXTURE_TABLE, [self::FIXTURE_COLUMN => 'plain-' . $name] + $flags);
            $uids[$name] = (int) $connection->lastInsertId();
        }

        $result = $this->invokeMigrateColumn(self::FIXTURE_TABLE, self::FIXTURE_COLUMN, 'rows_{uid}');

        self::assertSame([4, 0, 0], [$result->migrated, $result->skipped, $result->failed], (string) $result->error);
        $vaultService = $this->get(VaultServiceInterface::class);
        foreach (['visible', 'hidden', 'ended', 'not yet started'] as $name) {
            $identifier = 'rows_' . $uids[$name];
            self::assertSame($identifier, $this->fixtureValue($uids[$name]), $name . ' row holds its identifier');
            self::assertSame('plain-' . $name, $vaultService->retrieve($identifier), $name . ' row value is in the vault');
        }

        self::assertSame('plain-soft-deleted', $this->fixtureValue($uids['soft-deleted']), 'A soft-deleted row is left alone');
        self::assertFalse($vaultService->exists('rows_' . $uids['soft-deleted']));

        $metadataJson = $this->get(ConnectionPool::class)->getConnectionForTable('tx_nrvault_secret')
            ->select(['metadata'], 'tx_nrvault_secret', ['identifier' => 'rows_' . $uids['hidden']])
            ->fetchOne();
        self::assertIsString($metadataJson);
        self::assertSame(
            ['source' => 'migration', 'table' => self::FIXTURE_TABLE, 'field' => self::FIXTURE_COLUMN, 'uid' => $uids['hidden']],
            json_decode($metadataJson, true),
            'The hidden row gets its record link',
        );

        foreach (['visible', 'hidden', 'ended', 'not yet started'] as $name) {
            $vaultService->delete('rows_' . $uids[$name], self::CLEANUP_REASON);
        }
    }

    /**
     * The scan counts the rows the wizard migrates: a hidden row counts, a
     * soft-deleted one does not (#595). `second_secret` is the fixture
     * column whose name the scan treats as a secret column.
     */
    #[Test]
    public function theScanCountsHiddenRowsButNotSoftDeletedOnes(): void
    {
        $this->createMigrationFixtureTable();
        $this->registerFixtureTca();
        $connection = $this->get(ConnectionPool::class)->getConnectionForTable(self::FIXTURE_TABLE);
        $connection->insert(self::FIXTURE_TABLE, [self::SECOND_COLUMN => 'visible-plaintext']);
        $connection->insert(self::FIXTURE_TABLE, [self::SECOND_COLUMN => 'hidden-plaintext', 'hidden' => 1]);
        $connection->insert(self::FIXTURE_TABLE, [self::SECOND_COLUMN => 'deleted-plaintext', 'deleted' => 1]);

        $findings = $this->get(SecretDetectionServiceInterface::class)->scan();

        $finding = $findings['database:' . self::FIXTURE_TABLE . '.' . self::SECOND_COLUMN] ?? null;
        self::assertInstanceOf(DatabaseSecretFinding::class, $finding);
        self::assertSame(2, $finding->recordCount);
    }

    /**
     * The scan judges a column by a sample of five values. Hidden rows now
     * count, so five hidden rows holding identifiers must not fill the
     * sample and hide the plaintext of a visible row.
     */
    #[Test]
    public function identifiersInHiddenRowsDoNotHidePlaintextFromTheScan(): void
    {
        $this->createMigrationFixtureTable();
        $this->registerFixtureTca();
        $connection = $this->get(ConnectionPool::class)->getConnectionForTable(self::FIXTURE_TABLE);
        for ($i = 0; $i < 5; ++$i) {
            $connection->insert(self::FIXTURE_TABLE, [self::SECOND_COLUMN => IdentifierValidator::generateUuid(), 'hidden' => 1]);
        }

        $connection->insert(self::FIXTURE_TABLE, [self::SECOND_COLUMN => 'visible-plaintext']);

        $findings = $this->get(SecretDetectionServiceInterface::class)->scan();

        self::assertArrayHasKey('database:' . self::FIXTURE_TABLE . '.' . self::SECOND_COLUMN, $findings);
    }

    /**
     * A migrated column is no finding (#603): its values are the identifiers
     * the migration gave its rows, which have no format of their own.
     */
    #[Test]
    public function theScanDoesNotReportAMigratedColumn(): void
    {
        $this->createMigrationFixtureTable();
        $this->registerFixtureTca();
        $this->insertFixtureRow('migrated-plaintext', self::SECOND_COLUMN);
        $findingKey = 'database:' . self::FIXTURE_TABLE . '.' . self::SECOND_COLUMN;
        self::assertArrayHasKey($findingKey, $this->get(SecretDetectionServiceInterface::class)->scan());

        $this->invokeMigrateColumn(self::FIXTURE_TABLE, self::SECOND_COLUMN, self::FIXTURE_TABLE . '__' . self::SECOND_COLUMN . '__{uid}');

        self::assertArrayNotHasKey($findingKey, $this->get(SecretDetectionServiceInterface::class)->scan());
    }

    /**
     * Six migrated rows, one more than the scan samples, and a copy of one of
     * them must not hide the plaintext of the row after them.
     */
    #[Test]
    public function migratedRowsDoNotHidePlaintextFromTheScan(): void
    {
        $this->createMigrationFixtureTable();
        $this->registerFixtureTca();
        for ($i = 0; $i < 6; ++$i) {
            $this->insertFixtureRow('migrated-plaintext-' . $i, self::SECOND_COLUMN);
        }

        $this->invokeMigrateColumn(self::FIXTURE_TABLE, self::SECOND_COLUMN, 'scan_{uid}');
        $this->insertFixtureRow('scan_1', self::SECOND_COLUMN);
        $this->insertFixtureRow('late-plaintext', self::SECOND_COLUMN);

        $finding = $this->get(SecretDetectionServiceInterface::class)->scan()['database:' . self::FIXTURE_TABLE . '.' . self::SECOND_COLUMN] ?? null;

        self::assertInstanceOf(DatabaseSecretFinding::class, $finding);
        self::assertSame(1, $finding->plaintextCount);
    }

    /**
     * A table without the column uid is scanned too, and nothing is reported
     * as unchecked.
     */
    #[Test]
    public function theScanChecksATableWithoutUid(): void
    {
        $connection    = $this->get(ConnectionPool::class)->getConnectionForTable(self::TABLE_WITHOUT_UID);
        $schemaManager = $connection->createSchemaManager();
        $table         = new Table(self::TABLE_WITHOUT_UID);
        $table->addColumn('name', Types::STRING, ['length' => 50]);
        $table->addColumn('api_secret', Types::TEXT, ['notnull' => false]);
        $schemaManager->createTable($table);

        try {
            $connection->insert(self::TABLE_WITHOUT_UID, ['name' => 'first', 'api_secret' => 'plaintext-1']);
            $connection->insert(self::TABLE_WITHOUT_UID, ['name' => 'second', 'api_secret' => 'plaintext-2']);
            $connection->insert(self::TABLE_WITHOUT_UID, ['name' => 'empty', 'api_secret' => '']);

            $detectionService = $this->get(SecretDetectionServiceInterface::class);
            $finding          = $detectionService->scan()['database:' . self::TABLE_WITHOUT_UID . '.api_secret'] ?? null;
        } finally {
            $schemaManager->dropTable(self::TABLE_WITHOUT_UID);
        }

        self::assertInstanceOf(DatabaseSecretFinding::class, $finding);
        self::assertSame([2, 2], [$finding->recordCount, $finding->plaintextCount]);
        self::assertInstanceOf(UncheckedColumnsInterface::class, $detectionService);
        self::assertSame([], $detectionService->getUncheckedColumns());
    }

    /**
     * Invoke the private `MigrationController::migrateColumn()` via reflection.
     * The full backend-module render path (`handleRequest`/`configureAction`)
     * needs a module routing attribute on the request that functional tests do
     * not provide (see {@see OverviewControllerTest}); the column-rewrite logic
     * we care about lives in `migrateColumn`, which renders nothing.
     */
    private function invokeMigrateColumn(string $table, string $column, string $pattern, ?MigrationController $controller = null): MigrationResult
    {
        $controller ??= $this->get(MigrationController::class);
        $method = (new ReflectionClass(MigrationController::class))->getMethod('migrateColumn');
        $result = $method->invoke($controller, $table, $column, $pattern);
        self::assertInstanceOf(MigrationResult::class, $result);

        return $result;
    }

    /**
     * The container's controller with one collaborator replaced.
     */
    private function controllerWithLinkFactory(RecordLinkFactoryInterface $linkFactory): MigrationController
    {
        $reflection = new ReflectionClass(MigrationController::class);
        $stock      = $this->get(MigrationController::class);
        $arguments  = [];
        foreach ($reflection->getConstructor()?->getParameters() ?? [] as $parameter) {
            $name             = $parameter->getName();
            $arguments[$name] = $name === 'recordLinkFactory'
                ? $linkFactory
                : $reflection->getProperty($name)->getValue($stock);
        }

        return $reflection->newInstanceArgs($arguments);
    }

    /**
     * Store the same one-time server state configureAction creates.
     */
    private function approveMigrationTargets(string ...$targetKeys): string
    {
        $controller = $this->get(MigrationController::class);
        $method     = new ReflectionMethod(MigrationController::class, 'storeMigrationTargets');
        $nonce      = $method->invoke($controller, $targetKeys);
        self::assertIsString($nonce);

        return $nonce;
    }

    /**
     * Drive the execute boundary with backend route context but without
     * rendering the preceding configure form.
     *
     * @param list<array<string, string>> $migrations
     */
    private function invokeExecute(array $migrations, string $nonce): ResponseInterface
    {
        $GLOBALS['LANG'] = $this->get(LanguageServiceFactory::class)->createFromUserPreferences(null);

        $request = $this->moduleRequest()
            ->withQueryParams(['action' => 'execute'])
            ->withParsedBody([
                'wizardNonce' => $nonce,
                'migrations'  => $migrations,
            ]);

        return $this->get(MigrationController::class)->handleRequest($request);
    }

    private function moduleRequest(): ServerRequestInterface
    {
        $path = '/module/admin/vault/migration';

        $request = new ServerRequest('POST', 'https://example.com' . $path);
        /** @phpstan-ignore classConstant.internal */
        $applicationType = SystemEnvironmentBuilder::REQUESTTYPE_BE;
        /** @phpstan-ignore staticMethod.internal */
        $normalizedParams = NormalizedParams::createFromRequest($request);

        return $request
            ->withAttribute('route', new Route($path, ['packageName' => 'netresearch/nr-vault']))
            ->withAttribute('applicationType', $applicationType)
            ->withAttribute('normalizedParams', $normalizedParams);
    }

    /**
     * Create the throwaway fixture table the migration runs against. Built via
     * the same schema manager `migrateColumn` uses for validation, so the table
     * and column pass its `listTables()` / `listTableColumns()` checks.
     */
    private function createMigrationFixtureTable(): void
    {
        $schemaManager = $this->get(ConnectionPool::class)
            ->getConnectionForTable(self::FIXTURE_TABLE)
            ->createSchemaManager();

        if ($schemaManager->tablesExist([self::FIXTURE_TABLE])) {
            return;
        }

        $table = new Table(self::FIXTURE_TABLE);
        $table->addColumn('uid', Types::INTEGER, ['autoincrement' => true, 'unsigned' => true]);
        $table->addColumn(self::FIXTURE_COLUMN, Types::TEXT, ['notnull' => false]);
        $table->addColumn(self::SECOND_COLUMN, Types::TEXT, ['notnull' => false]);
        $table->addColumn('deleted', Types::SMALLINT, ['default' => 0]);
        $table->addColumn('hidden', Types::SMALLINT, ['default' => 0]);
        $table->addColumn('starttime', Types::INTEGER, ['default' => 0]);
        $table->addColumn('endtime', Types::INTEGER, ['default' => 0]);
        foreach (['sys_language_uid', 'l10n_parent', 't3_origuid', 't3ver_oid', 't3ver_wsid'] as $relation) {
            $table->addColumn($relation, Types::INTEGER, ['default' => 0]);
        }

        $table->setPrimaryKey(['uid']);

        $schemaManager->createTable($table);
    }

    /**
     * Give the fixture table the soft delete and enable columns of a TCA
     * table, so the default query restrictions apply to it. tearDown()
     * removes it again.
     */
    private function registerFixtureTca(): void
    {
        $tca = $GLOBALS['TCA'] ?? null;
        self::assertIsArray($tca);
        $tca[self::FIXTURE_TABLE] = [
            'ctrl' => [
                'title'         => self::FIXTURE_TABLE,
                'delete'        => 'deleted',
                'enablecolumns' => ['disabled' => 'hidden', 'starttime' => 'starttime', 'endtime' => 'endtime'],
            ],
            'columns' => [
                self::FIXTURE_COLUMN => ['config' => ['type' => 'input']],
                'hidden'             => ['config' => ['type' => 'check']],
                'starttime'          => ['config' => ['type' => 'datetime']],
                'endtime'            => ['config' => ['type' => 'datetime']],
            ],
        ];
        $GLOBALS['TCA'] = $tca;

        /** @phpstan-ignore method.internal */
        $this->get(TcaSchemaFactory::class)->rebuild($tca);
    }

    private function insertFixtureRow(string $value, string $column = self::FIXTURE_COLUMN): int
    {
        $connection = $this->get(ConnectionPool::class)->getConnectionForTable(self::FIXTURE_TABLE);
        $connection->insert(self::FIXTURE_TABLE, [$column => $value]);

        return (int) $connection->lastInsertId();
    }

    /**
     * The fixture column of one row, hidden and soft-deleted rows included:
     * Connection::select() applies the default restrictions.
     */
    private function fixtureValue(int $uid): mixed
    {
        $queryBuilder = $this->get(ConnectionPool::class)->getQueryBuilderForTable(self::FIXTURE_TABLE);
        $queryBuilder->getRestrictions()->removeAll();

        return $queryBuilder
            ->select(self::FIXTURE_COLUMN)
            ->from(self::FIXTURE_TABLE)
            ->where($queryBuilder->expr()->eq('uid', $queryBuilder->createNamedParameter($uid, Connection::PARAM_INT)))
            ->executeQuery()
            ->fetchOne();
    }
}
