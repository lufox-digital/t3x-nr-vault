<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Unit\Hook;

use Closure;
use Doctrine\DBAL\Result;
use Netresearch\NrVault\Audit\AuditLogServiceInterface;
use Netresearch\NrVault\Audit\VaultMutationTransaction;
use Netresearch\NrVault\Domain\Model\Secret;
use Netresearch\NrVault\Domain\Repository\SecretRepositoryInterface;
use Netresearch\NrVault\Exception\AccessDeniedException;
use Netresearch\NrVault\Exception\SecretNotFoundException;
use Netresearch\NrVault\Hook\ClearedTranslationCleanup;
use Netresearch\NrVault\Hook\DataHandlerHook;
use Netresearch\NrVault\Hook\FlexFormVaultHook;
use Netresearch\NrVault\Hook\LanguageParentHook;
use Netresearch\NrVault\Hook\PendingSecretExtractor;
use Netresearch\NrVault\Hook\PendingSecretPersister;
use Netresearch\NrVault\Hook\PreparedVersionRows;
use Netresearch\NrVault\Hook\RecordDeleteCleanup;
use Netresearch\NrVault\Hook\RecordLinkFactory;
use Netresearch\NrVault\Hook\ReplacedSecretCleanup;
use Netresearch\NrVault\Hook\SharedSecretDecision;
use Netresearch\NrVault\Hook\VaultFailureReporter;
use Netresearch\NrVault\Hook\WorkspaceDiscardCleanup;
use Netresearch\NrVault\Hook\WorkspaceSecretDrafts;
use Netresearch\NrVault\Hook\WorkspaceVersionLookup;
use Netresearch\NrVault\Security\AccessControlServiceInterface;
use Netresearch\NrVault\Security\WorkspacePublishScope;
use Netresearch\NrVault\Service\VaultFieldPermissionService;
use Netresearch\NrVault\Service\VaultServiceInterface;
use Netresearch\NrVault\Tests\Unit\TestCase;
use Netresearch\NrVault\Utility\TranslationSharedSecretResolver;
use Netresearch\NrVault\Utility\VaultFieldResolver;
use PHPUnit\Framework\MockObject\Stub;
use Psr\Log\LoggerInterface;
use RuntimeException;
use Stringable;
use TYPO3\CMS\Core\Configuration\FlexForm\FlexFormTools;
use TYPO3\CMS\Core\Database\Connection;
use TYPO3\CMS\Core\Database\ConnectionPool;
use TYPO3\CMS\Core\Database\Query\Expression\CompositeExpression;
use TYPO3\CMS\Core\Database\Query\Expression\ExpressionBuilder;
use TYPO3\CMS\Core\Database\Query\QueryBuilder;
use TYPO3\CMS\Core\Database\Query\Restriction\HiddenRestriction;
use TYPO3\CMS\Core\Database\Query\Restriction\QueryRestrictionContainerInterface;
use TYPO3\CMS\Core\DataHandling\DataHandler;
use TYPO3\CMS\Core\Messaging\FlashMessage;
use TYPO3\CMS\Core\Messaging\FlashMessageQueue;
use TYPO3\CMS\Core\Messaging\FlashMessageService;
use TYPO3\CMS\Core\Schema\TcaSchemaFactory;

use function array_filter;
use function array_map;
use function array_values;
use function count;
use function in_array;
use function is_scalar;
use function json_encode;
use function max;
use function reset;

/**
 * The hook on records of tables held in memory, with its real collaborators, and
 * what core does around it. {@see RecordTables} answers the queries.
 */
abstract class DataHandlerHookRecordsTestCase extends TestCase
{
    protected const TABLE = 'tx_test';

    protected const DRAFTS = WorkspaceSecretDrafts::TABLE;

    protected const LIVE = '01937b6e-4b6c-7abc-8def-0000000000a1';

    protected const DRAFT = '01937b6e-4b6c-7abc-8def-0000000000b2';

    protected const OTHER = '01937b6e-4b6c-7abc-8def-0000000000c3';

    protected const SECOND_LIVE = '01937b6e-4b6c-7abc-8def-0000000000d4';

    protected const SECOND_DRAFT = '01937b6e-4b6c-7abc-8def-0000000000e5';

    protected const UUID_PATTERN = '/^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i';

    /** Every secret value of this class starts with it; no message may hold it. */
    protected const PLAINTEXT = 'plaintext-';

    protected const VAULT_FIELD = ['type' => 'input', 'renderType' => 'vaultSecret'];

    protected const SHARED_FIELD = self::VAULT_FIELD + ['l10n_mode' => 'exclude'];

    protected const SYNCHRONISED_FIELD = self::VAULT_FIELD + ['behaviour' => ['allowLanguageSynchronization' => true]];

    protected const FOLLOWS_PARENT = '{"api_key":"parent"}';

    protected const HAS_OWN_VALUE = '{"api_key":"custom"}';

    protected TcaSchemaFactory&Stub $tcaSchemaFactory;

    protected DataHandlerHook $subject;

    protected DataHandler $dataHandler;

    protected RecordTables $tables;

    /** @var array<string, string> identifier => value */
    protected array $vault = [];

    /** @var array<string, Secret> */
    protected array $secrets = [];

    /** @var list<string> "operation identifier" of every vault call that changes or asks to delete */
    protected array $vaultCalls = [];

    /** @var (Closure(string, string, string): void)|null called with operation, identifier and value; may throw */
    protected ?Closure $beforeVaultCall = null;

    /** @var list<array{table: string, uid: int, action: int, error: int, message: string}> the entries of the DataHandler log */
    protected array $log = [];

    /** @var list<array<string, mixed>> the context of every server-side diagnostic */
    protected array $diagnostics = [];

    /** @var list<string> */
    protected array $flashMessages = [];

    /** @var list<int> */
    protected array $closedWorkspaces = [];

    protected bool $savesNoSecret = false;

    protected WorkspacePublishScope $publishScope;

    protected mixed $savedTca;

    protected mixed $savedBackendUser;

    protected function setUp(): void
    {
        parent::setUp();

        $this->savedTca         = $GLOBALS['TCA'] ?? null;
        $this->savedBackendUser = $GLOBALS['BE_USER'] ?? null;
        unset($GLOBALS['BE_USER']);

        $this->tcaSchemaFactory = self::createStub(TcaSchemaFactory::class);
        $this->tables           = new RecordTables();
        $this->publishScope     = new WorkspacePublishScope();
        $this->subject          = $this->createSubject();
        $this->dataHandler      = $this->dataHandlerIn(0);
    }

    /**
     * Holds for every test: nothing the editor or an administrator reads names
     * a secret value.
     */
    protected function assertPostConditions(): void
    {
        self::assertStringNotContainsString(
            self::PLAINTEXT,
            json_encode([$this->log, $this->diagnostics, $this->flashMessages], JSON_THROW_ON_ERROR),
        );
    }

    protected function tearDown(): void
    {
        $GLOBALS['TCA']     = $this->savedTca;
        $GLOBALS['BE_USER'] = $this->savedBackendUser;

        parent::tearDown();
    }

    /**
     * What core does in a copy: its map then names each source and its copy.
     *
     * @param array<array-key, mixed> $map
     *
     * @return Closure(): void
     */
    protected function duplicated(array $map): Closure
    {
        return function () use ($map): void {
            /** @phpstan-ignore property.internal, assign.propertyType */
            $this->dataHandler->copyMappingArray = $map;
        };
    }

    /**
     * What the fields get when core's own copy instance writes a new record.
     *
     * @param array<string, string> $fields
     *
     * @return array<string, string>
     */
    protected function fieldsCoreCopies(array $fields): array
    {
        $copyInstance                             = $this->dataHandlerIn(0);
        $copyInstance->dontProcessTransformations = true;
        $copyInstance->method('isOuterMostInstance')->willReturn(false);
        $this->subject->processDatamap_preProcessFieldArray($fields, self::TABLE, 'NEW5', $copyInstance);

        /** @var array<string, string> $fields */
        return $fields;
    }

    /**
     * Start a delete whose secrets may not be deleted when $isRefused, and tell
     * whether the hook cancels it.
     */
    protected function isDeleteCancelled(int $uid, bool $isRefused, string $table): bool
    {
        $this->beforeVaultCall = static function (string $operation, string $identifier) use ($isRefused): void {
            if ($isRefused) {
                throw AccessDeniedException::forIdentifier($identifier, 'refused');
            }
        };
        $this->subject->processCmdmap_preProcess('delete', $table, $uid, null, $this->dataHandler, false);
        $isCancelled = false;
        $this->subject->processCmdmap('delete', $table, $uid, null, $isCancelled, $this->dataHandler, false);

        return $isCancelled;
    }

    /**
     * Record 1 with a live secret and, in workspace 3, version 11 that holds
     * the recorded change of it: a draft, or '' for a clear.
     *
     * @param array<string, array<string, mixed>>|null $fields null for a table that is set up already
     */
    protected function useStagedDraft(?array $fields = ['api_key' => self::VAULT_FIELD, 'api_secret' => self::VAULT_FIELD], string $draft = self::DRAFT): void
    {
        if ($fields !== null) {
            $this->useTable($fields);
        }

        $this->dataHandler = $this->dataHandlerIn(3);
        $this->addRecord(1, ['api_key' => self::LIVE]);
        $this->addVersion(11, 1, ['api_key' => $draft]);
        $this->addSecret(self::LIVE, 'live');
        if ($draft !== '') {
            $this->addSecret($draft, 'staged');
        }

        $this->addDraftRecord(1, 11, $draft, self::LIVE);
    }

    /**
     * tx_test with the given fields, translatable and workspace-aware.
     *
     * @param array<string, array<string, mixed>> $fields
     * @param array<string, mixed>                $ctrl   replaces single settings
     */
    protected function useTable(array $fields = ['api_key' => self::VAULT_FIELD, 'api_secret' => self::VAULT_FIELD], array $ctrl = []): void
    {
        $this->mockTcaSchemaForTable(self::TABLE, $fields);
        $GLOBALS['TCA'] = [self::TABLE => ['ctrl' => $ctrl + [
            'versioningWS'          => true,
            'delete'                => 'deleted',
            'transOrigPointerField' => 'l10n_parent',
            'translationSource'     => 'l10n_source',
        ]]];
    }

    /**
     * @param array<string, string|null> $columns
     */
    protected function addRecord(int $uid, array $columns = []): void
    {
        $this->tables->rows[self::TABLE][$uid] = $columns + [
            'uid'         => (string) $uid,
            'deleted'     => '0',
            'hidden'      => '0',
            't3ver_oid'   => '0',
            't3ver_wsid'  => '0',
            't3ver_state' => '0',
            'l10n_parent' => '0',
            'l10n_source' => '0',
            'l10n_state'  => null,
            'title'       => 'Title',
            'api_key'     => '',
            'api_secret'  => '',
        ];
    }

    /**
     * The version of a live record in a workspace.
     *
     * @param array<string, string|null> $columns
     */
    protected function addVersion(int $uid, int $liveUid, array $columns = [], int $workspace = 3): void
    {
        $this->addRecord($uid, $columns + ['t3ver_oid' => (string) $liveUid, 't3ver_wsid' => (string) $workspace]);
    }

    /**
     * What a workspace recorded for a field: $draft over $live, '' for a clear.
     */
    protected function addDraftRecord(int $liveUid, int $versionUid, string $draft, string $live, string $field = 'api_key', int $workspace = 3): void
    {
        $this->tables->insert(self::DRAFTS, [
            'tablename'        => self::TABLE,
            'record_uid'       => $liveUid,
            'fieldname'        => $field,
            'workspace'        => $workspace,
            'draft_identifier' => $draft,
            'version_uid'      => $versionUid,
            'live_identifier'  => $live,
            'live_version'     => 1,
        ]);
    }

    /**
     * @param array<string, mixed> $metadata
     */
    protected function addSecret(string $identifier, string $value, int $ownerUid = 1, array $metadata = []): void
    {
        $this->vault[$identifier]   = self::PLAINTEXT . $value;
        $this->secrets[$identifier] = new Secret(identifier: $identifier, ownerUid: $ownerUid, metadata: $metadata);
    }

    protected function valueOf(string $identifier): ?string
    {
        return isset($this->vault[$identifier]) ? substr($this->vault[$identifier], strlen(self::PLAINTEXT)) : null;
    }

    protected function columnOf(int $uid, string $column = 'api_key'): ?string
    {
        self::assertArrayHasKey($uid, $this->tables->rows[self::TABLE]);

        return $this->tables->rows[self::TABLE][$uid][$column] ?? null;
    }

    /**
     * @return list<array{field: string|null, draft: string|null, version: string|null}>
     */
    protected function draftRecords(): array
    {
        return array_values(array_map(
            static fn (array $row): array => ['field' => $row['fieldname'] ?? null, 'draft' => $row['draft_identifier'] ?? null, 'version' => $row['version_uid'] ?? null],
            $this->tables->rows[self::DRAFTS] ?? [],
        ));
    }

    /**
     * What the form submits for a typed value: without an identifier a new
     * secret, with one a change of it.
     *
     * @return array{value: string, _vault_identifier: string, _vault_checksum: string}
     */
    protected static function typed(string $value, string $identifier = ''): array
    {
        return ['value' => self::PLAINTEXT . $value, '_vault_identifier' => $identifier, '_vault_checksum' => $identifier === '' ? '' : 'checksum'];
    }

    /**
     * What the form submits after its clear control was used.
     *
     * @return array{value: string, _vault_identifier: string, _vault_checksum: string}
     */
    protected static function cleared(string $identifier): array
    {
        return ['value' => '', '_vault_identifier' => $identifier, '_vault_checksum' => ''];
    }

    /**
     * Save records in one data map run, as core does.
     *
     * @param array<int|string, array<string, mixed>> $records
     */
    protected function save(array $records): void
    {
        $this->subject->processDatamap_beforeStart($this->dataHandler);
        $this->dataHandler->datamap = [self::TABLE => $records];
        foreach ($records as $id => $fields) {
            $this->saveRecord($id, $fields);
        }

        $this->subject->processDatamap_afterAllOperations($this->dataHandler);
    }

    /**
     * Save one record of a run. In a workspace core writes the version of a
     * live record, and creates it where there is none.
     *
     * @param array<string, mixed> $fields
     */
    protected function saveRecord(int|string $id, array $fields): void
    {
        $this->subject->processDatamap_preProcessFieldArray($fields, self::TABLE, $id, $this->dataHandler);

        $workspace = $this->dataHandler->BE_USER->workspace;
        $status    = is_int($id) ? 'update' : 'new';
        $uid       = is_int($id) ? $id : $this->nextUid();
        if (!is_int($id)) {
            $this->addRecord($uid, ['t3ver_wsid' => (string) $workspace]);
            $this->dataHandler->substNEWwithIDs[$id] = $uid;
        } elseif ($workspace > 0 && $this->columnOf($uid, 't3ver_wsid') === '0') {
            $uid = $this->versionFor($uid, $workspace);
        }

        foreach ($fields as $column => $value) {
            self::assertTrue($value === null || is_scalar($value), 'Core gets a value it can write for ' . $column);
            $this->tables->rows[self::TABLE][$uid][$column] = $value === null ? null : (string) $value;
        }

        $this->subject->processDatamap_afterDatabaseOperations($status, self::TABLE, is_int($id) ? $uid : $id, $fields, $this->dataHandler);
    }

    protected function versionFor(int $liveUid, int $workspace): int
    {
        foreach ($this->tables->rows[self::TABLE] as $uid => $row) {
            if ($row['t3ver_oid'] === (string) $liveUid && $row['t3ver_wsid'] === (string) $workspace && $row['deleted'] === '0') {
                return $uid;
            }
        }

        $uid = $this->nextUid();
        $this->addVersion($uid, $liveUid, ['uid' => (string) $uid] + array_diff_key($this->tables->rows[self::TABLE][$liveUid], ['t3ver_oid' => 1, 't3ver_wsid' => 1]), $workspace);
        // Core stores the uid as an integer here.
        /** @phpstan-ignore property.internal, assign.propertyType */
        $this->dataHandler->autoVersionIdMap[self::TABLE][$liveUid] = $uid;

        return $uid;
    }

    protected function nextUid(): int
    {
        return max([0, ...array_keys($this->tables->rows[self::TABLE] ?? [])]) + 1;
    }

    /**
     * Run one command: the hook before it, what core does, the hook after it.
     *
     * @param (Closure(): void)|null $core
     */
    protected function command(string $command, int|string $id, mixed $value = null, ?Closure $core = null, string $table = self::TABLE): void
    {
        $this->subject->processCmdmap_preProcess($command, $table, $id, $value, $this->dataHandler, false);
        $isProcessed = false;
        $this->subject->processCmdmap($command, $table, $id, $value, $isProcessed, $this->dataHandler, false);
        if (!$isProcessed && $core instanceof Closure) {
            $core();
        }

        $this->subject->processCmdmap_postProcess($command, $table, $id, $value, $this->dataHandler, false);
    }

    /**
     * Publish a version. Core copies its columns to the live row and removes it.
     */
    protected function publish(int $liveUid, int $versionUid): void
    {
        $this->command('version', $liveUid, ['action' => 'publish', 'swapWith' => $versionUid], function () use ($liveUid, $versionUid): void {
            $version = $this->tables->rows[self::TABLE][$versionUid];
            foreach (['title', 'api_key', 'api_secret'] as $column) {
                $this->tables->rows[self::TABLE][$liveUid][$column] = $version[$column];
            }

            unset($this->tables->rows[self::TABLE][$versionUid]);
            if ($version['t3ver_state'] === '2') {
                $this->tables->rows[self::TABLE][$liveUid]['deleted'] = '1';
            }
        });
    }

    /**
     * Core deletes the record, as far as the hook lets it.
     */
    protected function delete(int $uid): void
    {
        $this->command('delete', $uid, null, function () use ($uid): void {
            $this->tables->rows[self::TABLE][$uid]['deleted'] = '1';
        });
    }

    /**
     * One error for this record, which names the field and the reference under
     * which the cause was logged.
     */
    protected function assertVaultErrorFor(int $uid, string $field): void
    {
        self::assertCount(1, $this->log);
        self::assertSame([self::TABLE, $uid], [$this->log[0]['table'], $this->log[0]['uid']]);
        self::assertGreaterThan(0, $this->log[0]['error']);
        self::assertStringContainsString('"' . $field . '"', $this->log[0]['message']);
        self::assertNotSame([], $this->diagnostics);
        $diagnostic = $this->diagnostics[0];
        self::assertIsString($diagnostic['reference'] ?? null);
        self::assertStringContainsString($diagnostic['reference'], $this->log[0]['message']);
        self::assertSame([self::TABLE, $uid], [$diagnostic['table'] ?? null, $diagnostic['uid'] ?? null]);
    }

    protected function dataHandlerIn(int $workspace, bool $isAdmin = true): DataHandler&Stub
    {
        $backendUser            = $this->createMockBackendUser(uid: 7, isAdmin: $isAdmin);
        $backendUser->workspace = $workspace;
        $backendUser->method('checkWorkspace')->willReturnCallback(
            fn (int|array $requested): array|false => in_array($requested, $this->closedWorkspaces, true) ? false : ['uid' => $requested],
        );

        $dataHandler          = self::createStub(DataHandler::class);
        $dataHandler->BE_USER = $backendUser;
        $dataHandler->method('log')->willReturnCallback(
            function (string $table, int $uid, int $action, mixed $unused, int $error, string $message): int {
                $this->log[] = ['table' => $table, 'uid' => $uid, 'action' => $action, 'error' => $error, 'message' => $message];

                return 0;
            },
        );

        return $dataHandler;
    }

    protected function createSubject(): DataHandlerHook
    {
        $connectionPool = $this->createConnectionPool();
        $vaultService   = $this->createVaultService();
        $repository     = $this->createSecretRepository();
        $reporter       = new VaultFailureReporter($this->createFailureLogger());
        $flashMessages  = $this->createFlashMessageService();

        $resolver     = new VaultFieldResolver($vaultService, $this->tcaSchemaFactory, self::createStub(LoggerInterface::class));
        $preparedRows = new PreparedVersionRows($connectionPool, self::createStub(LoggerInterface::class), $repository);
        $shared       = new TranslationSharedSecretResolver($connectionPool, $resolver, $preparedRows);
        $versions     = new WorkspaceVersionLookup($connectionPool);
        $parents      = new LanguageParentHook($this->tcaSchemaFactory, self::createStub(FlexFormTools::class), $reporter);
        $decision     = new SharedSecretDecision($shared, $versions, $parents);
        $links        = new RecordLinkFactory($connectionPool, $this->tcaSchemaFactory);
        $persister    = new PendingSecretPersister($vaultService, $flashMessages);
        $deleted      = new RecordDeleteCleanup($vaultService, $shared, $reporter);
        $replaced     = new ReplacedSecretCleanup($vaultService, $shared, $reporter);

        $accessControl = self::createStub(AccessControlServiceInterface::class);
        $accessControl->method('canWrite')->willReturn(true);
        $accessControl->method('isGranted')->willReturn(true);

        return new DataHandlerHook(
            $connectionPool,
            $vaultService,
            $resolver,
            $shared,
            new PendingSecretExtractor(),
            $persister,
            $reporter,
            new VaultFieldPermissionService(),
            new FlexFormVaultHook(
                $connectionPool,
                $this->tcaSchemaFactory,
                $vaultService,
                self::createStub(FlexFormTools::class),
                $flashMessages,
                $reporter,
                $shared,
                $links,
                $deleted,
                $versions,
                $replaced,
                $preparedRows,
                $decision,
            ),
            $links,
            $versions,
            new WorkspaceDiscardCleanup($vaultService, $shared, $versions, $reporter, $resolver),
            $deleted,
            new WorkspaceSecretDrafts(
                $connectionPool,
                $vaultService,
                $this->publishScope,
                $repository,
                $accessControl,
                self::createStub(AuditLogServiceInterface::class),
                new VaultMutationTransaction($connectionPool),
            ),
            $replaced,
            $preparedRows,
            $parents,
            $decision,
            new ClearedTranslationCleanup($connectionPool, $vaultService, $shared, $versions, $persister, $reporter),
        );
    }

    /**
     * A vault that keeps its secrets in $this->vault.
     */
    protected function createVaultService(): VaultServiceInterface
    {
        $call = function (string $operation, string $identifier, string $value = ''): void {
            $this->vaultCalls[] = $operation . ' ' . $identifier;
            if ($this->beforeVaultCall instanceof Closure) {
                ($this->beforeVaultCall)($operation, $identifier, $value);
            }
        };

        $vaultService = self::createStub(VaultServiceInterface::class);
        $vaultService->method('retrieve')->willReturnCallback(fn (string $identifier): ?string => $this->vault[$identifier] ?? null);
        $vaultService->method('assertDeletable')->willReturnCallback(static fn (string $identifier) => $call('assertDeletable', $identifier));
        $vaultService->method('store')->willReturnCallback(function (string $identifier, string $value, array $options) use ($call): void {
            $call('store', $identifier, $value);
            $metadata = $options['metadata'] ?? [];
            self::assertIsArray($metadata);
            /** @var array<string, mixed> $metadata */
            $this->vault[$identifier]   = $value;
            $this->secrets[$identifier] = new Secret(identifier: $identifier, ownerUid: 7, metadata: $metadata);
        });
        $vaultService->method('rotate')->willReturnCallback(function (string $identifier, string $value) use ($call): void {
            $call('rotate', $identifier, $value);
            $secret                     = $this->secrets[$identifier] ?? throw SecretNotFoundException::forIdentifier($identifier);
            $this->vault[$identifier]   = $value;
            $this->secrets[$identifier] = new Secret(identifier: $identifier, ownerUid: $secret->ownerUid, version: $secret->version + 1, metadata: $secret->metadata);
        });
        $vaultService->method('delete')->willReturnCallback(function (string $identifier) use ($call): void {
            $call('delete', $identifier);
            if (!isset($this->secrets[$identifier])) {
                throw SecretNotFoundException::forIdentifier($identifier);
            }

            unset($this->vault[$identifier], $this->secrets[$identifier]);
        });

        return $vaultService;
    }

    protected function createSecretRepository(): SecretRepositoryInterface
    {
        $repository = self::createStub(SecretRepositoryInterface::class);
        $repository->method('findByIdentifierIncludingDisabled')->willReturnCallback(fn (string $identifier): ?Secret => $this->secrets[$identifier] ?? null);
        $repository->method('save')->willReturnCallback(function (Secret $secret): Secret {
            if ($this->savesNoSecret) {
                throw new RuntimeException('database down', 1799000040);
            }

            return $this->secrets[$secret->identifier] = $secret;
        });

        return $repository;
    }

    protected function createFailureLogger(): LoggerInterface
    {
        $logger = self::createStub(LoggerInterface::class);
        $logger->method('error')->willReturnCallback(function (string|Stringable $message, array $context = []): void {
            /** @var array<string, mixed> $context */
            $this->diagnostics[] = $context;
        });

        return $logger;
    }

    protected function createFlashMessageService(): FlashMessageService
    {
        $queue = self::createStub(FlashMessageQueue::class);
        $queue->method('addMessage')->willReturnCallback(function (FlashMessage $message): void {
            $this->flashMessages[] = $message->getMessage();
        });
        $service = self::createStub(FlashMessageService::class);
        $service->method('getMessageQueueByIdentifier')->willReturn($queue);

        return $service;
    }

    protected function createConnectionPool(): ConnectionPool
    {
        $result       = $this->createResult();
        $queryBuilder = $this->createQueryBuilder($result);
        $newQuery     = function () use ($queryBuilder): QueryBuilder {
            $this->tables->query = new RecordQuery();

            return $queryBuilder;
        };

        $connection = self::createStub(Connection::class);
        $connection->method('createQueryBuilder')->willReturnCallback($newQuery);
        $connection->method('select')->willReturnCallback(function (array $columns, string $table, array $identifiers = []) use ($result): Result {
            /** @var list<string> $columns */
            /** @var array<string, mixed> $identifiers */
            $this->tables->find($table, $columns, $identifiers);

            return $result;
        });
        $connection->method('count')->willReturnCallback(function (string $item, string $table, array $identifiers): int {
            /** @var array<string, mixed> $identifiers */
            return count($this->tables->find($table, ['*'], $identifiers));
        });
        $connection->method('update')->willReturnCallback($this->tables->update(...));
        $connection->method('insert')->willReturnCallback($this->tables->insert(...));
        $connection->method('delete')->willReturnCallback($this->tables->delete(...));
        $connection->method('transactional')->willReturnCallback(static fn (Closure $work): mixed => $work($connection));

        $connectionPool = self::createStub(ConnectionPool::class);
        $connectionPool->method('getConnectionForTable')->willReturn($connection);
        $connectionPool->method('getQueryBuilderForTable')->willReturnCallback($newQuery);

        return $connectionPool;
    }

    /**
     * One builder for all queries: a query is built and read before the next
     * one starts. It fills $this->tables->query.
     */
    protected function createQueryBuilder(Result $result): QueryBuilder
    {
        $queryBuilder = self::createStub(QueryBuilder::class);
        $restrictions = self::createStub(QueryRestrictionContainerInterface::class);
        $restrictions->method('removeAll')->willReturnCallback(function () use ($restrictions): QueryRestrictionContainerInterface {
            $this->tables->query->leavesOut = [];

            return $restrictions;
        });
        $restrictions->method('removeByType')->willReturnCallback(function (string $type) use ($restrictions): QueryRestrictionContainerInterface {
            if ($type === HiddenRestriction::class) {
                $this->tables->query->leavesOut = ['deleted'];
            }

            return $restrictions;
        });

        $where = function (CompositeExpression|string|null ...$predicates) use ($queryBuilder): QueryBuilder {
            foreach ($predicates as $predicate) {
                $this->tables->query->conditions[] = (string) $predicate;
            }

            return $queryBuilder;
        };
        $queryBuilder->method('getRestrictions')->willReturn($restrictions);
        $queryBuilder->method('expr')->willReturn($this->createExpressionBuilder());
        $queryBuilder->method('createNamedParameter')->willReturnCallback($this->tables->parameter(...));
        $queryBuilder->method('escapeLikeWildcards')->willReturnArgument(0);
        $queryBuilder->method('where')->willReturnCallback($where);
        $queryBuilder->method('andWhere')->willReturnCallback($where);
        $queryBuilder->method('from')->willReturnCallback(function (string $table) use ($queryBuilder): QueryBuilder {
            $this->tables->query->table = $table;

            return $queryBuilder;
        });
        $queryBuilder->method('select')->willReturnCallback(function (string ...$columns) use ($queryBuilder): QueryBuilder {
            $this->tables->query->columns = array_values($columns);

            return $queryBuilder;
        });
        $queryBuilder->method('count')->willReturnCallback(function () use ($queryBuilder): QueryBuilder {
            $this->tables->query->columns = [RecordQuery::COUNT];

            return $queryBuilder;
        });
        $queryBuilder->method('orderBy')->willReturnCallback(function (string $column, ?string $order = null) use ($queryBuilder): QueryBuilder {
            $this->tables->query->newestFirst = $order === 'DESC';

            return $queryBuilder;
        });
        $queryBuilder->method('setMaxResults')->willReturnSelf();
        $queryBuilder->method('executeQuery')->willReturnCallback(function () use ($result): Result {
            $this->tables->run();

            return $result;
        });

        return $queryBuilder;
    }

    protected function createExpressionBuilder(): ExpressionBuilder
    {
        $equals     = static fn (string $stored, array $values): bool => in_array($stored, $values, true);
        $differs    = static fn (string $stored, array $values): bool => !in_array($stored, $values, true);
        $expression = self::createStub(ExpressionBuilder::class);
        foreach (['eq' => $equals, 'in' => $equals, 'neq' => $differs, 'notIn' => $differs] as $method => $holds) {
            $expression->method($method)->willReturnCallback(fn (string $column, string $parameter): string => $this->tables->condition($column, $parameter, $holds));
        }

        $expression->method('gt')->willReturnCallback(fn (string $column, string $parameter): string => $this->tables->condition(
            $column,
            $parameter,
            static fn (string $stored, array $values): bool => (int) $stored > (int) $values[0],
        ));
        $expression->method('or')->willReturnCallback(
            fn (CompositeExpression|string|null ...$expressions): CompositeExpression => CompositeExpression::or($this->tables->anyOf(array_values(array_filter(array_map(strval(...), $expressions), static fn (string $name): bool => $name !== '')))),
        );

        return $expression;
    }

    /**
     * The rows the last query found.
     */
    protected function createResult(): Result
    {
        $first  = static fn (array $row): string|false|null => $row === [] ? false : reset($row);
        $result = self::createStub(Result::class);
        $result->method('fetchAssociative')->willReturnCallback(fn (): array|false => $this->tables->found[0] ?? false);
        $result->method('fetchOne')->willReturnCallback(fn (): string|false|null => $first($this->tables->found[0] ?? []));
        $result->method('fetchFirstColumn')->willReturnCallback(fn (): array => array_map($first, $this->tables->found));
        $result->method('fetchAllAssociative')->willReturnCallback(fn (): array => $this->tables->found);

        return $result;
    }
}
