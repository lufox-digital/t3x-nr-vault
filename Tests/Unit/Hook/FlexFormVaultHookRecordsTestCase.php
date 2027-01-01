<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Unit\Hook;

use ArrayObject;
use Closure;
use Doctrine\DBAL\Result;
use InvalidArgumentException;
use Netresearch\NrVault\Domain\Dto\SecretDetails;
use Netresearch\NrVault\Domain\Dto\SecretRecordLink;
use Netresearch\NrVault\Domain\Model\Secret;
use Netresearch\NrVault\Domain\Repository\SecretRepositoryInterface;
use Netresearch\NrVault\Exception\SecretNotFoundException;
use Netresearch\NrVault\Hook\ClearedTranslationCleanup;
use Netresearch\NrVault\Hook\FlexFormVaultHook;
use Netresearch\NrVault\Hook\LanguageParentHook;
use Netresearch\NrVault\Hook\PendingSecretPersister;
use Netresearch\NrVault\Hook\PreparedVersionRows;
use Netresearch\NrVault\Hook\RecordDeleteCleanup;
use Netresearch\NrVault\Hook\RecordLinkFactory;
use Netresearch\NrVault\Hook\ReplacedSecretCleanup;
use Netresearch\NrVault\Hook\SharedSecretDecision;
use Netresearch\NrVault\Hook\VaultFailureReporter;
use Netresearch\NrVault\Hook\WorkspaceVersionLookup;
use Netresearch\NrVault\Service\VaultServiceInterface;
use Netresearch\NrVault\Tests\Unit\TestCase;
use Netresearch\NrVault\Utility\TranslationSharedSecretResolver;
use Netresearch\NrVault\Utility\VaultFieldResolver;
use PHPUnit\Framework\MockObject\Stub;
use Psr\Log\LoggerInterface;
use RuntimeException;
use TYPO3\CMS\Core\Authentication\BackendUserAuthentication;
use TYPO3\CMS\Core\Configuration\FlexForm\FlexFormTools;
use TYPO3\CMS\Core\Database\Connection;
use TYPO3\CMS\Core\Database\ConnectionPool;
use TYPO3\CMS\Core\Database\Query\Expression\CompositeExpression;
use TYPO3\CMS\Core\Database\Query\Expression\ExpressionBuilder;
use TYPO3\CMS\Core\Database\Query\QueryBuilder;
use TYPO3\CMS\Core\Database\Query\Restriction\QueryRestrictionContainerInterface;
use TYPO3\CMS\Core\DataHandling\DataHandler;
use TYPO3\CMS\Core\Information\Typo3Version;
use TYPO3\CMS\Core\Messaging\FlashMessage;
use TYPO3\CMS\Core\Messaging\FlashMessageQueue;
use TYPO3\CMS\Core\Messaging\FlashMessageService;
use TYPO3\CMS\Core\Schema\TcaSchema;
use TYPO3\CMS\Core\Schema\TcaSchemaFactory;
use TYPO3\CMS\Core\Type\ContextualFeedbackSeverity;
use TYPO3\CMS\Core\Utility\ArrayUtility;
use TYPO3\CMS\Core\Utility\GeneralUtility;

use function array_key_exists;
use function count;
use function in_array;
use function is_array;
use function is_scalar;

/**
 * What a save, a copy, a delete, a discard and a publish leave behind in the
 * records and in the vault, and what the editor and the server log are told.
 *
 * The table and the vault live in memory. That shows which rows and secrets the
 * hook changes; the SQL itself is the subject of the functional tests.
 */
abstract class FlexFormVaultHookRecordsTestCase extends TestCase
{
    protected const TABLE = 'tx_flex_records_probe';

    protected const FIRST = '01937b6e-4b6c-7abc-8def-0123456789ab';

    protected const SECOND = '01234567-89ab-7cde-8f01-23456789abcd';

    protected const THIRD = '01234567-89ab-7cde-8f01-23456789abce';

    protected const FOURTH = '01234567-89ab-7cde-8f01-23456789abcf';

    protected const NEW_VALUE = 'synthetic-secret-new';

    protected const BROKEN_XML = '<T3FlexForms><data><sheet';

    protected TcaSchemaFactory&Stub $tcaSchemaFactory;

    protected ConnectionPool&Stub $connectionPool;

    protected BackendUserAuthentication&Stub $backendUser;

    protected DataHandler $dataHandler;

    protected RecordDeleteCleanup $recordDeleteCleanup;

    protected PreparedVersionRows $preparedVersionRows;

    protected FlexFormVaultHook $subject;

    protected bool $editorIsAdmin = true;

    /** @var array<int, array<string, mixed>> uid => row */
    protected array $rows = [];

    /** @var array<string, string> identifier => value */
    protected array $secrets = [];

    /** @var array<string, array<string, mixed>> identifier => record link */
    protected array $links = [];

    /** @var list<string> identifiers of secrets that exist, but give no value */
    protected array $withoutValue = [];

    /** @var (Closure(string, string): void)|null gets the operation and the identifier, and throws to let it fail */
    protected ?Closure $vaultFailure = null;

    /** @var list<string> */
    protected array $unreadableColumns = [];

    /** @var list<string> */
    protected array $unwritableColumns = [];

    /** @var list<string> FlexForm columns without a data structure */
    protected array $withoutStructure = [];

    /** @var array<string, mixed> what makes the element "endpoints" a section */
    protected array $sectionFlag = ['section' => '1'];

    /** @var array<string, mixed> elements of the data structure after the common ones */
    protected array $moreElements = [];

    /** @var list<array{string, int, int, int, string}> table, uid, action, error, message */
    protected array $editorLog = [];

    /** @var list<array<string, mixed>> */
    protected array $serverLog = [];

    /** @var list<FlashMessage> */
    protected array $flashMessages = [];

    /** @var array<string, Closure(array<string, mixed>): bool> */
    protected array $conditions = [];

    /** @var array<string, mixed> */
    protected array $parameters = [];

    protected function setUp(): void
    {
        parent::setUp();
        $this->tcaSchemaFactory = self::createStub(TcaSchemaFactory::class);
        $this->mockColumns();
        $GLOBALS['TCA'][self::TABLE]['ctrl'] = [
            'versioningWS'          => true,
            'languageField'         => 'sys_language_uid',
            'transOrigPointerField' => 'l10n_parent',
        ];
        $this->backendUser            = self::createStub(BackendUserAuthentication::class);
        $this->backendUser->workspace = 0;
        $this->backendUser->method('isAdmin')->willReturnCallback(fn (): bool => $this->editorIsAdmin);
        $this->dataHandler    = $this->createDataHandler();
        $this->connectionPool = self::createStub(ConnectionPool::class);
        $this->connectionPool->method('getQueryBuilderForTable')->willReturnCallback(fn (): QueryBuilder => $this->queryOnRows());
        $this->connectionPool->method('getConnectionForTable')->willReturn($this->connectionToRows());
        $this->subject = $this->createSubject();
    }

    protected function tearDown(): void
    {
        unset($GLOBALS['TCA'][self::TABLE]);
        parent::tearDown();
    }

    // ---- Submissions ----

    /**
     * @return array<string, string>
     */
    protected static function rotate(string $identifier): array
    {
        return ['value' => self::NEW_VALUE, '_vault_identifier' => $identifier, '_vault_checksum' => 'synthetic-checksum'];
    }

    /**
     * A clear with a new value.
     *
     * @return array<string, string>
     */
    protected static function retype(string $identifier): array
    {
        return ['value' => self::NEW_VALUE, '_vault_identifier' => $identifier, '_vault_checksum' => ''];
    }

    /**
     * @return array<string, string>
     */
    protected static function clear(string $identifier): array
    {
        return ['value' => '', '_vault_identifier' => $identifier, '_vault_checksum' => ''];
    }

    /**
     * @return array<string, string>
     */
    protected function typed(string $value): array
    {
        return ['value' => $value, '_vault_identifier' => '', '_vault_checksum' => ''];
    }

    /**
     * @return array<string, mixed>
     */
    protected static function synchronisedFlexForm(): array
    {
        return ['type' => 'flex', 'behaviour' => ['allowLanguageSynchronization' => true]];
    }

    /**
     * @return array<string, mixed>
     */
    protected static function notTranslatableFlexForm(): array
    {
        return ['type' => 'flex', 'l10n_mode' => 'exclude'];
    }

    /**
     * A FlexForm value: the elements, the items of the section "endpoints", and
     * the elements after the section. An item starts with its state in the
     * form, as core submits it.
     *
     * @param array<string, mixed>             $elements
     * @param array<int, array<string, mixed>> $endpoints
     * @param array<string, mixed>             $after
     *
     * @return array<string, mixed>
     */
    protected function flex(array $elements, array $endpoints = [], array $after = []): array
    {
        $inVDef  = static fn (mixed $value): array => ['vDEF' => $value];
        $section = $endpoints === [] ? [] : ['endpoints' => ['el' => array_map(
            static fn (array $item): array => ['_TOGGLE' => '0', 'endpoint' => ['el' => array_map($inVDef, $item)]],
            $endpoints,
        )]];

        return ['data' => ['sDEF' => ['lDEF' => [...array_map($inVDef, $elements), ...$section, ...array_map($inVDef, $after)]]]];
    }

    /**
     * Two more sections, whose elements have names that exist elsewhere on the
     * sheet with the other type.
     */
    protected function useElementsWithRepeatedNames(): void
    {
        $vaultElement = ['config' => ['type' => 'input', 'renderType' => 'vaultSecret']];
        $textElement  = ['config' => ['type' => 'input']];

        $this->moreElements = [
            'accounts' => ['section' => '1', 'el' => [
                'first'   => ['el' => ['password' => $vaultElement]],
                'login'   => ['el' => ['password' => $textElement, 'pin' => $textElement, 'key' => $textElement, 'token' => $textElement]],
                'service' => ['el' => ['password' => $vaultElement, 'pin' => $vaultElement, 'name' => $vaultElement, 'label' => $vaultElement]],
            ]],
            'contacts' => ['section' => '1', 'el' => ['service' => ['el' => ['password' => $textElement]]]],
        ];
    }

    /**
     * A FlexForm value with one item in one section.
     *
     * @param array<string, mixed> $elements
     *
     * @return array<string, mixed>
     */
    protected function sectionItem(string $section, string $container, array $elements): array
    {
        $inVDef = array_map(static fn (mixed $value): array => ['vDEF' => $value], $elements);

        return ['data' => ['sDEF' => ['lDEF' => [$section => ['el' => [1 => [$container => ['el' => $inVDef]]]]]]]];
    }

    // ---- What core does around the hook ----

    /**
     * A data map run with one record.
     *
     * @param array<string, mixed> $submitted
     */
    protected function save(string|int $id, array $submitted): int
    {
        $this->submit($id, $submitted);
        $this->subject->processDatamap_beforeStart($this->dataHandler);
        $this->writeRecord($id, $submitted);
        $this->subject->processDatamap_afterAllOperations($this->dataHandler);

        return is_numeric($id) ? (int) $id : count($this->rows);
    }

    /**
     * @param array<string, mixed> $submitted
     */
    protected function submit(string|int $id, array $submitted): void
    {
        /** @phpstan-ignore property.internal */
        $this->dataHandler->datamap[self::TABLE][$id] = $submitted;
    }

    /**
     * Writes one record of a data map, a FlexForm on top of its stored XML.
     *
     * @param array<string, mixed> $submitted
     * @param int|null             $versionUid the version core writes to and reports instead of the submitted uid
     *
     * @return array<string, mixed> what the hook hands to core
     */
    protected function writeRecord(string|int $id, array $submitted, ?int $versionUid = null): array
    {
        $fieldArray = $submitted;
        $this->subject->processDatamap_preProcessFieldArray($fieldArray, self::TABLE, $id, $this->dataHandler);
        $isNew = !is_numeric($id);
        $uid   = $versionUid ?? ($isNew ? count($this->rows) + 1 : (int) $id);
        if (!isset($this->rows[$uid])) {
            $this->addRow($uid, []);
        }

        if ($isNew) {
            /** @phpstan-ignore property.internal */
            $this->dataHandler->substNEWwithIDs = [$id => $uid];
        }

        foreach ($fieldArray as $column => $value) {
            $stored                    = is_array($value) ? GeneralUtility::xml2arrayProcess(self::text($this->rows[$uid][$column] ?? '<T3FlexForms/>')) : '';
            $this->rows[$uid][$column] = is_array($value) ? $this->toXml(array_replace_recursive(is_array($stored) ? $stored : [], $value)) : $value;
        }

        $this->subject->processDatamap_afterDatabaseOperations($isNew ? 'new' : 'update', self::TABLE, $versionUid ?? $id, $fieldArray, $this->dataHandler);

        return $fieldArray;
    }

    protected function beginCommand(DataHandler $dataHandler, string $command): void
    {
        $this->subject->processCmdmap_preProcess($command, self::TABLE, 42, null, $dataHandler);
    }

    protected function endCommand(DataHandler $dataHandler, string $command): void
    {
        $this->subject->processCmdmap_postProcess($command, self::TABLE, 42, null, $dataHandler, false);
    }

    /**
     * @param array<array-key, mixed> $copyMap the records core has duplicated
     */
    protected function copy(array $copyMap, string $command = 'copy'): void
    {
        $this->beginCommand($this->dataHandler, $command);
        /** @phpstan-ignore property.internal, assign.propertyType */
        $this->dataHandler->copyMappingArray = $copyMap;
        $this->endCommand($this->dataHandler, $command);
    }

    /**
     * What becomes of the identifier of a source record that core submits for
     * its copy.
     */
    protected function valueOfACopiedRecord(): mixed
    {
        $this->dataHandler->dontProcessTransformations = true;
        $fieldArray                                    = ['flex_a' => $this->flex(['token' => self::FIRST])];
        $this->subject->processDatamap_preProcessFieldArray($fieldArray, self::TABLE, 'NEW1', $this->dataHandler);

        return $this->valueAt($fieldArray['flex_a'], 'token');
    }

    /**
     * @param (Closure(): void)|null $meanwhile runs after core has removed the row
     *
     * @return bool whether the hook made core keep the record
     */
    protected function deleteRecord(int $uid, ?Closure $meanwhile = null): bool
    {
        $recordWasDeleted = false;
        $this->recordDeleteCleanup->beginCommand($this->dataHandler);
        $this->subject->processCmdmap_deleteAction(self::TABLE, $uid, $this->rows[$uid], $recordWasDeleted, $this->dataHandler);
        if (!$recordWasDeleted) {
            unset($this->rows[$uid]);
        }

        if ($meanwhile instanceof Closure) {
            $meanwhile();
        }

        $this->recordDeleteCleanup->settle($this->dataHandler);

        return $recordWasDeleted;
    }

    protected function discard(int $uid): void
    {
        $this->beginCommand($this->dataHandler, 'delete');
        $this->discardRow($uid);
        $this->endCommand($this->dataHandler, 'delete');
    }

    protected function discardRow(int $uid): void
    {
        $this->subject->processCmdmap_discardAction(self::TABLE, $uid, $this->rows[$uid]);
        unset($this->rows[$uid]);
    }

    protected function startPublish(): void
    {
        $this->subject->processCmdmap_preProcess('version', self::TABLE, '10', ['action' => 'swap', 'swapWith' => '20'], $this->dataHandler);
    }

    protected function publishRows(): void
    {
        foreach (['flex_a', 'flex_b'] as $column) {
            $this->rows[10][$column] = $this->rows[20][$column] ?? null;
        }

        unset($this->rows[20]);
    }

    // ---- Records and secrets ----

    /**
     * A row as a database driver without native types reads it.
     *
     * @param array<string, mixed> $columns a FlexForm as an array
     */
    protected function addRow(int $uid, array $columns): void
    {
        $this->rows[$uid] = [
            'uid'         => (string) $uid,
            'deleted'     => '0',
            'hidden'      => '0',
            't3ver_oid'   => '0',
            't3ver_wsid'  => '0',
            'l10n_parent' => '0',
            ...array_map(fn (mixed $value): mixed => is_array($value) ? $this->toXml($value) : $value, $columns),
        ];
    }

    /**
     * A live record and its version, each with an identifier in "token".
     */
    protected function seedVersion(string $live, string $version): void
    {
        $this->backendUser->workspace = 1;
        $this->addRow(10, ['flex_a' => $this->flex(['token' => $live])]);
        $this->addRow(20, ['t3ver_oid' => '10', 't3ver_wsid' => '1', 'flex_a' => $this->flex(['token' => $version])]);
    }

    protected function seedTranslationOfAForbiddenParent(): void
    {
        $this->editorIsAdmin = false;
        $this->mockColumns(['flex_a' => self::synchronisedFlexForm()]);
        $this->addRow(10, ['flex_a' => $this->flex(['token' => self::FIRST])]);
        $this->addRow(11, ['l10n_parent' => '10', 'sys_language_uid' => '1', 'flex_a' => $this->flex(['token' => self::FIRST])]);
        $this->secrets = [self::FIRST => 'synthetic-secret-old'];
    }

    /**
     * @param array<string, mixed> $columns
     */
    protected function addVersionToDiscard(array $columns): void
    {
        $this->backendUser->workspace = 1;
        $this->addRow(20, ['t3ver_oid' => '10', 't3ver_wsid' => '1', ...$columns]);
    }

    /**
     * A secret that exists, with the record link of a FlexForm field.
     *
     * @param array<string, mixed> $link
     */
    protected function link(string $identifier, int $uid, array $link = []): void
    {
        $this->secrets[$identifier] ??= 'synthetic-secret';
        $this->links[$identifier] = [...['source' => SecretRecordLink::SOURCE_FLEXFORM_FIELD, 'table' => self::TABLE, 'flexField' => 'flex_a', 'uid' => $uid], ...$link];
    }

    protected function secretOf(string $identifier): ?string
    {
        return $this->secrets[$identifier] ?? null;
    }

    protected function seedPublish(): void
    {
        $this->addRow(10, ['flex_a' => $this->flex(['token' => self::FIRST]), 'flex_b' => $this->flex(['token' => self::SECOND])]);
        $this->addRow(20, ['t3ver_oid' => '10', 't3ver_wsid' => '1', 'flex_a' => $this->flex(['token' => self::THIRD]), 'flex_b' => $this->flex(['token' => self::FOURTH])]);
        $this->secrets = [self::FIRST => 'synthetic-secret-1', self::SECOND => 'synthetic-secret-2', self::THIRD => 'synthetic-secret-3', self::FOURTH => 'synthetic-secret-4'];
    }

    /**
     * @param string $path an element, or "endpoints/<item>/<element>"
     */
    protected function storedAt(int $uid, string $path, string $column = 'flex_a'): string
    {
        $value = $this->valueAt(GeneralUtility::xml2arrayProcess(self::text($this->rows[$uid][$column] ?? null)), $path);
        self::assertIsString($value);

        return $value;
    }

    protected function storedInSection(int $uid, string $section, string $container, string $element): string
    {
        $flex = GeneralUtility::xml2arrayProcess(self::text($this->rows[$uid]['flex_a'] ?? null));
        self::assertIsArray($flex);

        return self::text(ArrayUtility::getValueByPath($flex, ['data', 'sDEF', 'lDEF', $section, 'el', '1', $container, 'el', $element, 'vDEF']));
    }

    protected function valueAt(mixed $flex, string $path): mixed
    {
        $keys = explode('/', $path);
        $node = $flex;
        foreach (['data', 'sDEF', 'lDEF', $keys[0], ...(isset($keys[2]) ? ['el', $keys[1], 'endpoint', 'el', $keys[2]] : []), 'vDEF'] as $key) {
            self::assertIsArray($node, $path);
            self::assertArrayHasKey($key, $node, $path);
            $node = $node[$key];
        }

        return $node;
    }

    protected static function text(mixed $value): string
    {
        return is_scalar($value) ? (string) $value : '';
    }

    /**
     * @param array<array-key, mixed> $node
     */
    protected function toXml(array $node, string $tag = 'T3FlexForms'): string
    {
        $xml = '';
        foreach ($node as $key => $value) {
            $open = 'node index="' . $key . '"';
            $xml .= is_array($value) ? $this->toXml($value, $open) : '<' . $open . '>' . htmlspecialchars(self::text($value)) . '</node>';
        }

        return '<' . $tag . '>' . $xml . '</' . explode(' ', $tag)[0] . '>';
    }

    // ---- Reports ----

    protected function assertHoldsACloneOf(string $source, int $uid, string $path, string $column = 'flex_a'): void
    {
        $clone = $this->storedAt($uid, $path, $column);
        self::assertNotSame($source, $clone, $path);
        self::assertSame($this->secrets[$source], $this->secretOf($clone), $path);
        self::assertSame($source, $this->links[$clone]['copied_from'] ?? null, $path);
    }

    /**
     * One entry in the log the editor sees, for the record, with these parts.
     */
    protected function assertEditorWasTold(int $uid, int $action, int $error, string ...$fragments): void
    {
        self::assertCount(1, $this->editorLog);
        self::assertSame([self::TABLE, $uid, $action, $error], array_slice($this->editorLog[0], 0, 4));
        foreach ($fragments as $fragment) {
            self::assertStringContainsString($fragment, $this->editorLog[0][4]);
        }

        $this->assertNoSecretOrCauseIsShown($this->editorLog[0][4]);
    }

    /**
     * One error that survives the redirect after the save, with these parts.
     */
    protected function assertOneFlashMessage(string ...$fragments): void
    {
        self::assertCount(1, $this->flashMessages);
        /** @phpstan-ignore method.internal */
        self::assertSame(ContextualFeedbackSeverity::ERROR, $this->flashMessages[0]->getSeverity());
        self::assertTrue($this->flashMessages[0]->isSessionMessage());
        foreach ($fragments as $fragment) {
            self::assertStringContainsString($fragment, $this->flashMessages[0]->getMessage());
        }

        $this->assertNoSecretOrCauseIsShown($this->flashMessages[0]->getMessage());
    }

    protected function assertNoSecretOrCauseIsShown(string $message): void
    {
        self::assertStringNotContainsString('synthetic-secret', $message);
        self::assertStringNotContainsString('synthetic-cause', $message);
        self::assertStringNotContainsString('synthetic-secret', (string) json_encode($this->serverLog));
    }

    /**
     * @param array<string, mixed> $expected
     */
    protected function assertServerLogNames(int $entry, array $expected): void
    {
        self::assertArrayHasKey($entry, $this->serverLog);
        foreach ($expected as $key => $value) {
            self::assertSame($value, $this->serverLog[$entry][$key] ?? null, $key);
        }
    }

    /**
     * The reference under which the server log holds the cause.
     */
    protected function referenceOf(int $entry): string
    {
        $reference = self::text($this->serverLog[$entry]['reference'] ?? null);
        self::assertNotSame('', $reference);

        return $reference;
    }

    // ---- Test doubles ----

    /**
     * @param array<string, array<string, mixed>> $columns configurations that replace or precede the default ones
     */
    protected function mockColumns(array $columns = []): void
    {
        $this->mockTcaSchemaForTable(self::TABLE, $columns + ['title' => ['type' => 'input'], 'flex_a' => ['type' => 'flex'], 'flex_b' => ['type' => 'flex']]);
    }

    protected function createDataHandler(): DataHandler
    {
        $dataHandler          = self::createStub(DataHandler::class);
        $dataHandler->BE_USER = $this->backendUser;
        $dataHandler->method('log')->willReturnCallback(function (string $table, int $uid, int $action, mixed $unused, int $error, string $message): int {
            $this->editorLog[] = [$table, $uid, $action, $error, $message];

            return 0;
        });

        return $dataHandler;
    }

    protected function createSubject(bool $emptiesTranslations = true): FlexFormVaultHook
    {
        $vault  = $this->vaultInMemory();
        $logger = self::createStub(LoggerInterface::class);
        $logger->method('error')->willReturnCallback(function (string $message, array $context): void {
            /** @var array<string, mixed> $context */
            $this->serverLog[] = $context;
        });
        $queue = self::createStub(FlashMessageQueue::class);
        $queue->method('addMessage')->willReturnCallback(function (FlashMessage ...$messages): void {
            array_push($this->flashMessages, ...array_values($messages));
        });
        $flashMessageService = self::createStub(FlashMessageService::class);
        $flashMessageService->method('getMessageQueueByIdentifier')->willReturn($queue);
        $repository = self::createStub(SecretRepositoryInterface::class);
        $repository->method('findByIdentifierIncludingDisabled')->willReturnCallback(
            fn (string $identifier): ?Secret => isset($this->secrets[$identifier]) ? new Secret(identifier: $identifier) : null,
        );
        $tools                     = $this->flexFormTools();
        $reporter                  = new VaultFailureReporter($logger);
        $this->preparedVersionRows = new PreparedVersionRows($this->connectionPool, $logger, $repository);
        $resolver                  = new TranslationSharedSecretResolver($this->connectionPool, new VaultFieldResolver($vault, $this->tcaSchemaFactory, $logger), $this->preparedVersionRows);
        $versionLookup             = new WorkspaceVersionLookup($this->connectionPool);
        $this->recordDeleteCleanup = new RecordDeleteCleanup($vault, $resolver, $reporter);

        return new FlexFormVaultHook(
            $this->connectionPool,
            $this->tcaSchemaFactory,
            $vault,
            $tools,
            $flashMessageService,
            $reporter,
            $resolver,
            new RecordLinkFactory($this->connectionPool, $this->tcaSchemaFactory),
            $this->recordDeleteCleanup,
            $versionLookup,
            new ReplacedSecretCleanup($vault, $resolver, $reporter),
            $this->preparedVersionRows,
            new SharedSecretDecision($resolver, $versionLookup, new LanguageParentHook($this->tcaSchemaFactory, $tools, $reporter)),
            $emptiesTranslations
                // Its own messages are not the subject here.
                ? new ClearedTranslationCleanup($this->connectionPool, $vault, $resolver, $versionLookup, new PendingSecretPersister($vault, self::createStub(FlashMessageService::class)), $reporter)
                : null,
        );
    }

    protected function vaultInMemory(): VaultServiceInterface
    {
        $vault = self::createStub(VaultServiceInterface::class);
        $vault->method('exists')->willReturnCallback(fn (string $identifier): bool => isset($this->secrets[$identifier]) || in_array($identifier, $this->withoutValue, true));
        $vault->method('retrieve')->willReturnCallback($this->secretOf(...));
        $vault->method('getMetadata')->willReturnCallback(function (string $identifier): SecretDetails {
            $this->requireSecret($identifier);

            return SecretDetails::fromSecret(new Secret(identifier: $identifier, metadata: $this->links[$identifier] ?? []));
        });
        $vault->method('assertDeletable')->willReturnCallback(function (string $identifier): void {
            $this->failWhenAsked('assertDeletable', $identifier);
            $this->requireSecret($identifier);
        });
        $vault->method('store')->willReturnCallback(function (string $identifier, string $value, array $options): void {
            $this->failWhenAsked('store', $identifier);
            $this->secrets[$identifier] = $value;
            /** @var array<string, mixed> $link */
            $link                     = $options['metadata'] ?? [];
            $this->links[$identifier] = $link;
        });
        $vault->method('rotate')->willReturnCallback(function (string $identifier, string $value): void {
            $this->failWhenAsked('rotate', $identifier);
            $this->requireSecret($identifier);
            $this->secrets[$identifier] = $value;
        });
        $vault->method('delete')->willReturnCallback(function (string $identifier): void {
            $this->failWhenAsked('delete', $identifier);
            $this->requireSecret($identifier);
            unset($this->secrets[$identifier]);
        });

        return $vault;
    }

    protected function failWhenAsked(string $operation, string $identifier): void
    {
        if ($this->vaultFailure instanceof Closure) {
            ($this->vaultFailure)($operation, $identifier);
        }
    }

    protected function requireSecret(string $identifier): void
    {
        if (!isset($this->secrets[$identifier])) {
            throw SecretNotFoundException::forIdentifier($identifier);
        }
    }

    /**
     * Like core, it finds no data structure for a column that is no FlexForm,
     * and TYPO3 14 needs the schema for it.
     */
    protected function flexFormTools(): FlexFormTools
    {
        $requireSchema = static function (?TcaSchema $schema): void {
            if (!$schema instanceof TcaSchema && (new Typo3Version())->getMajorVersion() >= 14) {
                throw new InvalidArgumentException('No schema', 1798800004);
            }
        };
        $tools = self::createStub(FlexFormTools::class);
        $tools->method('getDataStructureIdentifier')->willReturnCallback(
            /** @param array{config?: array{type?: string}} $fieldTca */
            function (array $fieldTca, string $table, string $column, array $row, ?TcaSchema $schema = null) use ($requireSchema): string {
                $requireSchema($schema);
                if (($fieldTca['config']['type'] ?? '') !== 'flex' || in_array($column, $this->withoutStructure, true)) {
                    throw new InvalidArgumentException('No data structure', 1798800005);
                }

                return 'synthetic-structure';
            },
        );
        $tools->method('parseDataStructureByIdentifier')->willReturnCallback(function (string $identifier, ?TcaSchema $schema = null) use ($requireSchema): array {
            $requireSchema($schema);
            $vaultElement = ['config' => ['type' => 'input', 'renderType' => 'vaultSecret']];
            $textElement  = ['config' => ['type' => 'input']];

            return ['sheets' => ['sDEF' => ['ROOT' => ['el' => [
                'label'     => $textElement,
                'endpoints' => $this->sectionFlag + ['el' => [
                    'webhook'  => ['el' => ['url' => $textElement]],
                    'endpoint' => ['el' => ['name' => $textElement, 'key' => $vaultElement]],
                ]],
                'token' => $vaultElement,
                'other' => $vaultElement,
                ...$this->moreElements,
            ]]]]];
        });
        $tools->method('flexArray2Xml')->willReturnCallback(fn (array $flex): string => $this->toXml($flex));

        return $tools;
    }

    /**
     * Writes to the rows that match every criterion.
     */
    protected function connectionToRows(): Connection
    {
        $connection = self::createStub(Connection::class);
        $connection->method('update')->willReturnCallback(
            function (string $table, array $changes, array $criteria): int {
                /** @var array<string, mixed> $changes */
                /** @var array<string, mixed> $criteria */
                if (array_intersect(array_keys($changes), $this->unwritableColumns) !== []) {
                    throw new RuntimeException('synthetic-cause', 1798800006);
                }

                $affected = 0;
                foreach ($this->rows as $uid => $row) {
                    foreach ($criteria as $column => $value) {
                        if (!array_key_exists($column, $row) || self::text($row[$column]) !== self::text($value)) {
                            continue 2;
                        }
                    }

                    $this->rows[$uid] = [...$row, ...$changes];
                    ++$affected;
                }

                return $affected;
            },
        );
        $connection->method('transactional')->willReturnCallback(static fn (Closure $change): mixed => $change($connection));

        return $connection;
    }

    /**
     * A query on the rows. Hidden and deleted ones are found only once the
     * restrictions are removed.
     */
    protected function queryOnRows(): QueryBuilder
    {
        /** @var ArrayObject<string, list<string>> $query what was asked for: columns and where */
        $query        = new ArrayObject(['columns' => [], 'where' => []]);
        $isRestricted = new ArrayObject([true]);
        $restrictions = self::createStub(QueryRestrictionContainerInterface::class);
        $restrictions->method('removeAll')->willReturnCallback(static function () use ($isRestricted, $restrictions): QueryRestrictionContainerInterface {
            $isRestricted[0] = false;

            return $restrictions;
        });
        $queryBuilder = self::createStub(QueryBuilder::class);
        $queryBuilder->method('getRestrictions')->willReturn($restrictions);
        $queryBuilder->method('expr')->willReturn($this->expressions());
        $queryBuilder->method('escapeLikeWildcards')->willReturnArgument(0);
        $queryBuilder->method('createNamedParameter')->willReturnCallback(function (mixed $value): string {
            $name                    = ':p' . count($this->parameters);
            $this->parameters[$name] = $value;

            return $name;
        });
        $queryBuilder->method('select')->willReturnCallback(function (string ...$columns) use ($query, $queryBuilder): QueryBuilder {
            if (array_intersect($columns, $this->unreadableColumns) !== []) {
                throw new RuntimeException('synthetic-cause', 1798800007);
            }

            $query['columns'] = array_values($columns);

            return $queryBuilder;
        });
        foreach (['from', 'count', 'orderBy', 'setMaxResults'] as $method) {
            $queryBuilder->method($method)->willReturnSelf();
        }

        foreach (['where', 'andWhere'] as $method) {
            $queryBuilder->method($method)->willReturnCallback(static function (CompositeExpression|string ...$conditions) use ($query, $queryBuilder): QueryBuilder {
                $query['where'] = [...($query['where'] ?? []), ...array_values(array_map(strval(...), $conditions))];

                return $queryBuilder;
            });
        }

        $queryBuilder->method('executeQuery')->willReturnCallback(fn (): Result => $this->resultOf(
            array_values(array_filter(
                $this->rows,
                fn (array $row): bool => ($isRestricted[0] !== true || ($row['deleted'] === '0' && $row['hidden'] === '0')) && $this->fulfils($row, $query['where'] ?? []),
            )),
            $query['columns'] ?? [],
        ));

        return $queryBuilder;
    }

    /**
     * @param list<array<string, mixed>> $rows
     * @param list<string>               $columns none for a count
     */
    protected function resultOf(array $rows, array $columns): Result
    {
        $result = self::createStub(Result::class);
        $result->method('fetchAllAssociative')->willReturn($rows);
        $result->method('fetchAssociative')->willReturn($rows[0] ?? false);
        $result->method('fetchOne')->willReturn($columns === [] ? count($rows) : ($rows === [] ? false : $rows[0][$columns[0]] ?? null));

        return $result;
    }

    /**
     * @param array<string, mixed> $row
     * @param list<string>         $where each one names a condition, or several joined by OR
     */
    protected function fulfils(array $row, array $where): bool
    {
        foreach ($where as $expression) {
            preg_match_all('/#\d+/', $expression, $names);
            if (array_filter($names[0], fn (string $name): bool => $this->conditions[$name]($row)) === []) {
                return false;
            }
        }

        return true;
    }

    protected function expressions(): ExpressionBuilder
    {
        $expressions = self::createStub(ExpressionBuilder::class);
        $comparisons = [
            'eq'   => static fn (string $stored, mixed $value): bool => $stored === self::text($value),
            'neq'  => static fn (string $stored, mixed $value): bool => $stored !== self::text($value),
            'in'   => static fn (string $stored, mixed $value): bool => is_array($value) && in_array($stored, array_map(self::text(...), $value), true),
            'like' => static fn (string $stored, mixed $value): bool => str_contains($stored, trim(self::text($value), '%')),
        ];
        foreach ($comparisons as $method => $compare) {
            $expressions->method($method)->willReturnCallback(function (string $column, string $parameter) use ($compare): string {
                $name                    = '#' . count($this->conditions);
                $this->conditions[$name] = fn (array $row): bool => $compare(self::text($row[$column] ?? null), $this->parameters[$parameter] ?? null);

                return $name;
            });
        }

        $expressions->method('or')->willReturnCallback(static fn (CompositeExpression|string|null ...$parts): CompositeExpression => CompositeExpression::or(...$parts));

        return $expressions;
    }
}
