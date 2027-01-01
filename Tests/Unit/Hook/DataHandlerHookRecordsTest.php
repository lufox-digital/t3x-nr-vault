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
use Netresearch\NrVault\Exception\ConcurrentModificationException;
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
use Netresearch\NrVault\Task\OrphanCleanupTask;
use Netresearch\NrVault\Tests\Unit\TestCase;
use Netresearch\NrVault\Utility\TranslationSharedSecretResolver;
use Netresearch\NrVault\Utility\VaultFieldResolver;
use PHPUnit\Framework\Attributes\AllowMockObjectsWithoutExpectations;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\MockObject\Stub;
use Psr\Log\LoggerInterface;
use RuntimeException;
use Stringable;
use Throwable;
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
use function array_intersect_key;
use function array_key_exists;
use function array_map;
use function array_merge;
use function array_reverse;
use function array_values;
use function count;
use function in_array;
use function is_array;
use function is_scalar;
use function json_encode;
use function ksort;
use function max;
use function reset;
use function str_contains;

/**
 * The hook on records of tables held in memory, with its real collaborators:
 * what the rows, the vault and the editor have after a save, a publish, a
 * delete or a copy. {@see RecordTables} answers the queries.
 */
#[CoversClass(DataHandlerHook::class)]
#[AllowMockObjectsWithoutExpectations]
final class DataHandlerHookRecordsTest extends TestCase
{
    private const TABLE = 'tx_test';

    private const DRAFTS = WorkspaceSecretDrafts::TABLE;

    private const LIVE = '01937b6e-4b6c-7abc-8def-0000000000a1';

    private const DRAFT = '01937b6e-4b6c-7abc-8def-0000000000b2';

    private const OTHER = '01937b6e-4b6c-7abc-8def-0000000000c3';

    private const SECOND_LIVE = '01937b6e-4b6c-7abc-8def-0000000000d4';

    private const SECOND_DRAFT = '01937b6e-4b6c-7abc-8def-0000000000e5';

    private const UUID_PATTERN = '/^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i';

    /** Every secret value of this class starts with it; no message may hold it. */
    private const PLAINTEXT = 'plaintext-';

    private const VAULT_FIELD = ['type' => 'input', 'renderType' => 'vaultSecret'];

    private const SHARED_FIELD = self::VAULT_FIELD + ['l10n_mode' => 'exclude'];

    private const SYNCHRONISED_FIELD = self::VAULT_FIELD + ['behaviour' => ['allowLanguageSynchronization' => true]];

    private const FOLLOWS_PARENT = '{"api_key":"parent"}';

    private const HAS_OWN_VALUE = '{"api_key":"custom"}';

    protected TcaSchemaFactory&Stub $tcaSchemaFactory;

    private DataHandlerHook $subject;

    private DataHandler $dataHandler;

    private RecordTables $tables;

    /** @var array<string, string> identifier => value */
    private array $vault = [];

    /** @var array<string, Secret> */
    private array $secrets = [];

    /** @var list<string> "operation identifier" of every vault call that changes or asks to delete */
    private array $vaultCalls = [];

    /** @var (Closure(string, string, string): void)|null called with operation, identifier and value; may throw */
    private ?Closure $beforeVaultCall = null;

    /** @var list<array{table: string, uid: int, action: int, error: int, message: string}> the entries of the DataHandler log */
    private array $log = [];

    /** @var list<array<string, mixed>> the context of every server-side diagnostic */
    private array $diagnostics = [];

    /** @var list<string> */
    private array $flashMessages = [];

    /** @var list<int> */
    private array $closedWorkspaces = [];

    private bool $savesNoSecret = false;

    private WorkspacePublishScope $publishScope;

    private mixed $savedTca;

    private mixed $savedBackendUser;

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
     * A scheduler task of a user without a uid belongs to nobody, not to a
     * user that exists.
     */
    #[Test]
    public function aCleanupTaskInsertedWithoutAUserUidHasNoCreator(): void
    {
        $record = ['tasktype' => OrphanCleanupTask::class];

        $this->subject->processDatamap_postProcessFieldArray('new', 'tx_scheduler_task', 'NEW1', $record, $this->dataHandler);

        self::assertSame(['tasktype' => OrphanCleanupTask::class, 'nr_vault_creator_uid' => 0], $record);
    }

    /**
     * What happens to one vault field does not decide about the next one of the
     * same record: its new secret is stored and the record names it.
     *
     * @param array<string, mixed>       $firstField
     * @param array<string, string|null> $record
     * @param array<string, mixed>       $submitted
     */
    #[Test]
    #[DataProvider('firstFieldsThatAreNotStored')]
    public function aFieldThatIsNotStoredDoesNotKeepTheNextOneFromBeingStored(array $firstField, array $record, array $submitted, int $workspace, ?string $expectedFirst): void
    {
        $this->useTable(['api_key' => $firstField, 'api_secret' => self::VAULT_FIELD]);
        $this->dataHandler = $this->dataHandlerIn($workspace);
        $this->addRecord(1, ['api_key' => self::LIVE]);
        $this->addRecord(2, $record);
        $this->addSecret(self::LIVE, 'live');
        $this->addSecret(self::OTHER, 'other');
        $this->addSecret(self::SECOND_LIVE, 'second-live');

        $this->save([2 => $submitted + ['api_secret' => self::typed('second')]]);

        $row = $workspace > 0 ? 3 : 2;
        self::assertSame($expectedFirst, $this->columnOf($row));
        $stored = (string) $this->columnOf($row, 'api_secret');
        self::assertMatchesRegularExpression(self::UUID_PATTERN, $stored);
        self::assertSame('second', $this->valueOf($stored));
        self::assertSame(['live', 'other', 'second-live'], [$this->valueOf(self::LIVE), $this->valueOf(self::OTHER), $this->valueOf(self::SECOND_LIVE)]);
    }

    /**
     * @return iterable<string, array{array<string, mixed>, array<string, string|null>, array<string, mixed>, int, string|null}>
     */
    public static function firstFieldsThatAreNotStored(): iterable
    {
        yield 'not submitted' => [self::VAULT_FIELD, [], [], 0, ''];
        yield 'left empty' => [self::VAULT_FIELD, [], ['api_key' => self::cleared('')], 0, ''];
        yield 'shared with the default record' => [self::SHARED_FIELD, ['l10n_parent' => '1'], ['api_key' => self::typed('ignored')], 0, self::LIVE];
        yield 'the identifier of the followed record' => [self::SYNCHRONISED_FIELD, ['l10n_parent' => '1', 'l10n_state' => self::FOLLOWS_PARENT], ['api_key' => self::LIVE], 0, self::LIVE];
        yield 'an identifier of another record' => [self::VAULT_FIELD, [], ['api_key' => self::typed('forged', self::OTHER)], 0, ''];
        yield 'an identifier of another record, in a workspace' => [self::VAULT_FIELD, ['api_key' => self::SECOND_LIVE], ['api_key' => self::typed('forged', self::OTHER)], 3, self::SECOND_LIVE];
        yield 'shared with an unrelated record, in a workspace' => [self::VAULT_FIELD, ['api_key' => self::LIVE], ['api_key' => self::typed('own', self::LIVE)], 3, self::LIVE];
    }

    /**
     * Two vault fields of one record: each new secret is stored for its field,
     * also when the first one cannot be stored.
     */
    #[Test]
    #[DataProvider('storeOutcomes')]
    public function everyFieldOfARecordGetsItsOwnSecret(bool $firstIsRefused): void
    {
        $this->useTable();
        $this->addRecord(1);
        $this->beforeVaultCall = static function (string $operation, string $identifier, string $value) use ($firstIsRefused): void {
            if ($firstIsRefused && $value === self::PLAINTEXT . 'first') {
                throw AccessDeniedException::forIdentifier($identifier, 'refused');
            }
        };

        $this->save([1 => ['api_key' => self::typed('first'), 'api_secret' => self::typed('second')]]);

        self::assertSame('second', $this->valueOf((string) $this->columnOf(1, 'api_secret')));
        if ($firstIsRefused) {
            self::assertSame('', $this->columnOf(1), 'The field names no secret that does not exist');
            $this->assertVaultErrorFor(1, 'api_key');
            self::assertSame('api_key', $this->diagnostics[0]['field'] ?? null);
            self::assertIsString($this->diagnostics[0]['identifier'] ?? null);
            self::assertMatchesRegularExpression(self::UUID_PATTERN, $this->diagnostics[0]['identifier']);
        } else {
            self::assertSame('first', $this->valueOf((string) $this->columnOf(1)));
            self::assertSame([], $this->log);
        }
    }

    /**
     * @return iterable<string, array{bool}>
     */
    public static function storeOutcomes(): iterable
    {
        yield 'both are stored' => [false];
        yield 'the first is refused' => [true];
    }

    /**
     * Core has created no record for the id, so the secret would belong to none.
     */
    #[Test]
    public function aRecordCoreDidNotCreateGetsNoSecret(): void
    {
        $this->useTable();
        $fields = ['api_key' => self::typed('new')];

        $this->subject->processDatamap_preProcessFieldArray($fields, self::TABLE, 'NEW1', $this->dataHandler);
        $this->subject->processDatamap_afterDatabaseOperations('new', self::TABLE, 'NEW1', $fields, $this->dataHandler);

        self::assertSame([], $this->vaultCalls);
        self::assertSame([], $this->log);
    }

    /**
     * Called without a DataHandler, the hook compares a submitted identifier
     * with the live row, never with a version of some workspace.
     */
    #[Test]
    public function withoutADataHandlerTheLiveRowDecides(): void
    {
        $this->useTable();
        $this->addRecord(1, ['api_key' => self::LIVE]);
        $this->addVersion(11, 1, ['api_key' => self::OTHER], 1);
        $fields = ['api_key' => self::typed('rotated', self::LIVE)];

        $this->subject->processDatamap_preProcessFieldArray($fields, self::TABLE, 1);

        self::assertSame(['api_key' => self::LIVE], $fields);
    }

    /**
     * The backend edits hidden records as well: a change of their secret is no
     * forged identifier.
     */
    #[Test]
    public function theSecretOfAHiddenRecordIsChanged(): void
    {
        $this->useTable();
        $this->addRecord(1, ['api_key' => self::LIVE, 'hidden' => '1']);
        $this->addSecret(self::LIVE, 'live');

        $this->save([1 => ['api_key' => self::typed('rotated', self::LIVE)]]);

        self::assertSame(self::LIVE, $this->columnOf(1));
        self::assertSame('rotated', $this->valueOf(self::LIVE));
        self::assertSame([], $this->log);
    }

    /**
     * A lookup that fails proves nothing: the submitted value is left out, the
     * stored secret stays, and the editor reads which field is meant.
     *
     * @param array<string, mixed> $submitted
     */
    #[Test]
    #[DataProvider('savesWhoseLookupFails')]
    public function aFieldWhoseStoredSecretCannotBeReadIsNotChanged(array $submitted, int $workspace): void
    {
        $this->useTable(ctrl: ['transOrigPointerField' => '', 'translationSource' => '']);
        $this->addRecord(1, ['api_key' => self::LIVE]);
        $this->addSecret(self::LIVE, 'live');
        $this->dataHandler        = $this->dataHandlerIn($workspace);
        $this->tables->beforeRead = static function (): never {
            throw new RuntimeException('database down', 1799000010);
        };
        $fields = ['title' => 'Changed', 'api_key' => $submitted];

        $this->subject->processDatamap_preProcessFieldArray($fields, self::TABLE, 1, $this->dataHandler);

        self::assertSame(['title' => 'Changed'], $fields);
        $this->assertVaultErrorFor(1, 'api_key');
        self::assertMatchesRegularExpression('/^Vault error: \S.* reference [0-9a-f]{16}\. \S/', $this->log[0]['message']);
        self::assertSame('live', $this->valueOf(self::LIVE));
    }

    /**
     * @return iterable<string, array{array<string, mixed>, int}>
     */
    public static function savesWhoseLookupFails(): iterable
    {
        yield 'a change' => [self::typed('rotated', self::LIVE), 0];
        yield 'a clear' => [self::cleared(self::LIVE), 0];
        yield 'a change in a workspace' => [self::typed('rotated', self::LIVE), 3];
    }

    /**
     * The form's clear control and a new value replace the stored secret. Where
     * that cannot be read, the new value is saved, nothing is deleted, and the
     * editor reads which field can have left a secret behind.
     */
    #[Test]
    public function aReplacedSecretThatCannotBeLookedUpStaysAndIsReported(): void
    {
        $this->useTable(ctrl: ['transOrigPointerField' => '', 'translationSource' => '']);
        $this->addRecord(1, ['api_key' => self::LIVE]);
        $this->addSecret(self::LIVE, 'live');
        $this->tables->beforeRead = static function (string $table, array $columns): void {
            if ($columns === ['api_key']) {
                throw new RuntimeException('database down', 1799000011);
            }
        };

        $this->save([1 => ['api_key' => ['_vault_checksum' => ''] + self::typed('retyped', self::LIVE)]]);

        self::assertSame('retyped', $this->valueOf((string) $this->columnOf(1)));
        self::assertSame('live', $this->valueOf(self::LIVE));
        $this->assertVaultErrorFor(1, 'api_key');
    }

    /**
     * With allowLanguageSynchronization core hands the value the default record
     * submits on to each translation that follows it, and with it the default
     * record's identifier. The translation accepts that identifier, which it
     * does not store itself, only under these conditions.
     *
     * @param array<string, string|null>             $translation
     * @param array<string, mixed>                   $fields      submitted for the translation beside the field
     * @param array<int, array<string, string|null>> $versions    version uid => columns
     */
    #[Test]
    #[DataProvider('identifiersHandedOnToATranslation')]
    public function aTranslationAcceptsTheIdentifierOfTheRecordItFollows(array $translation, array $fields, bool $parentIsSaved, int $workspace, array $versions, bool $isAccepted): void
    {
        $this->useTable(['api_key' => self::SYNCHRONISED_FIELD]);
        $this->dataHandler = $this->dataHandlerIn($workspace);
        $this->addRecord(1, $workspace > 0 ? [] : ['api_key' => self::LIVE]);
        $this->addRecord(2, $translation + ['l10n_parent' => '1']);
        $this->addRecord(8, ['api_key' => self::OTHER]);
        if ($workspace > 0) {
            $this->addVersion(11, 1, ['api_key' => self::LIVE]);
        }

        foreach ($versions as $uid => $columns) {
            $this->addVersion($uid, 2, $columns + ['l10n_parent' => '1']);
        }

        $this->addSecret(self::LIVE, 'live');
        $this->addSecret(self::OTHER, 'other');
        $submitted = ['api_key' => self::typed('rotated', self::LIVE)];

        $this->save(($parentIsSaved ? [1 => $submitted] : []) + [8 => ['api_key' => self::typed('other', self::OTHER)], 2 => $submitted + $fields]);

        $row = $workspace > 0 ? 12 : 2;
        if ($isAccepted) {
            self::assertSame(self::LIVE, $this->columnOf($row));
            self::assertSame([], $this->log);
        } else {
            self::assertSame('', $this->columnOf($row));
            self::assertCount(1, $this->log);
            self::assertSame([$row === 12 ? 2 : $row, 1], [$this->log[0]['uid'], $this->log[0]['error']]);
            self::assertStringContainsString('field "api_key"', $this->log[0]['message']);
        }
    }

    /**
     * @return iterable<string, array{array<string, string|null>, array<string, mixed>, bool, int, array<int, array<string, string|null>>, bool}>
     */
    public static function identifiersHandedOnToATranslation(): iterable
    {
        $follows = ['l10n_state' => self::FOLLOWS_PARENT];
        $own     = ['l10n_state' => self::HAS_OWN_VALUE];

        yield 'it follows the record, which is saved too' => [$follows, [], true, 0, [], true];
        yield 'with the state it has' => [$follows, $follows, true, 0, [], true];
        yield 'with the state it has, written differently' => [$follows, ['l10n_state' => '{ "api_key": "parent" }'], true, 0, [], true];
        yield 'with the state it has, in another order' => [['l10n_state' => '{"api_key":"parent","title":"custom"}'], ['l10n_state' => '{"title":"custom","api_key":"parent"}'], true, 0, [], true];
        yield 'with a state it does not have' => [$follows, $own, true, 0, [], false];
        yield 'the record is not saved' => [$follows, [], false, 0, [], false];
        yield 'it has a value of its own' => [$own, [], true, 0, [], false];
        yield 'it has no state' => [[], [], true, 0, [], false];
        yield 'its state cannot be read' => [['l10n_state' => 'parent'], [], true, 0, [], false];
        yield 'it follows no record' => [$follows + ['l10n_parent' => '0'], [], true, 0, [], false];
        yield 'its version follows the record' => [$own, [], true, 3, [12 => $follows], true];
        yield 'its version has a value of its own' => [$follows, [], true, 3, [12 => $own], false];
    }

    /**
     * A table without workspace support has no t3ver_* columns to read.
     */
    #[Test]
    public function aTranslationOfATableWithoutWorkspacesFollowsItsParent(): void
    {
        $this->useTable(['api_key' => self::SYNCHRONISED_FIELD], ['versioningWS' => false]);
        $this->addRecord(1, ['api_key' => self::LIVE]);
        $this->addRecord(2, ['l10n_parent' => '1', 'l10n_state' => self::FOLLOWS_PARENT]);
        foreach ([1, 2] as $uid) {
            unset($this->tables->rows[self::TABLE][$uid]['t3ver_wsid'], $this->tables->rows[self::TABLE][$uid]['t3ver_oid']);
        }

        $this->addSecret(self::LIVE, 'live');
        $submitted = ['api_key' => self::typed('rotated', self::LIVE)];

        $this->save([1 => $submitted, 2 => $submitted]);

        self::assertSame(self::LIVE, $this->columnOf(2));
        self::assertSame('rotated', $this->valueOf(self::LIVE));
        self::assertSame([], $this->log);
    }

    /**
     * Core copies the stored identifier of the followed record as a plain
     * string. It is taken over as the identifier it is, and the secret the
     * translation held alone goes.
     *
     * @param array<string, mixed> $field
     * @param list<string>         $expectedSecrets
     */
    #[Test]
    #[DataProvider('plainStringsForATranslation')]
    public function aPlainStringIsAnIdentifierOnlyWhenTheFollowedRecordStoresIt(array $field, string $stored, string $submitted, bool $isIdentifier, array $expectedSecrets): void
    {
        $this->useTable(['api_key' => $field]);
        $this->addRecord(1, ['api_key' => self::LIVE]);
        $this->addRecord(2, ['api_key' => $stored, 'l10n_parent' => '1', 'l10n_state' => self::FOLLOWS_PARENT]);
        $this->addSecret(self::LIVE, 'live');
        $this->addSecret(self::OTHER, 'other');

        $this->save([2 => ['api_key' => $submitted]]);

        if ($isIdentifier) {
            self::assertSame($submitted, $this->columnOf(2));
            self::assertSame($expectedSecrets, array_keys($this->secrets));
        } else {
            self::assertNotSame($submitted, $this->columnOf(2));
            self::assertSame($submitted, $this->vault[(string) $this->columnOf(2)] ?? null);
        }
    }

    /**
     * @return iterable<string, array{array<string, mixed>, string, string, bool, list<string>}>
     */
    public static function plainStringsForATranslation(): iterable
    {
        yield 'the identifier, the field is empty' => [self::SYNCHRONISED_FIELD, '', self::LIVE, true, [self::LIVE, self::OTHER]];
        yield 'the identifier it holds already' => [self::SYNCHRONISED_FIELD, self::LIVE, self::LIVE, true, [self::LIVE, self::OTHER]];
        yield 'the identifier, instead of its own secret' => [self::SYNCHRONISED_FIELD, self::OTHER, self::LIVE, true, [self::LIVE]];
        yield 'a typed value' => [self::SYNCHRONISED_FIELD, '', self::PLAINTEXT . 'typed', false, []];
        yield 'the identifier, typed for a field that follows no record' => [self::VAULT_FIELD, '', self::LIVE, false, []];
    }

    /**
     * A clear on the live record deletes the secret. The translations and the
     * workspace versions that hold it are emptied, in every workspace, and the
     * editor reads which ones.
     */
    #[Test]
    public function aClearedSecretIsNamedByNoTranslationAndNoVersionAnyMore(): void
    {
        $this->useTable();
        $this->tables->rows['sys_workspace'] = [3 => ['uid' => '3', 'title' => 'Spring'], 4 => ['uid' => '4', 'title' => ''], 5 => ['uid' => '5', 'title' => 'Board']];
        $this->closedWorkspaces              = [5];
        $this->addRecord(1, ['api_key' => self::LIVE]);
        $this->addRecord(2, ['api_key' => self::LIVE, 'l10n_parent' => '1', 'hidden' => '1']);
        $this->addRecord(6, ['api_key' => self::OTHER]);
        $this->addVersion(11, 1, ['api_key' => self::LIVE, 'hidden' => '1']);
        $this->addVersion(12, 2, ['api_key' => self::LIVE, 'l10n_parent' => '1'], 4);
        $this->addVersion(13, 0, ['api_key' => self::LIVE, 'l10n_parent' => '1']);
        $this->addVersion(14, 1, ['api_key' => self::LIVE], 5);
        $this->addVersion(15, 1, ['api_key' => self::DRAFT], 4);
        foreach ([self::LIVE, self::OTHER, self::DRAFT] as $identifier) {
            $this->addSecret($identifier, 'any');
        }

        $this->save([1 => ['api_key' => self::cleared(self::LIVE)]]);

        self::assertSame([self::OTHER, self::DRAFT], array_keys($this->secrets));
        self::assertSame(
            [1 => '', 2 => '', 6 => self::OTHER, 11 => '', 12 => '', 13 => '', 14 => '', 15 => self::DRAFT],
            array_map(static fn (array $row): ?string => $row['api_key'], $this->tables->rows[self::TABLE]),
        );
        self::assertSame([], $this->log);
        self::assertCount(2, $this->flashMessages);
        self::assertStringContainsString('secret of field "api_key" was deleted', $this->flashMessages[0]);
        self::assertStringContainsString('workspace "Spring", record tx_test:1;', $this->flashMessages[0]);
        self::assertStringContainsString('workspace "#4", record tx_test:2;', $this->flashMessages[0]);
        self::assertStringContainsString('workspace "Spring", record tx_test:13;', $this->flashMessages[0]);
        self::assertStringContainsString('1 version(s) in workspaces you cannot access', $this->flashMessages[0]);
        self::assertStringNotContainsString('Board', $this->flashMessages[0]);
        self::assertStringContainsString('1 translation(s)', $this->flashMessages[1]);
    }

    /**
     * A version that became a translation of the record in its workspace is
     * reached as well, and with no closed workspace none is mentioned.
     */
    #[Test]
    public function aClearReachesAVersionThatNamesTheRecordAsItsParent(): void
    {
        $this->useTable();
        $this->addRecord(1, ['api_key' => self::LIVE]);
        $this->addRecord(2);
        $this->addVersion(12, 2, ['api_key' => self::LIVE, 'l10n_parent' => '1']);
        $this->addSecret(self::LIVE, 'live');

        $this->save([1 => ['api_key' => self::cleared(self::LIVE)]]);

        self::assertSame('', $this->columnOf(12));
        self::assertCount(1, $this->flashMessages);
        self::assertStringNotContainsString('cannot access', $this->flashMessages[0]);
    }

    /**
     * A record translated from this one, but with another parent, holds the
     * secret on its own account.
     */
    #[Test]
    public function aClearKeepsTheSecretForAVersionWithAnotherParent(): void
    {
        $this->useTable();
        $this->addRecord(1, ['api_key' => self::LIVE]);
        $this->addRecord(2, ['l10n_source' => '1', 'l10n_parent' => '7']);
        $this->addVersion(12, 2, ['api_key' => self::LIVE, 'l10n_source' => '1', 'l10n_parent' => '7']);
        $this->addSecret(self::LIVE, 'live');

        $this->save([1 => ['api_key' => self::cleared(self::LIVE)]]);

        self::assertSame(['', self::LIVE], [$this->columnOf(1), $this->columnOf(12)]);
        self::assertSame('live', $this->valueOf(self::LIVE));
        self::assertSame([], $this->flashMessages);
    }

    /**
     * A table without a translation pointer: the clear reaches the versions of
     * the record itself.
     */
    #[Test]
    public function aClearReachesTheVersionsOfARecordThatCannotBeTranslated(): void
    {
        $this->useTable(ctrl: ['transOrigPointerField' => '', 'translationSource' => '']);
        $this->addRecord(1, ['api_key' => self::LIVE]);
        $this->addVersion(11, 1, ['api_key' => self::LIVE]);
        $this->addSecret(self::LIVE, 'live');

        $this->save([1 => ['api_key' => self::cleared(self::LIVE)]]);

        self::assertSame(['', ''], [$this->columnOf(1), $this->columnOf(11)]);
        self::assertSame([], $this->secrets);
        self::assertSame([], $this->log);
    }

    /**
     * The versions are emptied before the notice about them is built: when that
     * fails, the editor reads that they were emptied.
     */
    #[Test]
    public function aNoticeThatCannotBeBuiltIsReplacedByAnError(): void
    {
        $this->useTable();
        $this->addRecord(1, ['api_key' => self::LIVE]);
        $this->addVersion(11, 1, ['api_key' => self::LIVE]);
        $this->addSecret(self::LIVE, 'live');
        $this->tables->beforeRead = static function (string $table): void {
            if ($table === 'sys_workspace') {
                throw new RuntimeException('database down', 1799000041);
            }
        };

        $this->save([1 => ['api_key' => self::cleared(self::LIVE)]]);

        self::assertSame('', $this->columnOf(11));
        self::assertSame([], $this->flashMessages);
        self::assertCount(1, $this->log);
        self::assertStringContainsString('The secret was deleted and the workspace versions that held it were emptied', $this->log[0]['message']);
    }

    /**
     * What a run that threw has cleared does not reach the next run of the same
     * DataHandler.
     */
    #[Test]
    public function aClearOfARunThatThrewEmptiesNoTranslationLater(): void
    {
        $this->useTable();
        $this->addRecord(1, ['api_key' => self::LIVE]);
        $this->addRecord(2, ['api_key' => self::LIVE, 'l10n_parent' => '1']);
        $this->addSecret(self::LIVE, 'live');
        $this->saveRecord(1, ['api_key' => self::cleared(self::LIVE)]);
        self::assertSame('', $this->columnOf(1));

        $this->save([1 => ['title' => 'Later']]);

        self::assertSame(self::LIVE, $this->columnOf(2));
        self::assertSame([], $this->flashMessages);
    }

    /**
     * A former translation holds the secret of the record too. A change on one
     * of them leaves the secret of the other as it is.
     *
     * @param array<string, mixed> $submitted
     */
    #[Test]
    #[DataProvider('changesOfASharedSecret')]
    public function aChangeOfASharedSecretStaysWithTheRecord(array $submitted, ?string $expectedValue): void
    {
        $this->useTable();
        $this->addRecord(1, ['api_key' => self::LIVE]);
        $this->addRecord(6, ['api_key' => self::LIVE]);
        $this->addVersion(11, 1, ['api_key' => self::LIVE]);
        $this->addVersion(16, 6, ['api_key' => self::LIVE]);
        $this->addVersion(17, 0, ['api_key' => self::LIVE, 'l10n_parent' => '1']);
        $this->addSecret(self::LIVE, 'shared');

        $this->save([1 => ['api_key' => $submitted]]);

        $identifier = (string) $this->columnOf(1);
        self::assertNotSame(self::LIVE, $identifier);
        self::assertSame($expectedValue, $this->valueOf($identifier));
        self::assertSame('shared', $this->valueOf(self::LIVE));
        self::assertSame([self::LIVE, self::LIVE, self::LIVE], [$this->columnOf(6), $this->columnOf(16), $this->columnOf(17)]);
        self::assertSame([], $this->log);
        self::assertSame($expectedValue === null ? '' : self::LIVE, $this->columnOf(11), 'Only a clear empties the version of the record');
        self::assertCount($expectedValue === null ? 1 : 0, $this->flashMessages);
        if ($expectedValue === null) {
            self::assertStringContainsString('ield "api_key" was cleared', $this->flashMessages[0]);
            self::assertStringContainsString('record tx_test:1)', $this->flashMessages[0]);
        }
    }

    /**
     * @return iterable<string, array{array<string, mixed>, string|null}>
     */
    public static function changesOfASharedSecret(): iterable
    {
        yield 'a new value' => [self::typed('own', self::LIVE), 'own'];
        yield 'a clear' => [self::cleared(self::LIVE), null];
    }

    /**
     * In a workspace such a change would reach the other record when it is
     * published: it is refused, and the editor reads for which field.
     */
    #[Test]
    public function aChangeOfASharedSecretIsRefusedInAWorkspace(): void
    {
        $this->useTable();
        $this->dataHandler = $this->dataHandlerIn(3);
        $this->addRecord(1, ['api_key' => self::LIVE]);
        $this->addRecord(6, ['api_key' => self::LIVE]);
        $this->addSecret(self::LIVE, 'shared');

        $this->save([1 => ['title' => 'Changed', 'api_key' => self::typed('own', self::LIVE)]]);

        self::assertSame(['Changed', self::LIVE], [$this->columnOf(7, 'title'), $this->columnOf(7)]);
        self::assertSame([self::LIVE => self::PLAINTEXT . 'shared'], $this->vault);
        self::assertCount(1, $this->log);
        self::assertSame([self::TABLE, 1, 2, 1], [$this->log[0]['table'], $this->log[0]['uid'], $this->log[0]['action'], $this->log[0]['error']]);
        self::assertStringContainsString('field "api_key" was not saved', $this->log[0]['message']);
    }

    /**
     * A record gets a secret of its own instead of the shared one. The
     * translation that follows it shares the new secret with it.
     */
    #[Test]
    public function aTranslationFollowsItsParentToTheNewSecret(): void
    {
        $this->useTable(['api_key' => self::SYNCHRONISED_FIELD]);
        $this->addRecord(1, ['api_key' => self::LIVE]);
        $this->addRecord(2, ['api_key' => self::LIVE, 'l10n_parent' => '1', 'l10n_state' => self::FOLLOWS_PARENT]);
        $this->addRecord(6, ['api_key' => self::LIVE]);
        $this->addSecret(self::LIVE, 'shared');
        $submitted = ['api_key' => self::typed('own', self::LIVE)];

        $this->save([1 => $submitted, 2 => $submitted]);

        $own = (string) $this->columnOf(1);
        self::assertSame('own', $this->valueOf($own));
        self::assertSame([$own, self::LIVE], [$this->columnOf(2), $this->columnOf(6)]);
        self::assertSame('shared', $this->valueOf(self::LIVE));
        self::assertCount(2, $this->vault);
        self::assertSame([], $this->log);
    }

    /**
     * The first changes an editor makes in a workspace over secrets the live
     * record holds: each field gets a draft, recorded for the version, with the
     * owner of the live secret. The live secrets are untouched.
     */
    #[Test]
    public function changesInAWorkspaceAreStagedForEachField(): void
    {
        $this->useTable();
        $this->dataHandler = $this->dataHandlerIn(3);
        $this->addRecord(1, ['api_key' => self::LIVE, 'api_secret' => self::SECOND_LIVE]);
        $this->addSecret(self::LIVE, 'live', 42);
        $this->addSecret(self::SECOND_LIVE, 'second-live', 43);
        $storedInScope         = [];
        $this->beforeVaultCall = function (string $operation, string $identifier) use (&$storedInScope): void {
            $storedInScope[] = $operation === 'store' && $this->publishScope->covers($identifier);
        };

        $this->save([1 => ['api_key' => self::typed('first', self::LIVE), 'api_secret' => self::typed('second', self::SECOND_LIVE)]]);

        self::assertSame(['live', 'second-live'], [$this->valueOf(self::LIVE), $this->valueOf(self::SECOND_LIVE)]);
        self::assertSame([self::LIVE, self::SECOND_LIVE], [$this->columnOf(1), $this->columnOf(1, 'api_secret')]);
        $drafts = [(string) $this->columnOf(2), (string) $this->columnOf(2, 'api_secret')];
        self::assertSame(['first', 'second'], array_map($this->valueOf(...), $drafts));
        self::assertSame([
            ['field' => 'api_key', 'draft' => $drafts[0], 'version' => '2'],
            ['field' => 'api_secret', 'draft' => $drafts[1], 'version' => '2'],
        ], $this->draftRecords());
        self::assertSame([42, 43], [$this->secrets[$drafts[0]]->ownerUid, $this->secrets[$drafts[1]]->ownerUid]);
        self::assertSame([true, true], $storedInScope, 'The right to change the live secret is enough to store the draft');
        self::assertSame([], $this->log);
    }

    /**
     * Another change in the workspace changes the recorded draft in place, and
     * its access stays as it is.
     */
    #[Test]
    #[DataProvider('idsOfAVersion')]
    public function aFurtherChangeInTheWorkspaceRotatesTheRecordedDraft(int $submittedId, string $checksum, bool $isHeldTwice): void
    {
        $this->useStagedDraft();
        if ($isHeldTwice) {
            $this->addRecord(2, ['api_key' => self::LIVE, 'l10n_parent' => '1']);
            $this->addVersion(12, 2, ['api_key' => self::DRAFT, 'l10n_parent' => '1']);
        }

        $this->secrets[self::DRAFT] = new Secret(identifier: self::DRAFT, ownerUid: 99);

        $this->save([$submittedId => ['api_key' => ['_vault_checksum' => $checksum] + self::typed('again', self::DRAFT)]]);

        self::assertSame('live', $this->valueOf(self::LIVE));
        $draft = (string) $this->columnOf(11);
        self::assertSame('again', $this->valueOf($draft));
        self::assertSame([['field' => 'api_key', 'draft' => $draft, 'version' => '11']], $this->draftRecords());
        self::assertSame(self::DRAFT, $draft);
        self::assertSame(99, $this->secrets[$draft]->ownerUid);
        self::assertSame([], $this->log);
    }

    /**
     * @return iterable<string, array{int, string, bool}>
     */
    public static function idsOfAVersion(): iterable
    {
        yield 'core passes the live uid' => [1, 'checksum', false];
        yield 'core passes the uid of the version' => [11, 'checksum', false];
        yield 'the clear control was used before typing' => [11, '', false];
        yield 'a translation holds the draft too' => [1, 'checksum', true];
    }

    /**
     * A value typed for a field the workspace cleared is a new draft over the
     * live secret.
     */
    #[Test]
    public function aValueTypedForAFieldTheWorkspaceClearedIsStagedAgain(): void
    {
        $this->useStagedDraft(draft: '');

        $this->save([1 => ['api_key' => self::typed('again')]]);

        self::assertSame('live', $this->valueOf(self::LIVE));
        $draft = (string) $this->columnOf(11);
        self::assertSame('again', $this->valueOf($draft));
        self::assertSame([['field' => 'api_key', 'draft' => $draft, 'version' => '11']], $this->draftRecords());
    }

    /**
     * A version that holds a secret of its own, which the workspace did not
     * record: only one that is linked to this field of this record, and that no
     * other row holds, is changed. Any other one stays and a draft is stored.
     *
     * @param array<string, mixed> $link
     */
    #[Test]
    #[DataProvider('secretsAVersionHolds')]
    public function aVersionsOwnSecretIsReusedOnlyWhenItIsItsOwn(array $link, bool $isHeldTwice, bool $isReused): void
    {
        $this->useTable();
        $this->dataHandler = $this->dataHandlerIn(3);
        $this->addRecord(1, ['api_key' => self::LIVE]);
        $this->addVersion(11, 1, ['api_key' => self::OTHER]);
        $this->addSecret(self::LIVE, 'live');
        $this->addSecret(self::OTHER, 'own', 99, $link);
        if ($isHeldTwice) {
            $this->addVersion(12, 1, ['api_key' => self::OTHER], 4);
        }

        $this->save([11 => ['api_key' => self::typed('changed', self::OTHER)]]);

        self::assertSame('live', $this->valueOf(self::LIVE));
        $draft = (string) $this->columnOf(11);
        self::assertSame('changed', $this->valueOf($draft));
        self::assertSame($isReused, $draft === self::OTHER);
        self::assertSame($isReused ? 'changed' : 'own', $this->valueOf(self::OTHER));
        self::assertSame(1, $this->secrets[$draft]->ownerUid, 'The draft has the access of the live secret');
        self::assertSame([['field' => 'api_key', 'draft' => $draft, 'version' => '11']], $this->draftRecords());
    }

    /**
     * @return iterable<string, array{array<string, mixed>, bool, bool}>
     */
    public static function secretsAVersionHolds(): iterable
    {
        $link = ['table' => self::TABLE, 'field' => 'api_key', 'uid' => 1];

        yield 'its own' => [$link, false, true];
        yield 'its own, held by another version too' => [$link, true, false];
        yield 'of another field' => [['field' => 'api_secret'] + $link, false, false];
        yield 'of another record' => [['uid' => 6] + $link, false, false];
    }

    /**
     * The new draft cannot take the access of the live secret: it is deleted
     * again, the version holds what it held, and the editor reads which field
     * was not saved.
     */
    #[Test]
    public function aDraftWithoutTheAccessOfTheLiveSecretIsNotKept(): void
    {
        $this->useTable();
        $this->dataHandler = $this->dataHandlerIn(3);
        $this->addRecord(1, ['api_key' => self::LIVE]);
        $this->addSecret(self::LIVE, 'live');
        $this->savesNoSecret = true;

        $this->save([1 => ['title' => 'Changed', 'api_key' => self::typed('first', self::LIVE)]]);

        self::assertSame(['Changed', self::LIVE], [$this->columnOf(2, 'title'), $this->columnOf(2)]);
        self::assertSame([self::LIVE => self::PLAINTEXT . 'live'], $this->vault);
        self::assertSame([], $this->draftRecords());
        $this->assertVaultErrorFor(2, 'api_key');
        self::assertStringContainsString('was not saved', $this->log[0]['message']);
    }

    /**
     * A clear in a workspace is recorded for the version. The draft goes with
     * it, unless another row holds it. The live secret stays until the version
     * is published.
     */
    #[Test]
    #[DataProvider('holdersOfADraft')]
    public function aClearInAWorkspaceDeletesTheDraftOnly(bool $isHeldTwice): void
    {
        $this->useStagedDraft();
        if ($isHeldTwice) {
            $this->addVersion(16, 6, ['api_key' => self::DRAFT]);
        }

        $this->save([1 => ['api_key' => self::cleared(self::DRAFT)]]);

        self::assertSame($isHeldTwice ? 'staged' : null, $this->valueOf(self::DRAFT));
        self::assertSame('live', $this->valueOf(self::LIVE));
        self::assertSame([self::LIVE, ''], [$this->columnOf(1), $this->columnOf(11)]);
        self::assertSame([['field' => 'api_key', 'draft' => '', 'version' => '11']], $this->draftRecords());
        self::assertSame([], $this->log);
        self::assertSame([], $this->flashMessages);
    }

    /**
     * @return iterable<string, array{bool}>
     */
    public static function holdersOfADraft(): iterable
    {
        yield 'only the version holds it' => [false];
        yield 'a version of another record holds it too' => [true];
    }

    /**
     * A translation in the same workspace that holds the draft is cleared with
     * its default record, recorded for its own version and its live record.
     */
    #[Test]
    public function aClearInAWorkspaceReachesTheTranslationThatHoldsTheDraft(): void
    {
        $this->useStagedDraft();
        $this->addRecord(2, ['api_key' => self::LIVE, 'l10n_parent' => '1']);
        $this->addVersion(12, 2, ['api_key' => self::DRAFT, 'l10n_parent' => '1']);

        $this->save([11 => ['api_key' => self::cleared(self::DRAFT)]]);

        self::assertSame(['', ''], [$this->columnOf(11), $this->columnOf(12)]);
        self::assertSame([self::LIVE, self::LIVE], [$this->columnOf(1), $this->columnOf(2)]);
        self::assertSame([self::LIVE], array_keys($this->secrets));
        self::assertSame([
            ['field' => 'api_key', 'draft' => '', 'version' => '11'],
            ['field' => 'api_key', 'draft' => '', 'version' => '12'],
        ], $this->draftRecords());
    }

    /**
     * A clear that cannot be recorded is given up: the draft stays, the version
     * holds it again, and the editor reads which field was not cleared.
     */
    #[Test]
    public function aClearThatCannotBeRecordedKeepsTheDraft(): void
    {
        $this->useStagedDraft();
        $this->tables->beforeUpdate = static function (string $table): void {
            if ($table === self::DRAFTS) {
                throw new RuntimeException('database down', 1799000020);
            }
        };

        $this->save([11 => ['api_key' => self::cleared(self::DRAFT), 'api_secret' => self::typed('second')]]);

        self::assertSame('second', $this->valueOf((string) $this->columnOf(11, 'api_secret')), 'The next field is saved');
        self::assertSame(self::DRAFT, $this->columnOf(11));
        self::assertSame('staged', $this->valueOf(self::DRAFT));
        self::assertSame([['field' => 'api_key', 'draft' => self::DRAFT, 'version' => '11']], $this->draftRecords());
        $this->assertVaultErrorFor(11, 'api_key');
    }

    /**
     * Who may not change or delete the live secret cannot stage that, and reads
     * which field was left out.
     */
    #[Test]
    public function aClearIsNotStagedWithoutTheRightToDeleteTheLiveSecret(): void
    {
        $this->useStagedDraft();
        $this->beforeVaultCall = static function (string $operation, string $identifier): void {
            if ($operation === 'assertDeletable') {
                throw AccessDeniedException::forIdentifier($identifier, 'refused');
            }
        };

        $this->save([11 => ['title' => 'Changed', 'api_key' => self::cleared(self::DRAFT)]]);

        self::assertSame(['Changed', self::DRAFT], [$this->columnOf(11, 'title'), $this->columnOf(11)]);
        self::assertSame('staged', $this->valueOf(self::DRAFT));
        self::assertCount(1, $this->log);
        self::assertStringContainsString('field "api_key"', $this->log[0]['message']);
        self::assertStringContainsString('may delete', $this->log[0]['message']);
    }

    /**
     * Core hands the change of the default record on to its translation, which
     * has a draft of its own by now: that draft gets the new value. A secret
     * nobody recorded as its draft, and a cleared field, stay as they are.
     */
    #[Test]
    #[DataProvider('draftsOfATranslation')]
    public function aTranslationWithItsOwnDraftFollowsTheChangeOfItsParent(string $held, ?string $recorded, string $expectedValue): void
    {
        $this->useTable(['api_key' => self::SYNCHRONISED_FIELD]);
        $this->useStagedDraft(fields: null);
        $this->addRecord(2, ['api_key' => self::LIVE, 'l10n_parent' => '1', 'l10n_state' => self::FOLLOWS_PARENT]);
        $this->addVersion(12, 2, ['api_key' => $held, 'l10n_parent' => '1', 'l10n_state' => self::FOLLOWS_PARENT]);
        $this->addSecret(self::OTHER, 'translation');
        if ($recorded !== null) {
            $this->addDraftRecord(2, 12, $recorded, self::LIVE);
        }

        $submitted = ['api_key' => self::typed('again', self::DRAFT)];
        $this->save([1 => $submitted, 2 => $submitted]);

        self::assertSame('again', $this->valueOf(self::DRAFT));
        self::assertSame($expectedValue, $this->valueOf(self::OTHER));
        self::assertSame('live', $this->valueOf(self::LIVE));
        self::assertSame($held, $this->columnOf(12));
    }

    /**
     * @return iterable<string, array{string, string|null, string}>
     */
    public static function draftsOfATranslation(): iterable
    {
        yield 'its recorded draft' => [self::OTHER, self::OTHER, 'again'];
        yield 'a secret that was not recorded' => [self::OTHER, null, 'translation'];
        yield 'another secret than the recorded one' => [self::OTHER, self::SECOND_DRAFT, 'translation'];
        yield 'a field it has cleared' => ['', '', 'translation'];
    }

    /**
     * A translation shares a field that cannot be translated with its default
     * record: in a workspace with the current version of it, in the live
     * workspace with the live row.
     */
    #[Test]
    #[DataProvider('workspacesOfASharedField')]
    public function aTranslationGetsTheIdentifierItsDefaultRecordHoldsInTheWorkspace(int $workspace, bool $withDataHandler, string $expected): void
    {
        $this->useTable(['api_key' => self::SHARED_FIELD]);
        $this->dataHandler = $this->dataHandlerIn($workspace);
        $this->addRecord(1, ['api_key' => self::LIVE]);
        $this->addRecord(2, ['l10n_parent' => '1']);
        $this->addVersion(11, 1, ['api_key' => self::DRAFT]);
        $this->addVersion(10, 1, ['api_key' => self::OTHER, 'deleted' => '1']);
        $this->addVersion(13, 1, ['api_key' => self::OTHER], 1);
        $fields = ['api_key' => self::typed('ignored')];

        $this->subject->processDatamap_preProcessFieldArray($fields, self::TABLE, 2, $withDataHandler ? $this->dataHandler : null);

        self::assertSame(['api_key' => $expected], $fields);
    }

    /**
     * @return iterable<string, array{int, bool, string}>
     */
    public static function workspacesOfASharedField(): iterable
    {
        yield 'in the workspace' => [3, true, self::DRAFT];
        yield 'in the live workspace' => [0, true, self::LIVE];
        yield 'without a DataHandler' => [0, false, self::LIVE];
    }

    /**
     * A default record has no parent, and takes over nothing from a record that
     * exists only in the workspace.
     */
    #[Test]
    public function aDefaultRecordKeepsItsOwnSharedField(): void
    {
        $this->useTable(['api_key' => self::SHARED_FIELD]);
        $this->dataHandler = $this->dataHandlerIn(3);
        $this->addRecord(1);
        $this->addVersion(13, 0, ['api_key' => self::OTHER]);
        $this->addSecret(self::OTHER, 'other');

        $this->save([1 => ['api_key' => self::typed('own')]]);

        self::assertSame('own', $this->valueOf((string) $this->columnOf(14)));
        self::assertSame('other', $this->valueOf(self::OTHER));
    }

    /**
     * Publishing applies what the workspace recorded for each field of the
     * version: the live secret takes the value of the draft, which goes, or is
     * deleted where the workspace cleared the field. Nothing stays recorded.
     */
    #[Test]
    #[DataProvider('fieldOrders')]
    public function aPublishAppliesEveryRecordedChange(string $changed, string $cleared): void
    {
        $this->useTable();
        $this->dataHandler = $this->dataHandlerIn(3);
        $this->addRecord(1, [$changed => self::LIVE, $cleared => self::SECOND_LIVE]);
        $this->addVersion(11, 1, [$changed => self::DRAFT, $cleared => '', 'title' => 'Published']);
        $this->addVersion(14, 1, [$changed => self::LIVE, $cleared => self::SECOND_LIVE], 4);
        $this->addSecret(self::LIVE, 'live', 42);
        $this->addSecret(self::SECOND_LIVE, 'second-live');
        $this->addSecret(self::DRAFT, 'staged');
        $this->addDraftRecord(1, 11, self::DRAFT, self::LIVE, $changed);
        $this->addDraftRecord(1, 11, '', self::SECOND_LIVE, $cleared);
        $this->addDraftRecord(1, 14, self::OTHER, self::LIVE, $changed, 4);

        $this->publish(1, 11);

        self::assertSame(['Published', self::LIVE, ''], [$this->columnOf(1, 'title'), $this->columnOf(1, $changed), $this->columnOf(1, $cleared)]);
        self::assertSame([self::LIVE => self::PLAINTEXT . 'staged'], $this->vault);
        self::assertSame(42, $this->secrets[self::LIVE]->ownerUid);
        self::assertSame([self::LIVE, ''], [$this->columnOf(14, $changed), $this->columnOf(14, $cleared)], 'The version of the other workspace names no deleted secret');
        self::assertSame([['field' => $changed, 'draft' => self::OTHER, 'version' => '14']], $this->draftRecords(), 'What another workspace recorded stays');
        self::assertSame([], $this->log);
        self::assertCount(1, $this->flashMessages);
        self::assertStringContainsString('"' . $cleared . '"', $this->flashMessages[0]);
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function fieldOrders(): iterable
    {
        yield 'the first field is changed' => ['api_key', 'api_secret'];
        yield 'the first field is cleared' => ['api_secret', 'api_key'];
    }

    /**
     * Two changed fields, and two cleared ones, are all applied.
     */
    #[Test]
    #[DataProvider('kindsOfChanges')]
    public function aPublishAppliesTheSameKindOfChangeToEveryField(string $firstDraft, string $secondDraft): void
    {
        $this->useTable();
        $this->dataHandler = $this->dataHandlerIn(3);
        $this->addRecord(1, ['api_key' => self::LIVE, 'api_secret' => self::SECOND_LIVE]);
        $this->addVersion(11, 1, ['api_key' => $firstDraft, 'api_secret' => $secondDraft]);
        $this->addSecret(self::LIVE, 'live');
        $this->addSecret(self::SECOND_LIVE, 'second-live');
        foreach ([$firstDraft => 'staged', $secondDraft => 'second-staged'] as $draft => $value) {
            if ($draft !== '') {
                $this->addSecret($draft, $value);
            }
        }

        $this->addDraftRecord(1, 11, $firstDraft, self::LIVE);
        $this->addDraftRecord(1, 11, $secondDraft, self::SECOND_LIVE, 'api_secret');

        $this->publish(1, 11);

        self::assertSame($firstDraft === '' ? [] : [self::LIVE => self::PLAINTEXT . 'staged', self::SECOND_LIVE => self::PLAINTEXT . 'second-staged'], $this->vault);
        self::assertSame($firstDraft === '' ? ['', ''] : [self::LIVE, self::SECOND_LIVE], [$this->columnOf(1), $this->columnOf(1, 'api_secret')]);
        self::assertSame([], $this->draftRecords());
        self::assertSame([], $this->log);
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function kindsOfChanges(): iterable
    {
        yield 'changed' => [self::DRAFT, self::SECOND_DRAFT];
        yield 'cleared' => ['', ''];
    }

    /**
     * Versions of two records published by one command each, and a publish that
     * is nested in the other: what each workspace change recorded is applied.
     */
    #[Test]
    public function aPublishInsideAnotherOneKeepsTheChangeOfTheOuterOne(): void
    {
        $this->useStagedDraft();
        $this->addRecord(6, ['api_key' => self::SECOND_LIVE]);
        $this->addVersion(16, 6, ['api_key' => self::SECOND_DRAFT]);
        $this->addSecret(self::SECOND_LIVE, 'second-live');
        $this->addSecret(self::SECOND_DRAFT, 'second-staged');
        $this->addDraftRecord(6, 16, self::SECOND_DRAFT, self::SECOND_LIVE);

        $this->subject->processCmdmap_preProcess('version', self::TABLE, 1, ['action' => 'publish', 'swapWith' => 11], $this->dataHandler, false);
        $this->tables->rows[self::TABLE][1]['api_key'] = (string) $this->columnOf(11);
        unset($this->tables->rows[self::TABLE][11]);
        $this->publish(6, 16);

        self::assertSame(['staged', 'second-staged'], [$this->valueOf(self::LIVE), $this->valueOf(self::SECOND_LIVE)]);
        self::assertSame([], $this->draftRecords());
    }

    /**
     * The live record keeps its secret when the version holds something the
     * workspace did not record for it, or publishes a delete. What the version
     * held itself goes.
     *
     * @param array<string, string|null> $version
     * @param array{int, string}|null    $recorded version uid and live secret of the record
     */
    #[Test]
    #[DataProvider('versionsWithoutARecordedChange')]
    public function aPublishKeepsTheLiveSecretWhenNoChangeIsRecordedForTheVersion(array $version, ?array $recorded, ?string $reason): void
    {
        $this->useTable();
        $this->dataHandler = $this->dataHandlerIn(3);
        $this->addRecord(1, ['api_key' => self::LIVE]);
        $this->addVersion(11, 1, $version);
        $this->addSecret(self::LIVE, 'live');
        $this->addSecret(self::DRAFT, 'staged');
        $this->addSecret(self::SECOND_DRAFT, 'unrecorded');
        if ($recorded !== null) {
            $this->addDraftRecord(1, $recorded[0], self::DRAFT, $recorded[1]);
        }

        $this->publish(1, 11);

        self::assertSame(self::LIVE, $this->columnOf(1));
        self::assertSame('live', $this->valueOf(self::LIVE));
        self::assertSame($version['api_key'] === self::DRAFT ? null : 'staged', $this->valueOf(self::DRAFT));
        self::assertSame($version['api_key'] === self::SECOND_DRAFT ? null : 'unrecorded', $this->valueOf(self::SECOND_DRAFT));
        self::assertSame([], $this->draftRecords());
        self::assertCount($reason === null ? 0 : 1, $this->log);
        if ($reason !== null) {
            self::assertSame([1, 2, 1], [$this->log[0]['uid'], $this->log[0]['action'], $this->log[0]['error']]);
            self::assertStringContainsString('field "api_key"', $this->log[0]['message']);
            self::assertStringContainsString($reason, $this->log[0]['message']);
        }
    }

    /**
     * @return iterable<string, array{array<string, string|null>, array{int, string}|null, string|null}>
     */
    public static function versionsWithoutARecordedChange(): iterable
    {
        yield 'the field is empty' => [['api_key' => ''], null, null];
        yield 'it holds another secret' => [['api_key' => self::DRAFT], null, null];
        yield 'it holds the live secret' => [['api_key' => self::LIVE], null, null];
        yield 'the change is of another version' => [['api_key' => self::DRAFT], [12, self::LIVE], 'another version'];
        yield 'the change is of a secret the record held before' => [['api_key' => self::DRAFT], [11, self::OTHER], 'was replaced'];
        yield 'the change is another secret than it holds' => [['api_key' => self::SECOND_DRAFT], [11, self::LIVE], null];
        yield 'it publishes a delete' => [['api_key' => self::DRAFT, 't3ver_state' => '2'], [11, self::LIVE], null];
    }

    /**
     * A field the version left unchanged does not keep the change of the next
     * one from being applied.
     */
    #[Test]
    #[DataProvider('unchangedFields')]
    public function aPublishAppliesTheChangeAfterAnUnchangedField(string $unchanged): void
    {
        $this->useStagedDraft();
        foreach ([1, 11] as $uid) {
            $this->tables->rows[self::TABLE][$uid]['api_secret'] = $this->columnOf($uid);
            $this->tables->rows[self::TABLE][$uid]['api_key']    = $unchanged;
        }

        $this->tables->rows[self::DRAFTS] = [];
        $this->addDraftRecord(1, 11, self::DRAFT, self::LIVE, 'api_secret');
        $this->addSecret(self::OTHER, 'unchanged');

        $this->publish(1, 11);

        self::assertSame([$unchanged, self::LIVE], [$this->columnOf(1), $this->columnOf(1, 'api_secret')]);
        self::assertSame(['unchanged', 'staged'], [$this->valueOf(self::OTHER), $this->valueOf(self::LIVE)]);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function unchangedFields(): iterable
    {
        yield 'with the secret of the live record' => [self::OTHER];
        yield 'empty in both' => [''];
    }

    /**
     * The live secret cannot be changed while the version is published: it
     * stays as it is, and so does the staged copy, whose value is kept nowhere
     * else. The editor reads which change was not applied.
     */
    #[Test]
    #[DataProvider('vaultFailures')]
    public function aStagedChangeThatCannotBeAppliedStaysInTheVault(Throwable $failure): void
    {
        $this->useStagedDraft();
        $this->addRecord(2, ['api_key' => self::LIVE, 'l10n_parent' => '1']);
        $this->addVersion(12, 2, ['api_key' => self::DRAFT, 'l10n_parent' => '1']);
        $this->beforeVaultCall = static function (string $operation) use ($failure): void {
            if ($operation === 'rotate') {
                throw $failure;
            }
        };

        $this->publish(1, 11);

        self::assertSame(['live', 'staged'], [$this->valueOf(self::LIVE), $this->valueOf(self::DRAFT)]);
        self::assertSame([self::LIVE, self::LIVE], [$this->columnOf(1), $this->columnOf(12)], 'No row names the staged copy');
        self::assertCount(1, $this->log);
        self::assertSame([self::TABLE, 1, 2, 1], [$this->log[0]['table'], $this->log[0]['uid'], $this->log[0]['action'], $this->log[0]['error']]);
        self::assertStringContainsString('field "api_key"', $this->log[0]['message']);
        self::assertStringContainsString('The staged copy stays in the vault', $this->log[0]['message']);
    }

    /**
     * @return iterable<string, array{Throwable}>
     */
    public static function vaultFailures(): iterable
    {
        yield 'another write changed it' => [new ConcurrentModificationException('changed', 1799000050)];
        yield 'the vault fails' => [new RuntimeException('vault down', 1799000051)];
    }

    /**
     * The change is applied, but its staged copy cannot be deleted: the editor
     * reads that it is left.
     */
    #[Test]
    public function aStagedCopyThatCannotBeDeletedIsReported(): void
    {
        $this->useStagedDraft();
        $this->beforeVaultCall = static function (string $operation): void {
            if ($operation === 'delete') {
                throw new RuntimeException('vault down', 1799000052);
            }
        };

        $this->publish(1, 11);

        self::assertSame(['staged', 'staged'], [$this->valueOf(self::LIVE), $this->valueOf(self::DRAFT)]);
        $this->assertVaultErrorFor(1, 'api_key');
    }

    /**
     * Another write changed the live secret that the version clears: the live
     * record names the newer secret again, and the editor reads that the clear
     * was not applied.
     */
    #[Test]
    public function aPublishedClearKeepsASecretThatWasChangedMeanwhile(): void
    {
        $this->useStagedDraft(draft: '');
        $this->addRecord(6);
        $this->beforeVaultCall = static function (string $operation): void {
            if ($operation === 'delete') {
                throw new ConcurrentModificationException('changed', 1799000053);
            }
        };

        $this->publish(1, 11);

        self::assertSame([self::LIVE, ''], [$this->columnOf(1), $this->columnOf(6)]);
        self::assertSame('live', $this->valueOf(self::LIVE));
        self::assertSame([], $this->flashMessages);
        self::assertCount(1, $this->log);
        self::assertSame([self::TABLE, 1, 2, 1], [$this->log[0]['table'], $this->log[0]['uid'], $this->log[0]['action'], $this->log[0]['error']]);
        self::assertStringContainsString('field "api_key" was not applied', $this->log[0]['message']);
    }

    /**
     * The version of a record translated from the published one shares its
     * draft: it gets the live identifier, because the draft goes.
     */
    #[Test]
    public function aPublishedDraftIsReplacedInTheVersionOfARecordTranslatedFromTheRecord(): void
    {
        $this->useStagedDraft();
        $this->addRecord(2, ['l10n_source' => '1', 'l10n_parent' => '7']);
        $this->addVersion(12, 2, ['api_key' => self::DRAFT, 'l10n_source' => '1', 'l10n_parent' => '7']);

        $this->publish(1, 11);

        self::assertSame(self::LIVE, $this->columnOf(12));
        self::assertSame([self::LIVE => self::PLAINTEXT . 'staged'], $this->vault);
        self::assertSame([], $this->log);
    }

    /**
     * A version that moves the record is no delete: its change is applied.
     */
    #[Test]
    public function aPublishedMoveAppliesTheRecordedChange(): void
    {
        $this->useStagedDraft();
        $this->tables->rows[self::TABLE][11]['t3ver_state'] = '4';

        $this->publish(1, 11);

        self::assertSame([self::LIVE => self::PLAINTEXT . 'staged'], $this->vault);
    }

    /**
     * A translation that shares the secret is published after its default
     * record, which has applied the change already. The editor reads that a
     * change was dropped only when the translation's own one differs.
     */
    #[Test]
    #[DataProvider('changesOfATranslation')]
    public function aTranslationPublishedAfterItsParentReportsOnlyADifferentChange(string $held, string $value, bool $isReported): void
    {
        $this->useStagedDraft();
        $this->addRecord(2, ['api_key' => self::LIVE, 'l10n_parent' => '1']);
        $this->addVersion(12, 2, ['api_key' => $held, 'l10n_parent' => '1']);
        $this->addDraftRecord(2, 12, $held, self::LIVE);
        $this->addSecret($held, $value);

        $this->publish(1, 11);
        $this->publish(2, 12);

        self::assertSame([self::LIVE => self::PLAINTEXT . 'staged'], $this->vault);
        self::assertSame([self::LIVE, self::LIVE], [$this->columnOf(1), $this->columnOf(2)]);
        self::assertSame([], $this->draftRecords());
        self::assertCount($isReported ? 1 : 0, $this->log);
        if ($isReported) {
            self::assertSame(2, $this->log[0]['uid']);
            self::assertStringContainsString('field "api_key"', $this->log[0]['message']);
        }
    }

    /**
     * @return iterable<string, array{string, string, bool}>
     */
    public static function changesOfATranslation(): iterable
    {
        yield 'it holds the applied draft' => [self::DRAFT, 'staged', false];
        yield 'its own draft has the same value' => [self::OTHER, 'staged', false];
        yield 'its own draft has another value' => [self::OTHER, 'different', true];
    }

    /**
     * Another request rotated the live secret since the change was staged. In a
     * command map that applied nothing, the editor reads that it was dropped.
     */
    #[Test]
    public function aChangeStagedOverAnEarlierValueIsDroppedAndReported(): void
    {
        $this->useStagedDraft();
        $this->secrets[self::LIVE] = new Secret(identifier: self::LIVE, version: 2);

        $this->publish(1, 11);

        self::assertSame([self::LIVE => self::PLAINTEXT . 'live'], $this->vault);
        self::assertCount(1, $this->log);
        self::assertStringContainsString('field "api_key"', $this->log[0]['message']);
        self::assertStringContainsString('rotated', $this->log[0]['message']);
    }

    /**
     * The live secret was cleared after the change was staged: the draft is
     * dropped. A new secret, which the workspace did not stage over another
     * one, is published.
     */
    #[Test]
    #[DataProvider('stagedOverNothing')]
    public function aPublishOverAnEmptyLiveField(bool $isRecorded): void
    {
        $this->useTable();
        $this->dataHandler = $this->dataHandlerIn(3);
        $this->addRecord(1);
        $this->addRecord(6, ['api_key' => self::OTHER]);
        $this->addVersion(11, 1, ['api_key' => self::DRAFT, 'api_secret' => self::SECOND_DRAFT]);
        $this->addSecret(self::DRAFT, 'staged');
        $this->addSecret(self::SECOND_DRAFT, 'new');
        if ($isRecorded) {
            $this->addDraftRecord(1, 11, self::DRAFT, self::LIVE);
        }

        $this->publish(1, 11);

        self::assertSame([$isRecorded ? '' : self::DRAFT, self::SECOND_DRAFT], [$this->columnOf(1), $this->columnOf(1, 'api_secret')]);
        self::assertSame($isRecorded ? [self::SECOND_DRAFT] : [self::DRAFT, self::SECOND_DRAFT], array_keys($this->vault));
        self::assertSame(self::OTHER, $this->columnOf(6), 'Other records keep their secret');
        self::assertCount($isRecorded ? 1 : 0, $this->log);
        if ($isRecorded) {
            self::assertSame([self::TABLE, 1, 2, 1], [$this->log[0]['table'], $this->log[0]['uid'], $this->log[0]['action'], $this->log[0]['error']]);
            self::assertStringContainsString('field "api_key" was dropped', $this->log[0]['message']);
        }
    }

    /**
     * @return iterable<string, array{bool}>
     */
    public static function stagedOverNothing(): iterable
    {
        yield 'a change of a secret cleared since' => [true];
        yield 'a new secret' => [false];
    }

    /**
     * Core left the version in place: nothing is applied, the version holds its
     * change again, and the workspace still has it on record.
     */
    #[Test]
    public function aPublishCoreRefusedAppliesNothing(): void
    {
        $this->useStagedDraft();

        $this->command('version', 1, ['action' => 'publish', 'swapWith' => 11]);

        self::assertSame(self::DRAFT, $this->columnOf(11));
        self::assertSame(['live', 'staged'], [$this->valueOf(self::LIVE), $this->valueOf(self::DRAFT)]);
        self::assertSame([['field' => 'api_key', 'draft' => self::DRAFT, 'version' => '11']], $this->draftRecords());
        self::assertSame([], $this->log);
    }

    /**
     * The secret the version held was deleted while core refused the publish:
     * the version does not name it again.
     */
    #[Test]
    public function aRefusedPublishGivesTheVersionNoDeletedSecretBack(): void
    {
        $this->useStagedDraft();

        $this->command('version', 1, ['action' => 'publish', 'swapWith' => 11], function (): void {
            unset($this->secrets[self::DRAFT], $this->vault[self::DRAFT]);
        });

        self::assertSame(self::LIVE, $this->columnOf(11));
    }

    /**
     * A command that publishes nothing, or names no version of this record,
     * leaves the version and the vault as they are.
     *
     * @param array<string, mixed> $ctrl
     */
    #[Test]
    #[DataProvider('commandsThatPublishNoVersion')]
    public function aCommandThatPublishesNoVersionOfTheRecordChangesNothing(int|string $id, mixed $value, array $ctrl, bool $readsRows): void
    {
        $this->useStagedDraft();
        $this->addRecord(6, ['api_key' => self::OTHER]);
        $GLOBALS['TCA'] = [self::TABLE => ['ctrl' => $ctrl + ['versioningWS' => true, 'delete' => 'deleted']]];

        $this->subject->processCmdmap_preProcess('version', self::TABLE, $id, $value, $this->dataHandler, false);

        self::assertSame(self::DRAFT, $this->columnOf(11), 'The version is not prepared for a publish');
        self::assertSame($readsRows, $this->tables->reads !== []);

        $this->subject->processCmdmap_postProcess('version', self::TABLE, $id, $value, $this->dataHandler, false);

        self::assertSame(['live', 'staged'], [$this->valueOf(self::LIVE), $this->valueOf(self::DRAFT)]);
        self::assertCount(1, $this->draftRecords());
        self::assertSame([], $this->log);
    }

    /**
     * @return iterable<string, array{int|string, mixed, array<string, mixed>, bool}>
     */
    public static function commandsThatPublishNoVersion(): iterable
    {
        $publish = ['action' => 'publish', 'swapWith' => 11];

        yield 'no array' => [1, 'publish', [], false];
        yield 'another action' => [1, ['action' => 'setStage'] + $publish, [], false];
        yield 'no action' => [1, ['swapWith' => 11], [], false];
        yield 'no version' => [1, ['action' => 'publish'], [], false];
        yield 'a record that does not exist yet' => ['NEW1', $publish, [], false];
        yield 'a version in place of the live record' => [11, $publish, [], false];
        yield 'a table without workspaces' => [1, $publish, ['versioningWS' => false], false];
        yield 'a version of another record' => [6, $publish, [], true];
        yield 'a live record in place of the version' => [1, ['swapWith' => 6] + $publish, [], true];
        yield 'a version that does not exist' => [1, ['swapWith' => 99] + $publish, [], true];
    }

    /**
     * A publish that threw leaves the version with the live identifier. It gets
     * back what it held before a command that ends the version, and keeps the
     * prepared value under a command that another hook can run inside a publish.
     */
    #[Test]
    #[DataProvider('commandsAfterAPublishThatThrew')]
    public function aVersionWhosePublishThrewIsPutBackBeforeItEnds(string $command, int|string $id, mixed $value, bool $isPutBack): void
    {
        $this->useStagedDraft();
        $this->subject->processCmdmap_preProcess('version', self::TABLE, 1, ['action' => 'publish', 'swapWith' => 11], $this->dataHandler, false);
        self::assertSame(self::LIVE, $this->columnOf(11), 'The version is prepared for its publish');

        $this->subject->processCmdmap_preProcess($command, self::TABLE, $id, $value, $this->dataHandlerIn(3), false);

        self::assertSame($isPutBack ? self::DRAFT : self::LIVE, $this->columnOf(11));
    }

    /**
     * @return iterable<string, array{string, int|string, mixed, bool}>
     */
    public static function commandsAfterAPublishThatThrew(): iterable
    {
        yield 'discard of the version' => ['discard', 11, null, true];
        yield 'delete of the live record' => ['delete', 1, null, true];
        yield 'removal from the workspace' => ['version', 11, ['action' => 'clearWSID'], true];
        yield 'a version command without an action' => ['version', 11, 'flush', true];
        yield 'a publish that names it for another record' => ['version', 6, ['action' => 'publish', 'swapWith' => 11], true];
        yield 'a change of its stage' => ['version', 11, ['action' => 'setStage'], false];
        yield 'a change of its stage, as the version of another record' => ['version', 6, ['action' => 'setStage', 'swapWith' => 11], false];
        yield 'a new version' => ['version', 1, ['action' => 'new'], false];
        yield 'a command for another record' => ['discard', 6, null, false];
        yield 'a move' => ['move', 11, 1, false];
    }

    /**
     * The next command map of the same DataHandler puts the version back first.
     */
    #[Test]
    public function aVersionWhosePublishThrewIsPutBackByTheNextCommandMap(): void
    {
        $this->useStagedDraft();
        $this->subject->processCmdmap_preProcess('version', self::TABLE, 1, ['action' => 'publish', 'swapWith' => 11], $this->dataHandler, false);

        $this->subject->processCmdmap_beforeStart($this->dataHandler);

        self::assertSame(self::DRAFT, $this->columnOf(11));
    }

    /**
     * What the workspace recorded goes with every version one command discards.
     */
    #[Test]
    public function aCommandThatDiscardsTwoVersionsDropsWhatWasRecordedForBoth(): void
    {
        $this->useStagedDraft();
        $this->addRecord(6, ['api_key' => self::SECOND_LIVE]);
        $this->addVersion(16, 6, ['api_key' => self::SECOND_DRAFT]);
        $this->addSecret(self::SECOND_LIVE, 'second-live');
        $this->addSecret(self::SECOND_DRAFT, 'second-staged');
        $this->addDraftRecord(6, 16, self::SECOND_DRAFT, self::SECOND_LIVE);

        $this->command('version', 11, ['action' => 'clearWSID'], function (): void {
            foreach ([11, 16] as $uid) {
                $this->subject->processCmdmap_discardAction(self::TABLE, $uid, $this->tables->rows[self::TABLE][$uid]);
                unset($this->tables->rows[self::TABLE][$uid]);
            }
        });

        self::assertSame([], $this->draftRecords());
        self::assertSame([self::LIVE, self::SECOND_LIVE], array_keys($this->vault));
    }

    /**
     * A discard that core runs outside a command belongs to no DataHandler, also
     * not to one whose command has ended.
     */
    #[Test]
    public function aDiscardAfterTheCommandHasEndedIsNotCollected(): void
    {
        $this->useStagedDraft();
        $this->command('move', 6, 1);

        $this->subject->processCmdmap_discardAction(self::TABLE, 11, $this->tables->rows[self::TABLE][11]);
        unset($this->tables->rows[self::TABLE][11]);
        $this->command('move', 6, 1);

        self::assertSame('staged', $this->valueOf(self::DRAFT));
        self::assertCount(1, $this->draftRecords());
    }

    /**
     * The secrets of a record core deletes go with it: of each field, and also
     * of a hidden record. A secret that another record holds stays, and its
     * delete gate does not stop the command.
     *
     * @param array<string, string|null> $record
     * @param list<string>               $expectedSecrets
     * @param array<string, mixed>       $ctrl
     */
    #[Test]
    #[DataProvider('deletedRecords')]
    public function aDeletedRecordTakesItsOwnSecretsWithIt(array $record, array $ctrl, array $expectedSecrets): void
    {
        $this->useTable(ctrl: $ctrl);
        $this->addRecord(1, ['api_key' => self::OTHER]);
        $this->addRecord(5, $record);
        $this->addSecret(self::LIVE, 'live');
        $this->addSecret(self::SECOND_LIVE, 'second-live');
        $this->addSecret(self::OTHER, 'other');
        $this->beforeVaultCall = static function (string $operation, string $identifier): void {
            if ($identifier === self::OTHER) {
                throw AccessDeniedException::forIdentifier($identifier, 'refused');
            }
        };

        $isSoftDelete = ($ctrl['delete'] ?? 'deleted') !== '';
        if ($isSoftDelete) {
            $this->delete(5);
        } else {
            $this->command('delete', 5, null, function (): void {
                unset($this->tables->rows[self::TABLE][5]);
            });
        }

        self::assertSame($expectedSecrets, array_keys($this->vault));
        self::assertSame($isSoftDelete ? '1' : null, $this->tables->rows[self::TABLE][5]['deleted'] ?? null, 'The command was not cancelled');
        self::assertSame([], $this->log);
    }

    /**
     * @return iterable<string, array{array<string, string|null>, array<string, mixed>, list<string>}>
     */
    public static function deletedRecords(): iterable
    {
        yield 'two secrets' => [['api_key' => self::LIVE, 'api_secret' => self::SECOND_LIVE], [], [self::OTHER]];
        yield 'the first field is empty' => [['api_secret' => self::SECOND_LIVE], [], [self::LIVE, self::OTHER]];
        yield 'the first field is null' => [['api_key' => null, 'api_secret' => self::SECOND_LIVE], [], [self::LIVE, self::OTHER]];
        yield 'a hidden record' => [['api_key' => self::LIVE, 'hidden' => '1'], [], [self::SECOND_LIVE, self::OTHER]];
        yield 'a secret of another record beside its own' => [['api_key' => self::OTHER, 'api_secret' => self::SECOND_LIVE], [], [self::LIVE, self::OTHER]];
        yield 'a table core deletes rows of' => [['api_key' => self::LIVE], ['delete' => ''], [self::SECOND_LIVE, self::OTHER]];
    }

    /**
     * A record in the recycler keeps its secrets when it is deleted again: it
     * can come back.
     */
    #[Test]
    public function aRecordThatIsDeletedAlreadyKeepsItsSecrets(): void
    {
        $this->useTable();
        $this->addRecord(5, ['api_key' => self::LIVE, 'deleted' => '1']);
        $this->addSecret(self::LIVE, 'live');

        $this->delete(5);

        self::assertSame('live', $this->valueOf(self::LIVE));
        self::assertSame([], $this->vaultCalls);
    }

    /**
     * Only a delete asks whether the secrets of a record may be deleted.
     */
    #[Test]
    public function aCommandThatDeletesNothingAsksForNoRightToDelete(): void
    {
        $this->useTable();
        $this->addRecord(5, ['api_key' => self::LIVE]);
        $this->addSecret(self::LIVE, 'live');

        $this->command('move', 5, 1);

        self::assertSame([], $this->vaultCalls);
    }

    /**
     * Two deletes of one DataHandler are refused before core runs either: both
     * are cancelled, and each error names the record, the field and the
     * reference of its cause.
     */
    #[Test]
    public function everyRefusedDeleteIsCancelled(): void
    {
        $this->useTable();
        $this->addRecord(5, ['api_key' => self::LIVE, 'api_secret' => self::SECOND_LIVE]);
        $this->addRecord(6, ['api_secret' => self::OTHER]);
        $this->addSecret(self::LIVE, 'live');
        $this->addSecret(self::OTHER, 'other');
        $this->beforeVaultCall = static function (string $operation, string $identifier): never {
            throw AccessDeniedException::forIdentifier($identifier, 'refused');
        };

        foreach ([5, 6] as $uid) {
            $this->subject->processCmdmap_preProcess('delete', self::TABLE, $uid, null, $this->dataHandler, false);
        }

        foreach ([5 => 'api_key', 6 => 'api_secret'] as $uid => $field) {
            $isCancelled = false;
            $this->subject->processCmdmap('delete', self::TABLE, $uid, null, $isCancelled, $this->dataHandler, false);
            self::assertTrue($isCancelled);

            $entry      = $this->log[$uid - 5];
            $diagnostic = $this->diagnostics[$uid - 5];
            self::assertSame([self::TABLE, $uid, 3], [$entry['table'], $entry['uid'], $entry['action']]);
            self::assertStringContainsString('field "' . $field . '": ', $entry['message']);
            self::assertSame([self::TABLE, $field, $uid], [$diagnostic['table'] ?? null, $diagnostic['field'] ?? null, $diagnostic['uid'] ?? null]);
            self::assertIsString($diagnostic['reference'] ?? null);
            self::assertStringContainsString($diagnostic['reference'] . '. The record was preserved. No secret of this record was deleted.', $entry['message']);
        }

        self::assertSame(['live', 'other'], [$this->valueOf(self::LIVE), $this->valueOf(self::OTHER)]);
        self::assertSame(['assertDeletable ' . self::LIVE, 'assertDeletable ' . self::OTHER], $this->vaultCalls, 'The first refusal decides about a record');
    }

    /**
     * In a workspace core discards the version of a live record that is marked
     * as deleted already. Its secret goes with it, so its delete gate decides.
     */
    #[Test]
    #[DataProvider('deleteGates')]
    public function theSecretOfADiscardedDeletePlaceholderDecidesAboutTheDelete(bool $isRefused): void
    {
        $this->useTable();
        $this->dataHandler = $this->dataHandlerIn(3);
        $this->addRecord(1, ['api_key' => self::LIVE]);
        $this->addVersion(11, 1, ['api_key' => self::DRAFT, 't3ver_state' => '2']);

        self::assertSame($isRefused, $this->isDeleteCancelled(1, $isRefused, self::TABLE));
        self::assertSame(['assertDeletable ' . self::DRAFT], $this->vaultCalls);
    }

    /**
     * A record without vault fields whose inline children have some: core
     * discards the children with its workspace version and asks nobody, so the
     * hook asks for the secret of the child.
     *
     * @param array<string, mixed> $ctrl
     */
    #[Test]
    #[DataProvider('parentsOfInlineChildren')]
    public function theSecretOfADiscardedInlineChildDecidesAboutTheDelete(int $workspace, array $ctrl, string $type, bool $isRefused, bool $isCancelled): void
    {
        $this->useTable();
        $this->mockTcaSchemaForTable('tx_parent', ['children' => ['type' => 'inline']]);
        $GLOBALS['TCA']['tx_parent'] = [
            'ctrl'    => $ctrl + ['versioningWS' => true, 'delete' => 'deleted'],
            'columns' => ['children' => ['config' => ['type' => $type, 'foreign_table' => self::TABLE, 'foreign_field' => 'title']]],
        ];
        $this->dataHandler                   = $this->dataHandlerIn($workspace);
        $this->tables->rows['tx_parent'][20] = ['uid' => '20', 'deleted' => '0', 't3ver_oid' => '0', 't3ver_wsid' => '3', 't3ver_state' => '1'];
        $this->addVersion(21, 0, ['api_key' => self::DRAFT, 'title' => '20']);

        self::assertSame($isCancelled, $this->isDeleteCancelled(20, $isRefused, 'tx_parent'));
        if ($workspace === 0 || $ctrl !== [] || $type !== 'inline') {
            self::assertSame([], $this->tables->reads, 'Nothing is looked up for a table that reaches no secret');
        }
    }

    /**
     * @return iterable<string, array{int, array<string, mixed>, string, bool, bool}>
     */
    public static function parentsOfInlineChildren(): iterable
    {
        yield 'the secret may not be deleted' => [3, [], 'inline', true, true];
        yield 'the secret may be deleted' => [3, [], 'inline', false, false];
        yield 'in the live workspace' => [0, [], 'inline', true, false];
        yield 'a table without workspaces' => [3, ['versioningWS' => false], 'inline', true, false];
        yield 'a table without inline children' => [3, [], 'input', true, false];
    }

    /**
     * @return iterable<string, array{bool}>
     */
    public static function deleteGates(): iterable
    {
        yield 'it may not be deleted' => [true];
        yield 'it may be deleted' => [false];
    }

    /**
     * Each record a copy duplicated gets secrets of its own with the values of
     * the source, linked to the new record. The source is unchanged.
     *
     * @param array<string, string|null> $source
     */
    #[Test]
    #[DataProvider('copiedRecords')]
    public function everyDuplicatedRecordGetsItsOwnSecrets(array $source): void
    {
        $this->useTable();
        $this->mockTcaSchemaForTable('tx_plain', ['title' => ['type' => 'input']]);
        $this->addRecord(1, $source + ['api_secret' => self::SECOND_LIVE]);
        $this->addRecord(2, ['api_key' => self::OTHER]);
        $this->addRecord(5, $source + ['api_secret' => self::SECOND_LIVE]);
        $this->addRecord(6, ['api_key' => self::OTHER]);
        $this->addSecret(self::LIVE, 'live');
        $this->addSecret(self::SECOND_LIVE, 'second-live');
        $this->addSecret(self::OTHER, 'other');

        $this->command('copy', 1, 99, $this->duplicated(['tx_plain' => [1 => 7], self::TABLE => [1 => 5, 2 => 6]]));

        self::assertSame([$source['api_key'] ?? '', self::SECOND_LIVE, self::OTHER], [$this->columnOf(1) ?? '', $this->columnOf(1, 'api_secret'), $this->columnOf(2)]);
        $copied = [(string) $this->columnOf(5), (string) $this->columnOf(5, 'api_secret'), (string) $this->columnOf(6)];
        self::assertSame([$source['api_key'] === self::LIVE ? 'live' : null, 'second-live', 'other'], array_map($this->valueOf(...), $copied));
        self::assertNotContains(self::SECOND_LIVE, $copied);
        self::assertNotContains(self::OTHER, $copied);
        self::assertNotContains(self::LIVE, $copied);
        self::assertSame(
            ['table' => self::TABLE, 'field' => 'api_secret', 'uid' => 5, 'copied_from' => self::SECOND_LIVE],
            array_intersect_key($this->secrets[$copied[1]]->metadata, ['table' => 1, 'field' => 1, 'uid' => 1, 'copied_from' => 1]),
        );
        self::assertSame([], $this->log);
    }

    /**
     * @return iterable<string, array{array<string, string|null>}>
     */
    public static function copiedRecords(): iterable
    {
        yield 'two secrets' => [['api_key' => self::LIVE]];
        yield 'the first field is empty' => [['api_key' => '']];
        yield 'the first field is null' => [['api_key' => null]];
    }

    /**
     * Entries of core's map that name no pair of records copy nothing, and the
     * pairs beside them are copied.
     */
    #[Test]
    public function anEntryThatNamesNoCopyIsSkipped(): void
    {
        $this->useTable();
        $this->addRecord(1, ['api_key' => self::LIVE]);
        $this->addRecord(5, ['api_key' => self::LIVE]);
        $this->addRecord(6, ['api_key' => self::OTHER]);
        $this->addSecret(self::LIVE, 'live');
        $this->addSecret(self::OTHER, 'other');

        $this->command('copy', 1, 99, $this->duplicated([7 => [1 => 6], 'tx_none' => 'none', self::TABLE => ['NEW1' => 6, 0 => 6, 6 => 'NEW2', 1 => 5]]));

        self::assertSame([self::LIVE, self::OTHER], [$this->columnOf(1), $this->columnOf(6)]);
        self::assertNotSame(self::LIVE, $this->columnOf(5));
        self::assertSame('live', $this->valueOf((string) $this->columnOf(5)));
        self::assertCount(3, $this->vault);
    }

    /**
     * Core keeps its map after the copy: a later command of the same
     * DataHandler does not clone the secrets again.
     */
    #[Test]
    public function aLaterCommandDoesNotCopySecretsAgain(): void
    {
        $this->useTable();
        $this->addRecord(1, ['api_key' => self::LIVE]);
        $this->addRecord(5, ['api_key' => self::LIVE]);
        $this->addSecret(self::LIVE, 'live');
        $this->command('copy', 1, 99, $this->duplicated([self::TABLE => [1 => 5]]));
        $copied = $this->columnOf(5);

        $this->command('move', 5, 1);

        self::assertSame($copied, $this->columnOf(5));
        self::assertCount(2, $this->vault);
    }

    /**
     * A translation shares the secret of a field that cannot be translated. Any
     * other field, and the field of a plain copy, gets a secret of its own.
     */
    #[Test]
    #[DataProvider('duplicatesOfASharedField')]
    public function onlyATranslationKeepsTheSecretOfASharedField(string $parent, bool $isShared): void
    {
        $this->useTable(['api_key' => self::SHARED_FIELD, 'api_secret' => self::VAULT_FIELD]);
        $fields = ['api_key' => self::LIVE, 'api_secret' => self::SECOND_LIVE];
        $this->addRecord(1, $fields);
        $this->addRecord(5, $fields + ['l10n_parent' => $parent]);
        $this->addSecret(self::LIVE, 'live');
        $this->addSecret(self::SECOND_LIVE, 'second-live');

        $this->command('localize', 1, 2, $this->duplicated([self::TABLE => [1 => 5]]));

        self::assertSame($isShared, $this->columnOf(5) === self::LIVE);
        self::assertSame(['live', 'second-live'], [$this->valueOf((string) $this->columnOf(5)), $this->valueOf((string) $this->columnOf(5, 'api_secret'))]);
        self::assertNotSame(self::SECOND_LIVE, $this->columnOf(5, 'api_secret'));
    }

    /**
     * @return iterable<string, array{string, bool}>
     */
    public static function duplicatesOfASharedField(): iterable
    {
        yield 'a translation' => ['1', true];
        yield 'a copy' => ['0', false];
    }

    /**
     * A copy whose secrets cannot be cloned, or whose row cannot be written,
     * names no secret of the source, unless its fields cannot be emptied either.
     * The error names the record, the field, the reference of the cause, and
     * whether the fields could be emptied.
     */
    #[Test]
    #[DataProvider('copiesThatFail')]
    public function aCopyThatFailsSharesNoSecretWithItsSource(string $missingSecret, int $failingUpdates, string $field, string $identifier, bool $isEmptied): void
    {
        $this->useTable();
        $fields = ['api_key' => self::LIVE, 'api_secret' => self::SECOND_LIVE];
        $this->addRecord(1, $fields);
        $this->addRecord(5, $fields);
        $this->addSecret(self::LIVE, 'live');
        $this->addSecret(self::SECOND_LIVE, 'second-live');
        unset($this->vault[$missingSecret], $this->secrets[$missingSecret]);
        $sourceSecrets              = $this->vault;
        $this->tables->beforeUpdate = static function () use (&$failingUpdates): void {
            if ($failingUpdates-- > 0) {
                throw new RuntimeException('database down', 1799000030);
            }
        };

        $this->command('copy', 1, 99, $this->duplicated([self::TABLE => [1 => 5]]));

        self::assertSame($sourceSecrets, $this->vault, 'No clone is left behind');
        self::assertSame($isEmptied ? ['', ''] : array_values($fields), [$this->columnOf(5), $this->columnOf(5, 'api_secret')]);
        $this->assertVaultErrorFor(5, $field);
        self::assertSame(2, $this->log[0]['error']);
        self::assertSame($isEmptied, !str_contains($this->log[0]['message'], 'needs manual review'));
        self::assertSame([$field, $identifier], [$this->diagnostics[0]['field'] ?? null, $this->diagnostics[0]['identifier'] ?? null]);
        self::assertSame($missingSecret === '' ? RuntimeException::class : SecretNotFoundException::class, $this->diagnostics[0]['exceptionClass'] ?? null);
    }

    /**
     * @return iterable<string, array{string, int, string, string, bool}>
     */
    public static function copiesThatFail(): iterable
    {
        yield 'the secret of the first field is missing' => [self::LIVE, 0, 'api_key', self::LIVE, true];
        yield 'the secret of the second field is missing' => [self::SECOND_LIVE, 0, 'api_secret', self::SECOND_LIVE, true];
        yield 'the new identifiers cannot be written' => ['', 1, 'api_key', self::LIVE, true];
        yield 'the fields cannot be emptied either' => ['', 2, 'api_key', self::LIVE, false];
    }

    /**
     * A clone that cannot be deleted again stays in the vault. An administrator
     * finds it in the log.
     */
    #[Test]
    public function aCloneThatCannotBeDeletedAgainIsLogged(): void
    {
        $this->useTable();
        $fields = ['api_key' => self::LIVE, 'api_secret' => self::SECOND_LIVE];
        $this->addRecord(1, $fields);
        $this->addRecord(5, $fields);
        $this->addSecret(self::LIVE, 'live');
        $this->beforeVaultCall = static function (string $operation): void {
            if ($operation === 'delete') {
                throw new RuntimeException('vault down', 1799000031);
            }
        };

        $this->command('copy', 1, 99, $this->duplicated([self::TABLE => [1 => 5]]));

        self::assertSame(['', ''], [$this->columnOf(5), $this->columnOf(5, 'api_secret')]);
        self::assertCount(2, $this->vault);
        $clone = array_keys($this->vault)[1];
        self::assertSame(
            [self::TABLE, 'api_key', 5, $clone],
            [$this->diagnostics[0]['table'] ?? null, $this->diagnostics[0]['field'] ?? null, $this->diagnostics[0]['uid'] ?? null, $this->diagnostics[0]['identifier'] ?? null],
        );
    }

    /**
     * Another extension runs a copy inside a copy of the same DataHandler. The
     * values core copies are no typed secrets until the outer one ends.
     */
    #[Test]
    public function aCopyInsideACopyDoesNotEndTheOuterOne(): void
    {
        $this->useTable();
        $this->subject->processCmdmap_preProcess('copy', self::TABLE, 1, 99, $this->dataHandler, false);
        $this->subject->processCmdmap_preProcess('copy', self::TABLE, 2, 99, $this->dataHandler, false);

        $this->subject->processCmdmap_postProcess('copy', self::TABLE, 2, 99, $this->dataHandler, false);
        self::assertSame(['api_key' => '', 'api_secret' => ''], $this->fieldsCoreCopies(['api_key' => self::LIVE, 'api_secret' => self::SECOND_LIVE]));

        $this->subject->processCmdmap_postProcess('copy', self::TABLE, 1, 99, $this->dataHandler, false);
        self::assertMatchesRegularExpression(self::UUID_PATTERN, $this->fieldsCoreCopies(['api_key' => self::PLAINTEXT . 'typed'])['api_key'] ?? '');
    }

    /**
     * A copy whose clone step throws is over as well: a value written later is
     * a typed secret again.
     */
    #[Test]
    public function aCopyWhoseCloneStepThrowsIsOver(): void
    {
        $this->useTable();
        $this->addRecord(1, ['api_key' => self::LIVE]);
        $this->subject->processCmdmap_preProcess('copy', self::TABLE, 1, 99, $this->dataHandler, false);
        ($this->duplicated([self::TABLE => [1 => 5]]))();
        $this->tables->beforeRead = static function (): never {
            throw new RuntimeException('database down', 1799000032);
        };

        try {
            $this->subject->processCmdmap_postProcess('copy', self::TABLE, 1, 99, $this->dataHandler, false);
            self::fail('The failed lookup reaches core');
        } catch (RuntimeException $e) {
            self::assertSame(1799000032, $e->getCode());
        }

        self::assertMatchesRegularExpression(self::UUID_PATTERN, $this->fieldsCoreCopies(['api_key' => self::PLAINTEXT . 'typed'])['api_key'] ?? '');
    }

    /**
     * What core does in a copy: its map then names each source and its copy.
     *
     * @param array<array-key, mixed> $map
     *
     * @return Closure(): void
     */
    private function duplicated(array $map): Closure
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
    private function fieldsCoreCopies(array $fields): array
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
    private function isDeleteCancelled(int $uid, bool $isRefused, string $table): bool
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
    private function useStagedDraft(?array $fields = ['api_key' => self::VAULT_FIELD, 'api_secret' => self::VAULT_FIELD], string $draft = self::DRAFT): void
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
    private function useTable(array $fields = ['api_key' => self::VAULT_FIELD, 'api_secret' => self::VAULT_FIELD], array $ctrl = []): void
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
    private function addRecord(int $uid, array $columns = []): void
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
    private function addVersion(int $uid, int $liveUid, array $columns = [], int $workspace = 3): void
    {
        $this->addRecord($uid, $columns + ['t3ver_oid' => (string) $liveUid, 't3ver_wsid' => (string) $workspace]);
    }

    /**
     * What a workspace recorded for a field: $draft over $live, '' for a clear.
     */
    private function addDraftRecord(int $liveUid, int $versionUid, string $draft, string $live, string $field = 'api_key', int $workspace = 3): void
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
    private function addSecret(string $identifier, string $value, int $ownerUid = 1, array $metadata = []): void
    {
        $this->vault[$identifier]   = self::PLAINTEXT . $value;
        $this->secrets[$identifier] = new Secret(identifier: $identifier, ownerUid: $ownerUid, metadata: $metadata);
    }

    private function valueOf(string $identifier): ?string
    {
        return isset($this->vault[$identifier]) ? substr($this->vault[$identifier], strlen(self::PLAINTEXT)) : null;
    }

    private function columnOf(int $uid, string $column = 'api_key'): ?string
    {
        self::assertArrayHasKey($uid, $this->tables->rows[self::TABLE]);

        return $this->tables->rows[self::TABLE][$uid][$column] ?? null;
    }

    /**
     * @return list<array{field: string|null, draft: string|null, version: string|null}>
     */
    private function draftRecords(): array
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
    private static function typed(string $value, string $identifier = ''): array
    {
        return ['value' => self::PLAINTEXT . $value, '_vault_identifier' => $identifier, '_vault_checksum' => $identifier === '' ? '' : 'checksum'];
    }

    /**
     * What the form submits after its clear control was used.
     *
     * @return array{value: string, _vault_identifier: string, _vault_checksum: string}
     */
    private static function cleared(string $identifier): array
    {
        return ['value' => '', '_vault_identifier' => $identifier, '_vault_checksum' => ''];
    }

    /**
     * Save records in one data map run, as core does.
     *
     * @param array<int|string, array<string, mixed>> $records
     */
    private function save(array $records): void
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
    private function saveRecord(int|string $id, array $fields): void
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

    private function versionFor(int $liveUid, int $workspace): int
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

    private function nextUid(): int
    {
        return max([0, ...array_keys($this->tables->rows[self::TABLE] ?? [])]) + 1;
    }

    /**
     * Run one command: the hook before it, what core does, the hook after it.
     *
     * @param (Closure(): void)|null $core
     */
    private function command(string $command, int|string $id, mixed $value = null, ?Closure $core = null, string $table = self::TABLE): void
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
    private function publish(int $liveUid, int $versionUid): void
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
    private function delete(int $uid): void
    {
        $this->command('delete', $uid, null, function () use ($uid): void {
            $this->tables->rows[self::TABLE][$uid]['deleted'] = '1';
        });
    }

    /**
     * One error for this record, which names the field and the reference under
     * which the cause was logged.
     */
    private function assertVaultErrorFor(int $uid, string $field): void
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

    private function dataHandlerIn(int $workspace, bool $isAdmin = true): DataHandler&Stub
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

    private function createSubject(): DataHandlerHook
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
    private function createVaultService(): VaultServiceInterface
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

    private function createSecretRepository(): SecretRepositoryInterface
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

    private function createFailureLogger(): LoggerInterface
    {
        $logger = self::createStub(LoggerInterface::class);
        $logger->method('error')->willReturnCallback(function (string|Stringable $message, array $context = []): void {
            /** @var array<string, mixed> $context */
            $this->diagnostics[] = $context;
        });

        return $logger;
    }

    private function createFlashMessageService(): FlashMessageService
    {
        $queue = self::createStub(FlashMessageQueue::class);
        $queue->method('addMessage')->willReturnCallback(function (FlashMessage $message): void {
            $this->flashMessages[] = $message->getMessage();
        });
        $service = self::createStub(FlashMessageService::class);
        $service->method('getMessageQueueByIdentifier')->willReturn($queue);

        return $service;
    }

    private function createConnectionPool(): ConnectionPool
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
    private function createQueryBuilder(Result $result): QueryBuilder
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

    private function createExpressionBuilder(): ExpressionBuilder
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
    private function createResult(): Result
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

/**
 * One query on {@see RecordTables}.
 */
final class RecordQuery
{
    public const COUNT = 'COUNT(*)';

    public string $table = '';

    /** @var list<string> */
    public array $columns = [];

    /** @var list<string> names of conditions that all have to hold */
    public array $conditions = [];

    /** @var list<string> a row with one of these columns set is left out, as by the default restrictions */
    public array $leavesOut = ['deleted', 'hidden'];

    public bool $newestFirst = false;
}

/**
 * The tables the hook reads and writes. Every value is a string, as some
 * database drivers return it. A query for a column that does not exist throws.
 */
final class RecordTables
{
    /** @var array<string, array<int, array<string, string|null>>> table => uid => row */
    public array $rows = [];

    /** @var list<string> the table of every query */
    public array $reads = [];

    /** The query that is being built. */
    public RecordQuery $query;

    /** @var list<array<string, string|null>> what the last query found */
    public array $found = [];

    /** @var (Closure(string, list<string>): void)|null called with table and columns; may throw */
    public ?Closure $beforeRead = null;

    /** @var (Closure(string, array<string, mixed>, array<string, mixed>): void)|null called with table, values and criteria; may throw */
    public ?Closure $beforeUpdate = null;

    /** @var array<string, list<string>> */
    private array $parameters = [];

    /** @var array<string, Closure(array<string, string|null>): bool> */
    private array $conditions = [];

    public function __construct()
    {
        $this->query = new RecordQuery();
    }

    public function parameter(mixed $value): string
    {
        $name                    = ':' . count($this->parameters);
        $this->parameters[$name] = array_map(self::asText(...), is_array($value) ? array_values($value) : [$value]);

        return $name;
    }

    /**
     * @param Closure(string, list<string>): bool $holds gets the stored value and the parameter's values
     */
    public function condition(string $column, string $parameter, Closure $holds): string
    {
        $name                    = '#' . count($this->conditions);
        $values                  = $this->parameters[$parameter];
        $this->conditions[$name] = static function (array $row) use ($column, $holds, $values): bool {
            /** @var array<string, string|null> $row */
            $stored = self::read($row, $column);

            return $stored !== null && $holds($stored, $values);
        };

        return $name;
    }

    /**
     * @param list<string> $names
     */
    public function anyOf(array $names): string
    {
        $name                    = '#' . count($this->conditions);
        $this->conditions[$name] = function (array $row) use ($names): bool {
            /** @var array<string, string|null> $row */
            return array_filter($names, fn (string $single): bool => $this->conditions[$single]($row)) !== [];
        };

        return $name;
    }

    public function run(): void
    {
        $query = $this->query;
        if ($query->table === '' || $query->columns === []) {
            throw new RuntimeException('A query without a table or a column', 1799000001);
        }

        $this->reads[] = $query->table;
        if ($this->beforeRead instanceof Closure) {
            ($this->beforeRead)($query->table, $query->columns);
        }

        $rows = $this->rows[$query->table] ?? [];
        ksort($rows);
        $rows = array_values(array_filter($rows, fn (array $row): bool => array_filter($query->leavesOut, static fn (string $column): bool => ($row[$column] ?? '0') !== '0') === []
            && array_filter($query->conditions, fn (string $name): bool => !$this->conditions[$name]($row)) === []));
        if ($query->columns === [RecordQuery::COUNT]) {
            $this->found = [[RecordQuery::COUNT => (string) count($rows)]];

            return;
        }

        $this->found = self::project($query->newestFirst ? array_reverse($rows) : $rows, $query->columns);
    }

    /**
     * @param list<string>         $columns
     * @param array<string, mixed> $criteria
     *
     * @return list<array<string, string|null>>
     */
    public function find(string $table, array $columns, array $criteria): array
    {
        $this->reads[] = $table;
        if ($this->beforeRead instanceof Closure) {
            ($this->beforeRead)($table, $columns);
        }

        return $this->found = self::project(array_values($this->matching($table, $criteria)), $columns);
    }

    /**
     * @param array<string, mixed> $values
     * @param array<string, mixed> $criteria
     */
    public function update(string $table, array $values, array $criteria = []): int
    {
        if ($this->beforeUpdate instanceof Closure) {
            ($this->beforeUpdate)($table, $values, $criteria);
        }

        $matching = $this->matching($table, $criteria);
        foreach ($matching as $uid => $row) {
            $this->rows[$table][$uid] = array_merge($row, array_map(self::asText(...), $values));
        }

        return count($matching);
    }

    /**
     * @param array<string, mixed> $values
     */
    public function insert(string $table, array $values): int
    {
        $uid                      = count($this->rows[$table] ?? []) === 0 ? 1 : max(array_keys($this->rows[$table])) + 1;
        $this->rows[$table][$uid] = ['uid' => (string) $uid] + array_map(self::asText(...), $values);

        return 1;
    }

    /**
     * @param array<string, mixed> $criteria
     */
    public function delete(string $table, array $criteria = []): int
    {
        $matching = $this->matching($table, $criteria);
        foreach (array_keys($matching) as $uid) {
            unset($this->rows[$table][$uid]);
        }

        return count($matching);
    }

    /**
     * @param array<string, mixed> $criteria
     *
     * @return array<int, array<string, string|null>>
     */
    private function matching(string $table, array $criteria): array
    {
        return array_filter($this->rows[$table] ?? [], static function (array $row) use ($criteria): bool {
            foreach ($criteria as $column => $value) {
                if (self::read($row, $column) !== self::asText($value)) {
                    return false;
                }
            }

            return true;
        });
    }

    /**
     * @param list<array<string, string|null>> $rows
     * @param list<string>                     $columns
     *
     * @return list<array<string, string|null>>
     */
    private static function project(array $rows, array $columns): array
    {
        if ($columns === []) {
            throw new RuntimeException('A query without a column', 1799000002);
        }

        return $columns === ['*'] ? $rows : array_map(static function (array $row) use ($columns): array {
            $projected = [];
            foreach ($columns as $column) {
                $projected[$column] = self::read($row, $column);
            }

            return $projected;
        }, $rows);
    }

    /**
     * @param array<string, string|null> $row
     */
    private static function read(array $row, string $column): ?string
    {
        if (!array_key_exists($column, $row)) {
            throw new RuntimeException('Unknown column ' . $column, 1799000003);
        }

        return $row[$column];
    }

    private static function asText(mixed $value): string
    {
        return is_scalar($value) ? (string) $value : '';
    }
}
