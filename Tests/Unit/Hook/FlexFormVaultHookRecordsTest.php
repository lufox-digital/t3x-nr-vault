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
use Netresearch\NrVault\Exception\VaultException;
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
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\RunInSeparateProcess;
use PHPUnit\Framework\Attributes\Test;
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
use TYPO3\CMS\Core\Package\PackageManager;
use TYPO3\CMS\Core\Schema\TcaSchema;
use TYPO3\CMS\Core\Schema\TcaSchemaFactory;
use TYPO3\CMS\Core\Type\ContextualFeedbackSeverity;
use TYPO3\CMS\Core\Utility\ExtensionManagementUtility;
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
#[CoversClass(FlexFormVaultHook::class)]
final class FlexFormVaultHookRecordsTest extends TestCase
{
    private const TABLE = 'tx_flex_records_probe';

    private const FIRST = '01937b6e-4b6c-7abc-8def-0123456789ab';

    private const SECOND = '01234567-89ab-7cde-8f01-23456789abcd';

    private const THIRD = '01234567-89ab-7cde-8f01-23456789abce';

    private const FOURTH = '01234567-89ab-7cde-8f01-23456789abcf';

    private const NEW_VALUE = 'synthetic-secret-new';

    private const BROKEN_XML = '<T3FlexForms><data><sheet';

    protected TcaSchemaFactory&Stub $tcaSchemaFactory;

    private ConnectionPool&Stub $connectionPool;

    private BackendUserAuthentication&Stub $backendUser;

    private DataHandler $dataHandler;

    private RecordDeleteCleanup $recordDeleteCleanup;

    private PreparedVersionRows $preparedVersionRows;

    private FlexFormVaultHook $subject;

    private bool $editorIsAdmin = true;

    /** @var array<int, array<string, mixed>> uid => row */
    private array $rows = [];

    /** @var array<string, string> identifier => value */
    private array $secrets = [];

    /** @var array<string, array<string, mixed>> identifier => record link */
    private array $links = [];

    /** @var list<string> identifiers of secrets that exist, but give no value */
    private array $withoutValue = [];

    /** @var (Closure(string, string): void)|null gets the operation and the identifier, and throws to let it fail */
    private ?Closure $vaultFailure = null;

    /** @var list<string> */
    private array $unreadableColumns = [];

    /** @var list<string> */
    private array $unwritableColumns = [];

    /** @var list<string> FlexForm columns without a data structure */
    private array $withoutStructure = [];

    /** @var array<string, mixed> what makes the element "endpoints" a section */
    private array $sectionFlag = ['section' => '1'];

    /** @var list<array{string, int, int, int, string}> table, uid, action, error, message */
    private array $editorLog = [];

    /** @var list<array<string, mixed>> */
    private array $serverLog = [];

    /** @var list<FlashMessage> */
    private array $flashMessages = [];

    /** @var array<string, Closure(array<string, mixed>): bool> */
    private array $conditions = [];

    /** @var array<string, mixed> */
    private array $parameters = [];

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

    // ---- Save ----

    #[Test]
    public function everySecretOfAColumnIsStoredWithALinkToItsOwnPosition(): void
    {
        $uid = $this->save('NEW1', ['flex_a' => $this->flex(
            ['label' => 'shown', 'token' => $this->typed('synthetic-secret-1'), 'other' => $this->typed('synthetic-secret-2')],
            [1 => ['name' => 'n', 'key' => $this->typed('synthetic-secret-3')], 2 => ['name' => 'n', 'key' => $this->typed('synthetic-secret-4')]],
        )]);

        $expected = [
            'token'           => ['synthetic-secret-1', 'token'],
            'other'           => ['synthetic-secret-2', 'other'],
            'endpoints/1/key' => ['synthetic-secret-3', 'endpoints/key'],
            'endpoints/2/key' => ['synthetic-secret-4', 'endpoints/key'],
        ];
        self::assertCount(4, $this->secrets);
        foreach ($expected as $path => [$value, $fieldPath]) {
            $identifier = $this->storedAt($uid, $path);
            self::assertSame($value, $this->secretOf($identifier), $path);
            self::assertSame(
                ['source' => SecretRecordLink::SOURCE_FLEXFORM_FIELD, 'table' => self::TABLE, 'flexField' => 'flex_a', 'uid' => $uid, 'sheet' => 'sDEF', 'fieldPath' => $fieldPath],
                $this->links[$identifier],
                $path,
            );
        }

        self::assertSame('shown', $this->storedAt($uid, 'label'));
    }

    /**
     * @return iterable<string, array{mixed, string}>
     */
    public static function submittedValues(): iterable
    {
        yield 'under its key' => [['value' => 'synthetic-secret'], 'synthetic-secret'];
        yield 'as the first item' => [['synthetic-secret', 'ignored'], 'synthetic-secret'];
        yield 'under its key and as the first item' => [['ignored', 'value' => 'synthetic-secret'], 'synthetic-secret'];
        yield 'an integer under its key' => [['value' => 4711], '4711'];
        yield 'a plain string' => ['synthetic-secret', 'synthetic-secret'];
        yield 'a plain integer' => [4711, '4711'];
    }

    #[Test]
    #[DataProvider('submittedValues')]
    public function aValueIsStoredInEveryFormInWhichItCanBeSubmitted(mixed $submitted, string $expected): void
    {
        $this->addRow(10, ['flex_a' => $this->flex(['token' => ''])]);

        $this->save(10, ['flex_a' => $this->flex(['token' => $submitted])]);

        self::assertSame([$this->storedAt(10, 'token') => $expected], $this->secrets);
    }

    /**
     * @return iterable<string, array{mixed}>
     */
    public static function valuesThatAreNoText(): iterable
    {
        yield 'a nested array' => [['value' => ['synthetic-secret'], '_vault_identifier' => '']];
        yield 'a boolean' => [true];
    }

    #[Test]
    #[DataProvider('valuesThatAreNoText')]
    public function aValueThatIsNoTextStoresNothing(mixed $submitted): void
    {
        $this->addRow(10, ['flex_a' => $this->flex(['token' => ''])]);

        $written = $this->writeRecord(10, ['flex_a' => $this->flex(['token' => $submitted])]);

        self::assertSame([], $this->secrets);
        self::assertSame($submitted, $this->valueAt($written['flex_a'], 'token'));
    }

    /**
     * @return iterable<string, array{array<string, mixed>, mixed}>
     */
    public static function columnsBeforeTheFlexForm(): iterable
    {
        yield 'a column of another type' => [['type' => 'input'], 'text'];
        yield 'a FlexForm that is not submitted' => [['type' => 'flex'], null];
        yield 'a FlexForm submitted as XML' => [['type' => 'flex'], '<T3FlexForms/>'];
    }

    /**
     * @param array<string, mixed> $configuration
     */
    #[Test]
    #[DataProvider('columnsBeforeTheFlexForm')]
    public function aSecretIsStoredWhateverColumnStandsBeforeItsFlexForm(array $configuration, mixed $submitted): void
    {
        $this->mockColumns(['before' => $configuration]);
        $this->addRow(10, ['flex_a' => $this->flex(['token' => ''])]);

        $this->save(10, ['before' => $submitted, 'flex_a' => $this->flex(['token' => $this->typed(self::NEW_VALUE)])]);

        self::assertSame([$this->storedAt(10, 'token') => self::NEW_VALUE], $this->secrets);
    }

    /**
     * @return iterable<string, array{string, list<string>}>
     */
    public static function identifiersARetypeNames(): iterable
    {
        yield 'its own stored one' => [self::FIRST, [self::SECOND]];
        yield 'one of another record' => [self::SECOND, [self::FIRST, self::SECOND]];
    }

    /**
     * @param list<string> $kept
     */
    #[Test]
    #[DataProvider('identifiersARetypeNames')]
    public function aRetypeDeletesOnlyTheSecretThePositionStored(string $named, array $kept): void
    {
        $this->addRow(10, ['flex_a' => $this->flex(['token' => self::FIRST])]);
        $this->secrets = [self::FIRST => 'synthetic-secret-old', self::SECOND => 'synthetic-secret-foreign'];

        $this->save(10, ['flex_a' => $this->flex(['token' => self::retype($named)])]);

        $identifier = $this->storedAt(10, 'token');
        self::assertSame(self::NEW_VALUE, $this->secretOf($identifier));
        self::assertSame([...$kept, $identifier], array_keys($this->secrets));
    }

    #[Test]
    public function aForeignIdentifierIsReportedWithItsElementAndColumn(): void
    {
        $this->addRow(10, ['flex_a' => $this->flex(['token' => self::FIRST])]);
        $this->secrets = [self::FIRST => 'synthetic-secret-old', self::SECOND => 'synthetic-secret-foreign'];

        $this->save(10, ['flex_a' => $this->flex(['token' => self::rotate(self::SECOND)])]);

        self::assertSame([self::FIRST => 'synthetic-secret-old', self::SECOND => 'synthetic-secret-foreign'], $this->secrets);
        $this->assertEditorWasTold(10, 2, 1, 'field "token" of "flex_a"');
    }

    #[Test]
    public function aWriteWithoutADataHandlerKeepsTheIdentifierAndChangesNoSecret(): void
    {
        $this->addRow(10, ['flex_a' => $this->flex(['token' => self::FIRST])]);
        $this->secrets = [self::FIRST => 'synthetic-secret-old'];
        $fieldArray    = ['flex_a' => $this->flex(['token' => self::rotate(self::FIRST)])];

        $this->subject->processDatamap_preProcessFieldArray($fieldArray, self::TABLE, 10);

        self::assertSame(self::FIRST, $this->valueAt($fieldArray['flex_a'], 'token'));
        self::assertSame([self::FIRST => 'synthetic-secret-old'], $this->secrets);
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function unreadableColumns(): iterable
    {
        yield 'the first column' => ['flex_a', 'flex_b'];
        yield 'the second column' => ['flex_b', 'flex_a'];
    }

    #[Test]
    #[DataProvider('unreadableColumns')]
    public function anUnreadableColumnIsLeftOutAndTheOtherColumnIsSaved(string $unreadable, string $readable): void
    {
        $this->addRow(10, [$unreadable => self::BROKEN_XML, $readable => $this->flex(['token' => ''])]);

        $this->save(10, [
            'flex_a' => $this->flex(['token' => $this->typed(self::NEW_VALUE)]),
            'flex_b' => $this->flex(['token' => $this->typed(self::NEW_VALUE)]),
        ]);

        self::assertSame(self::BROKEN_XML, $this->rows[10][$unreadable]);
        self::assertSame([$this->storedAt(10, 'token', $readable) => self::NEW_VALUE], $this->secrets);
        $this->assertEditorWasTold(10, 2, 1, 'field "' . $unreadable . '"');
        $this->assertOneFlashMessage('field "' . $unreadable . '"');
    }

    /**
     * @return iterable<string, array{array<string, string>, string, string}>
     */
    public static function changesThatCanFail(): iterable
    {
        yield 'a first secret' => [['value' => self::NEW_VALUE, '_vault_identifier' => ''], '', ''];
        yield 'a retype' => [self::retype(self::FIRST), self::FIRST, self::FIRST];
        yield 'a rotation' => [self::rotate(self::FIRST), self::FIRST, self::FIRST];
    }

    /**
     * @param array<string, string> $submission
     */
    #[Test]
    #[DataProvider('changesThatCanFail')]
    public function aSecretThatCannotBeStoredLeavesTheRecordAsItWasAndIsReported(array $submission, string $stored, string $expected): void
    {
        $this->addRow(10, ['flex_a' => $this->flex(['token' => $stored])]);
        $this->secrets = [self::FIRST => 'synthetic-secret-old'];
        /** @var ArrayObject<int, string> $failed */
        $failed             = new ArrayObject();
        $this->vaultFailure = static function (string $operation, string $identifier) use ($failed): never {
            $failed[] = $identifier;

            throw new VaultException('synthetic-cause', 1798800001);
        };

        $this->save(10, ['flex_a' => $this->flex(['token' => $submission])]);

        self::assertSame($expected, $this->storedAt(10, 'token'));
        self::assertSame([self::FIRST => 'synthetic-secret-old'], $this->secrets);
        $this->assertServerLogNames(0, ['table' => self::TABLE, 'flexField' => 'flex_a', 'fieldPath' => 'token', 'uid' => 10, 'identifier' => $failed[0] ?? null]);
        $this->assertEditorWasTold(10, 2, 1, 'field "token": ', $this->referenceOf(0));
        $this->assertOneFlashMessage('field "token" on ' . self::TABLE . ':10', $this->referenceOf(0));
    }

    /**
     * @return iterable<string, array{mixed}>
     */
    public static function plaintextSubmissions(): iterable
    {
        yield 'with an identifier' => [['value' => 'synthetic-secret', '_vault_identifier' => '']];
        yield 'with a checksum only' => [['value' => 'synthetic-secret', '_vault_checksum' => '']];
        yield 'as the first item' => [['synthetic-secret', '', '_vault_identifier' => '']];
        yield 'under its key, with an empty first item' => [['', 'value' => 'synthetic-secret', '_vault_identifier' => '']];
        yield 'an integer' => [['value' => 4711, '_vault_identifier' => '']];
    }

    #[Test]
    #[DataProvider('plaintextSubmissions')]
    public function plaintextInOrdinaryElementsIsDiscardedAndTheEditorIsTold(mixed $submitted): void
    {
        $this->addRow(10, ['flex_a' => $this->flex(['label' => ''])]);

        $this->save(10, ['flex_a' => $this->flex(['label' => $submitted], [1 => ['name' => $submitted]])]);

        self::assertSame(['', ''], [$this->storedAt(10, 'label'), $this->storedAt(10, 'endpoints/1/name')]);
        self::assertSame([], $this->secrets);
        $this->assertOneFlashMessage('field "flex_a" on ' . self::TABLE . ':10');
    }

    #[Test]
    public function ordinaryValuesAreWrittenAsSubmittedWithoutAMessage(): void
    {
        $this->addRow(10, ['flex_a' => $this->flex(['label' => ''])]);
        $submitted = $this->flex(['label' => 'shown'], [1 => ['name' => ['value' => 'plain']]]);

        $written = $this->writeRecord(10, ['flex_a' => $submitted]);

        self::assertSame(['flex_a' => $submitted], $written);
        self::assertSame([], $this->flashMessages);
    }

    /**
     * @return iterable<string, array{array<string, mixed>, bool}>
     */
    public static function sectionFlags(): iterable
    {
        yield 'a string' => [['section' => '1'], true];
        yield 'an integer' => [['section' => 1], true];
        yield 'in the configuration' => [['config' => ['section' => '1']], true];
        yield 'no section' => [[], false];
    }

    /**
     * @param array<string, mixed> $flag
     */
    #[Test]
    #[DataProvider('sectionFlags')]
    public function aSecretInAContainerIsStoredOnlyWhenTheElementIsASection(array $flag, bool $isSection): void
    {
        $this->sectionFlag = $flag;
        $this->addRow(10, ['flex_a' => '']);

        $this->save(10, ['flex_a' => $this->flex([], [1 => ['key' => $this->typed(self::NEW_VALUE)]])]);

        $stored = $this->storedAt(10, 'endpoints/1/key');
        self::assertSame($isSection ? [$stored => self::NEW_VALUE] : [], $this->secrets);
        self::assertCount($isSection ? 0 : 1, $this->flashMessages);
    }

    #[Test]
    public function theRecordRowHoldsTheStoredColumnsWithTheSubmittedOnesOnTop(): void
    {
        $this->addRow(10, ['type' => 'plugin', 'title' => 'stored']);

        $row = $this->subject->resolveRecordRow(self::TABLE, 10, ['title' => 'submitted']);

        self::assertSame(['plugin', 'submitted'], [$row['type'], $row['title']]);
    }

    // ---- Secrets that several records hold ----

    /**
     * A caller empties the versions of the records named here; a secret another
     * record keeps is marked as shared.
     */
    #[Test]
    public function everyClearedElementIsHandedOverOnceAndASharedSecretStays(): void
    {
        $this->addRow(10, ['flex_a' => $this->flex(['token' => self::FIRST, 'other' => self::SECOND]), 'flex_b' => $this->flex(['token' => self::THIRD])]);
        $this->addRow(99, ['flex_a' => $this->flex(['token' => self::SECOND])]);
        $this->secrets = [self::FIRST => 'synthetic-secret-1', self::SECOND => 'synthetic-secret-2', self::THIRD => 'synthetic-secret-3'];

        $this->save(10, [
            'flex_a' => $this->flex(['token' => self::clear(self::FIRST), 'other' => self::clear(self::SECOND)]),
            'flex_b' => $this->flex(['token' => self::clear(self::THIRD)]),
        ]);

        self::assertSame(['', ''], [$this->storedAt(10, 'token'), $this->storedAt(10, 'other')]);
        self::assertSame([self::SECOND => 'synthetic-secret-2'], $this->secrets);
        self::assertSame(
            [
                ['table' => self::TABLE, 'uid' => 10, 'column' => 'flex_a', 'identifier' => self::FIRST, 'isShared' => false],
                ['table' => self::TABLE, 'uid' => 10, 'column' => 'flex_a', 'identifier' => self::SECOND, 'isShared' => true],
                ['table' => self::TABLE, 'uid' => 10, 'column' => 'flex_b', 'identifier' => self::THIRD, 'isShared' => false],
            ],
            $this->subject->takeClears($this->dataHandler),
        );
        self::assertSame([], $this->subject->takeClears($this->dataHandler));
    }

    #[Test]
    public function aRotationGivesTheRecordASecretOfItsOwnWhenAnotherRecordHoldsTheOldOne(): void
    {
        $this->addRow(10, ['flex_a' => $this->flex(['token' => self::FIRST])]);
        $this->addRow(99, ['flex_a' => $this->flex(['token' => self::FIRST])]);
        $this->secrets = [self::FIRST => 'synthetic-secret-old'];

        $this->save(10, ['flex_a' => $this->flex(['token' => self::rotate(self::FIRST)])]);

        $identifier = $this->storedAt(10, 'token');
        self::assertNotSame(self::FIRST, $identifier);
        self::assertSame([self::FIRST => 'synthetic-secret-old', $identifier => self::NEW_VALUE], $this->secrets);
    }

    /**
     * @return iterable<string, array{array<string, string>, string, string}>
     */
    public static function changesOfAParent(): iterable
    {
        yield 'a clear keeps the secret' => [self::clear(self::FIRST), '', 'synthetic-secret-old'];
        yield 'a rotation reaches the translation' => [self::rotate(self::FIRST), self::FIRST, self::NEW_VALUE];
    }

    /**
     * @param array<string, string> $submission
     */
    #[Test]
    #[DataProvider('changesOfAParent')]
    public function aTranslationWithAStateOfItsOwnKeepsTheSecretOfItsParent(array $submission, string $atParent, string $value): void
    {
        $this->mockColumns(['flex_a' => self::synchronisedFlexForm()]);
        $this->addRow(10, ['flex_a' => $this->flex(['token' => self::FIRST])]);
        $this->addRow(11, ['l10n_parent' => '10', 'sys_language_uid' => '1', 'l10n_state' => '{"flex_a":"custom"}', 'flex_a' => $this->flex(['token' => self::FIRST])]);
        $this->secrets = [self::FIRST => 'synthetic-secret-old'];

        $this->save(10, ['flex_a' => $this->flex(['token' => $submission])]);

        self::assertSame([$atParent, self::FIRST], [$this->storedAt(10, 'token'), $this->storedAt(11, 'token')]);
        self::assertSame([self::FIRST => $value], $this->secrets);
    }

    /**
     * Core hands a value of the parent on to the translation that follows it.
     * The parent gets a new secret, because an unrelated record holds the old
     * one, and the translation shares the new one.
     */
    #[Test]
    public function aTranslationTakesTheNewSecretOfTheParentItFollows(): void
    {
        $this->mockColumns(['flex_a' => self::synchronisedFlexForm()]);
        $this->addRow(10, ['flex_a' => $this->flex(['token' => self::FIRST])]);
        $this->addRow(11, ['l10n_parent' => '10', 'sys_language_uid' => '1', 'flex_a' => $this->flex(['token' => self::FIRST])]);
        $this->addRow(99, ['flex_a' => $this->flex(['token' => self::FIRST])]);
        $this->secrets = [self::FIRST => 'synthetic-secret-old'];
        $submitted     = ['flex_a' => $this->flex(['token' => self::rotate(self::FIRST)])];

        $this->subject->processDatamap_beforeStart($this->dataHandler);
        $this->submit(10, $submitted);
        $this->submit(11, $submitted);
        $this->writeRecord(10, $submitted);
        $this->writeRecord(11, $submitted);
        $this->subject->processDatamap_afterAllOperations($this->dataHandler);

        $identifier = $this->storedAt(10, 'token');
        self::assertNotSame(self::FIRST, $identifier);
        self::assertSame($identifier, $this->storedAt(11, 'token'));
        self::assertSame([self::FIRST => 'synthetic-secret-old', $identifier => self::NEW_VALUE], $this->secrets);
    }

    #[Test]
    public function aTranslationChangesItsOwnSecretInATranslatableColumn(): void
    {
        $this->addRow(10, ['flex_a' => $this->flex(['token' => self::FIRST])]);
        $this->addRow(11, ['l10n_parent' => '10', 'sys_language_uid' => '1', 'flex_a' => $this->flex(['token' => self::SECOND])]);
        $this->secrets = [self::FIRST => 'synthetic-secret-1', self::SECOND => 'synthetic-secret-2'];

        $this->save(11, ['flex_a' => $this->flex(['token' => self::rotate(self::SECOND)])]);

        self::assertSame([self::FIRST => 'synthetic-secret-1', self::SECOND => self::NEW_VALUE], $this->secrets);
        self::assertSame([], $this->editorLog);
    }

    /**
     * @return iterable<string, array{int, int, int}>
     */
    public static function parentsAndTheirTranslations(): iterable
    {
        yield 'live records' => [0, 10, 11];
        yield 'versions in a workspace' => [1, 20, 21];
    }

    /**
     * Core writes the parent first and then hands the same clear on to the
     * translation, whose XML is compared with what the parent held before.
     */
    #[Test]
    #[DataProvider('parentsAndTheirTranslations')]
    public function aClearOfColumnsThatAreNotTranslatableEmptiesParentAndTranslationInOneRun(int $workspace, int $parent, int $translation): void
    {
        $this->backendUser->workspace = $workspace;
        $this->mockColumns(['flex_a' => self::notTranslatableFlexForm(), 'flex_b' => self::notTranslatableFlexForm()]);
        $holding     = ['flex_a' => $this->flex(['token' => self::FIRST]), 'flex_b' => $this->flex(['token' => self::SECOND])];
        $empty       = ['flex_a' => $this->flex(['token' => '']), 'flex_b' => $this->flex(['token' => ''])];
        $pointer     = ['l10n_parent' => '10', 'sys_language_uid' => '1'];
        $ofWorkspace = ['t3ver_wsid' => '1'];
        $this->addRow(10, $workspace === 0 ? $holding : $empty);
        $this->addRow(11, $pointer + ($workspace === 0 ? $holding : $empty));
        $this->addRow(20, ['t3ver_oid' => '10'] + $ofWorkspace + ($workspace === 0 ? $empty : $holding));
        $this->addRow(21, ['t3ver_oid' => '11'] + $ofWorkspace + $pointer + ($workspace === 0 ? $empty : $holding));
        $this->secrets = [self::FIRST => 'synthetic-secret-1', self::SECOND => 'synthetic-secret-2'];
        $submitted     = ['flex_a' => $this->flex(['token' => self::clear(self::FIRST)]), 'flex_b' => $this->flex(['token' => self::clear(self::SECOND)])];

        $this->subject->processDatamap_beforeStart($this->dataHandler);
        $this->writeRecord($parent, $submitted);
        $this->writeRecord($translation, $submitted);
        $this->subject->processDatamap_afterAllOperations($this->dataHandler);

        foreach ([$parent, $translation] as $uid) {
            self::assertSame(['', ''], [$this->storedAt($uid, 'token'), $this->storedAt($uid, 'token', 'flex_b')]);
        }

        self::assertSame([], $this->secrets);
        self::assertSame([], $this->editorLog);
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function recordsWithALanguageParent(): iterable
    {
        yield 'a translation has the one of its parent' => ['1', self::FIRST];
        yield 'a record of the default language has its own' => ['0', self::SECOND];
    }

    /**
     * In a column that is not translatable, core hands the value of the parent
     * on, so its identifier counts, whatever the row of the translation holds.
     */
    #[Test]
    #[DataProvider('recordsWithALanguageParent')]
    public function onlyOneIdentifierCountsInAColumnThatIsNotTranslatable(string $language, string $accepted): void
    {
        $this->mockColumns(['flex_a' => self::notTranslatableFlexForm()]);
        foreach ([self::FIRST, self::SECOND] as $identifier) {
            $this->secrets = [self::FIRST => 'synthetic-secret-old', self::SECOND => 'synthetic-secret-old'];
            $this->addRow(10, ['flex_a' => $this->flex(['token' => self::FIRST])]);
            $this->addRow(11, ['l10n_parent' => '10', 'sys_language_uid' => $language, 'flex_a' => $this->flex(['token' => self::SECOND])]);

            $this->save(11, ['flex_a' => $this->flex(['token' => self::rotate($identifier)])]);

            self::assertSame($identifier === $accepted ? self::NEW_VALUE : 'synthetic-secret-old', $this->secretOf($identifier));
        }

        $this->assertEditorWasTold(11, 2, 1, 'field "token" of "flex_a"');
    }

    /**
     * @return iterable<string, array{array<string, string>}>
     */
    public static function changesOfAStoredSecret(): iterable
    {
        yield 'a rotation' => [self::rotate(self::FIRST)];
        yield 'a retype' => [self::retype(self::FIRST)];
        yield 'a clear' => [self::clear(self::FIRST)];
    }

    /**
     * @param array<string, string> $submission
     */
    #[Test]
    #[DataProvider('changesOfAStoredSecret')]
    #[RunInSeparateProcess]
    public function aChangeHandedOnFromAParentTheEditorMayNotEditIsLeftOut(array $submission): void
    {
        $this->seedTranslationOfAForbiddenParent();
        $submitted = ['flex_a' => $this->flex(['token' => $submission])];
        $this->submit(10, $submitted);
        // Core looks the parent up by static calls and finds no row the editor may see.
        $packageManager = self::createStub(PackageManager::class);
        $packageManager->method('isPackageActive')->willReturn(false);
        /** @phpstan-ignore staticMethod.internal */
        ExtensionManagementUtility::setPackageManager($packageManager);
        if ((new Typo3Version())->getMajorVersion() >= 14) {
            GeneralUtility::addInstance(TcaSchemaFactory::class, self::createStub(TcaSchemaFactory::class));
        } else {
            GeneralUtility::addInstance(ConnectionPool::class, $this->connectionPool);
        }

        $this->save(11, $submitted);

        self::assertSame([], $this->serverLog);
        self::assertSame(self::FIRST, $this->storedAt(11, 'token'));
        self::assertSame([self::FIRST => 'synthetic-secret-old'], $this->secrets);
        $this->assertEditorWasTold(11, 2, 1, '"token"', 'you may not edit');
    }

    /**
     * @return iterable<string, array{array<string, string>, int}>
     */
    public static function savesThatChangeNoStoredSecret(): iterable
    {
        yield 'an untouched save' => [['value' => '', '_vault_identifier' => self::FIRST, '_vault_checksum' => 'synthetic-checksum'], 1];
        yield 'a first secret' => [['value' => self::NEW_VALUE, '_vault_identifier' => '', '_vault_checksum' => ''], 2];
    }

    /**
     * The right to edit the parent matters only for a change of the secret the
     * two records share.
     *
     * @param array<string, string> $submission
     */
    #[Test]
    #[DataProvider('savesThatChangeNoStoredSecret')]
    public function aSaveThatChangesNoStoredSecretNeedsNoRightForTheParent(array $submission, int $secrets): void
    {
        $this->seedTranslationOfAForbiddenParent();
        $submitted = ['flex_a' => $this->flex(['token' => $submission])];
        $this->submit(10, $submitted);

        $this->save(11, $submitted);

        self::assertSame([], $this->editorLog);
        self::assertCount($secrets, $this->secrets);
        self::assertSame('synthetic-secret-old', $this->secretOf(self::FIRST));
    }

    #[Test]
    public function aFailedLookupOfTheRelatedRecordsIsReportedUnderOneReference(): void
    {
        $this->addRow(10, ['flex_a' => $this->flex(['token' => self::FIRST])]);
        $this->secrets           = [self::FIRST => 'synthetic-secret-old'];
        $this->unreadableColumns = ['l10n_parent'];

        $this->save(10, ['flex_a' => $this->flex(['token' => self::rotate(self::FIRST)])]);

        self::assertSame(self::FIRST, $this->storedAt(10, 'token'));
        self::assertSame([self::FIRST => 'synthetic-secret-old'], $this->secrets);
        $this->assertServerLogNames(0, ['table' => self::TABLE, 'flexField' => 'flex_a', 'fieldPath' => 'token', 'uid' => 10, 'identifier' => self::FIRST]);
        $this->assertEditorWasTold(10, 2, 1, 'field "token" of "flex_a" was', $this->referenceOf(0));
    }

    #[Test]
    public function aClearEmptiesATranslationThatStillHoldsTheSecret(): void
    {
        $this->addRow(10, ['flex_a' => $this->flex(['token' => self::FIRST])]);
        $this->addRow(11, ['l10n_parent' => '10', 'flex_a' => $this->flex(['label' => 'kept', 'token' => self::FIRST])]);
        $this->secrets = [self::FIRST => 'synthetic-secret-old'];

        $this->save(10, ['flex_a' => $this->flex(['token' => self::clear(self::FIRST)])]);

        self::assertSame([], $this->secrets);
        self::assertSame(['kept', ''], [$this->storedAt(11, 'label'), $this->storedAt(11, 'token')]);
        self::assertSame([], $this->editorLog);
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function workspaceRecords(): iterable
    {
        yield 'a version of a live record' => ['10', '10'];
        yield 'a record of the workspace only' => ['0', '20'];
    }

    /**
     * A translation points at the live record of a version, and at the record
     * itself where that exists in the workspace only.
     */
    #[Test]
    #[DataProvider('workspaceRecords')]
    public function aClearInAWorkspaceEmptiesTheTranslationOfThatWorkspace(string $live, string $parent): void
    {
        $this->backendUser->workspace = 1;
        $this->addRow(10, ['flex_a' => $this->flex(['token' => ''])]);
        $this->addRow(20, ['t3ver_oid' => $live, 't3ver_wsid' => '1', 'flex_a' => $this->flex(['token' => self::FIRST])]);
        $this->addRow(21, ['l10n_parent' => $parent, 't3ver_wsid' => '1', 'flex_a' => $this->flex(['token' => self::FIRST])]);
        $this->secrets = [self::FIRST => 'synthetic-secret-old'];

        $this->save(20, ['flex_a' => $this->flex(['token' => self::clear(self::FIRST)])]);

        self::assertSame([], $this->secrets);
        self::assertSame('', $this->storedAt(21, 'token'));
        self::assertSame([], $this->editorLog);
    }

    #[Test]
    public function aClearNeedsNoCleanupOfTranslations(): void
    {
        $this->subject = $this->createSubject(emptiesTranslations: false);
        $this->addRow(10, ['flex_a' => $this->flex(['token' => self::FIRST])]);
        $this->secrets = [self::FIRST => 'synthetic-secret-old'];

        $this->save(10, ['flex_a' => $this->flex(['token' => self::clear(self::FIRST)])]);

        self::assertSame([], $this->secrets);
        self::assertSame([], $this->editorLog);
    }

    /**
     * Core calls no hook when a data map run throws. What that run left to do
     * is not done by the next run of the same DataHandler.
     */
    #[Test]
    public function aRetypeInARunThatThrewKeepsTheOldSecretInTheNextRun(): void
    {
        $this->addRow(10, ['flex_a' => $this->flex(['token' => self::FIRST])]);
        $this->secrets = [self::FIRST => 'synthetic-secret-old'];
        $this->subject->processDatamap_beforeStart($this->dataHandler);
        $this->writeRecord(10, ['flex_a' => $this->flex(['token' => self::retype(self::FIRST)])]);

        $this->save(12, ['title' => 'another record']);

        self::assertSame('synthetic-secret-old', $this->secretOf(self::FIRST));
    }

    #[Test]
    public function aClearInARunThatThrewEmptiesNoTranslationInTheNextRun(): void
    {
        $this->addRow(10, ['flex_a' => $this->flex(['token' => self::FIRST])]);
        $this->addRow(11, ['l10n_parent' => '10', 'flex_a' => $this->flex(['token' => self::FIRST])]);
        $this->secrets = [self::FIRST => 'synthetic-secret-old'];
        $this->subject->processDatamap_beforeStart($this->dataHandler);
        $this->writeRecord(10, ['flex_a' => $this->flex(['token' => self::clear(self::FIRST)])]);

        $this->save(12, ['title' => 'another record']);

        self::assertSame(self::FIRST, $this->storedAt(11, 'token'));
    }

    // ---- Workspaces ----

    /**
     * @return iterable<string, array{array<string, string>, string|int}>
     */
    public static function changesOfALiveSecret(): iterable
    {
        foreach (['rotation' => self::rotate(self::FIRST), 'retype' => self::retype(self::FIRST), 'clear' => self::clear(self::FIRST)] as $name => $submission) {
            yield $name . ' at the live uid' => [$submission, 10];
            yield $name . ' at the uid of the version' => [$submission, '20'];
        }
    }

    /**
     * @param array<string, string> $submission
     */
    #[Test]
    #[DataProvider('changesOfALiveSecret')]
    public function aLiveSecretIsNotChangedFromAWorkspace(array $submission, string|int $id): void
    {
        $this->seedVersion(self::FIRST, self::FIRST);
        $this->secrets = [self::FIRST => 'synthetic-secret-old'];

        $written = $this->writeRecord($id, ['flex_a' => $this->flex(['token' => $submission])]);

        self::assertSame(self::FIRST, $this->valueAt($written['flex_a'], 'token'));
        self::assertSame([self::FIRST => 'synthetic-secret-old'], $this->secrets);
        $this->assertEditorWasTold((int) $id, 2, 1, 'field "token" of "flex_a" was', 'only be changed in the live workspace');
    }

    /**
     * @return iterable<string, array{string, string|int}>
     */
    public static function versionsWithASecretOfTheirOwn(): iterable
    {
        yield 'the live record holds none' => ['', '20'];
        yield 'the live record holds another one' => [self::SECOND, '20'];
        yield 'submitted at the live uid' => ['', 10];
    }

    #[Test]
    #[DataProvider('versionsWithASecretOfTheirOwn')]
    public function aSecretOnlyTheVersionHoldsIsRotatedInTheWorkspace(string $live, string|int $id): void
    {
        $this->seedVersion($live, self::FIRST);
        $this->secrets = [self::FIRST => 'synthetic-secret-old'];

        $this->writeRecord($id, ['flex_a' => $this->flex(['token' => self::rotate(self::FIRST)])]);

        self::assertSame([self::FIRST => self::NEW_VALUE], $this->secrets);
        self::assertSame([], $this->editorLog);
    }

    /**
     * @return iterable<string, array{string|int}>
     */
    public static function idsOfAWorkspaceWrite(): iterable
    {
        yield 'the write that creates the version' => [10];
        yield 'a write of the version' => ['20'];
    }

    /**
     * Core submits the live uid and reports the uid of the version it created.
     */
    #[Test]
    #[DataProvider('idsOfAWorkspaceWrite')]
    public function aFirstSecretOfAVersionIsStoredWhenCoreReportsTheVersion(string|int $id): void
    {
        $this->seedVersion('', '');

        $this->writeRecord($id, ['flex_a' => $this->flex(['token' => $this->typed(self::NEW_VALUE)])], 20);

        self::assertSame([$this->storedAt(20, 'token') => self::NEW_VALUE], $this->secrets);
    }

    // ---- Copy and localize ----

    #[Test]
    public function everySecretOfACopiedRecordIsClonedAlsoWhenTheRecordIsHidden(): void
    {
        $this->mockTcaSchemaForTable('pages', ['title' => ['type' => 'input']]);
        $elements  = ['label' => 'shown', 'token' => self::FIRST, 'other' => self::SECOND];
        $endpoints = [1 => ['name' => 'n', 'key' => self::THIRD]];
        $this->addRow(42, ['hidden' => '1', 'flex_a' => $this->flex($elements, $endpoints)]);
        $this->addRow(100, ['hidden' => '1', 'flex_a' => $this->flex($elements, $endpoints)]);
        $this->secrets = [self::FIRST => 'synthetic-secret-1', self::SECOND => 'synthetic-secret-2', self::THIRD => 'synthetic-secret-3'];

        $this->copy(['pages' => [1 => 2], self::TABLE => [42 => '100']]);

        foreach (['token' => self::FIRST, 'other' => self::SECOND, 'endpoints/1/key' => self::THIRD] as $path => $source) {
            $this->assertHoldsACloneOf($source, 100, $path);
            self::assertSame($source, $this->storedAt(42, $path), 'The source keeps its secret');
        }

        self::assertCount(6, $this->secrets);
        self::assertSame('shown', $this->storedAt(100, 'label'));
    }

    #[Test]
    public function aValueTheCopyGotFromAnOrdinaryWriteStaysAndAnEmptyPositionIsFilled(): void
    {
        $this->addRow(42, ['flex_a' => $this->flex(['token' => self::FIRST, 'other' => self::SECOND])]);
        $this->addRow(100, ['flex_a' => $this->flex(['token' => self::THIRD, 'other' => ''])]);
        $this->secrets = [self::FIRST => 'synthetic-secret-1', self::SECOND => 'synthetic-secret-2', self::THIRD => 'synthetic-secret-3'];

        $this->copy([self::TABLE => [42 => 100]]);

        self::assertSame(self::THIRD, $this->storedAt(100, 'token'));
        $this->assertHoldsACloneOf(self::SECOND, 100, 'other');
        self::assertCount(4, $this->secrets);
    }

    /**
     * @return iterable<string, array{string, list<string>}>
     */
    public static function duplicatesOfSharedColumns(): iterable
    {
        yield 'a translation' => ['42', ['flex_b']];
        yield 'a copy in the same language' => ['0', ['flex_a', 'flex_b', 'flex_c']];
    }

    /**
     * @param list<string> $cloned
     */
    #[Test]
    #[DataProvider('duplicatesOfSharedColumns')]
    public function aTranslationSharesTheSecretsOfColumnsThatAreNotTranslatable(string $parent, array $cloned): void
    {
        $this->mockColumns(['flex_a' => self::notTranslatableFlexForm(), 'flex_b' => ['type' => 'flex'], 'flex_c' => self::notTranslatableFlexForm()]);
        $columns = ['flex_a' => $this->flex(['token' => self::FIRST]), 'flex_b' => $this->flex(['token' => self::SECOND]), 'flex_c' => $this->flex(['token' => self::THIRD])];
        $this->addRow(42, $columns);
        $this->addRow(100, ['l10n_parent' => $parent, ...$columns]);
        $this->secrets = [self::FIRST => 'synthetic-secret-1', self::SECOND => 'synthetic-secret-2', self::THIRD => 'synthetic-secret-3'];

        $this->copy([self::TABLE => [42 => 100]], 'localize');

        $changed = array_filter(
            ['flex_a', 'flex_b', 'flex_c'],
            fn (string $column): bool => $this->storedAt(100, 'token', $column) !== $this->storedAt(42, 'token', $column),
        );
        self::assertSame($cloned, array_values($changed));
        self::assertCount(3 + count($cloned), $this->secrets);
    }

    /**
     * @return iterable<string, array{string|null, string|null}>
     */
    public static function columnsThatGiveNothingToClone(): iterable
    {
        $xml = '<T3FlexForms><data><sheet index="sDEF"><language index="lDEF"><field index="token"><value index="vDEF">' . self::FIRST . '</value></field></language></sheet></data></T3FlexForms>';
        yield 'the source has none' => [null, $xml];
        yield 'the copy has none' => [$xml, null];
        yield 'the copy is empty' => [$xml, ''];
        yield 'the source is unreadable' => [self::BROKEN_XML . self::FIRST, $xml];
        yield 'the copy is unreadable' => [$xml, self::BROKEN_XML];
    }

    #[Test]
    #[DataProvider('columnsThatGiveNothingToClone')]
    public function aColumnWithoutXmlToReadStaysAndTheNextOneIsCloned(?string $source, ?string $copy): void
    {
        $this->addRow(42, ['flex_a' => $source, 'flex_b' => $this->flex(['token' => self::SECOND])]);
        $this->addRow(100, ['flex_a' => $copy, 'flex_b' => $this->flex(['token' => self::SECOND])]);
        $this->secrets = [self::FIRST => 'synthetic-secret-1', self::SECOND => 'synthetic-secret-2'];

        $this->copy([self::TABLE => [42 => 100]]);

        self::assertSame($copy, $this->rows[100]['flex_a']);
        $this->assertHoldsACloneOf(self::SECOND, 100, 'token', 'flex_b');
        self::assertCount(3, $this->secrets);
        self::assertSame([], $this->editorLog);
    }

    #[Test]
    public function aVaultElementWithoutTextIsSkippedAndTheNextOneIsCloned(): void
    {
        $flex = $this->flex(['token' => ['nested' => 'no text'], 'other' => self::FIRST]);
        $this->addRow(42, ['flex_a' => $flex]);
        $this->addRow(100, ['flex_a' => $flex]);
        $this->secrets = [self::FIRST => 'synthetic-secret-1'];

        $this->copy([self::TABLE => [42 => 100]]);

        $this->assertHoldsACloneOf(self::FIRST, 100, 'other');
        self::assertCount(2, $this->secrets);
    }

    #[Test]
    public function aColumnWithoutADataStructureIsReportedAndTheNextOneIsCloned(): void
    {
        $this->withoutStructure = ['flex_a'];
        $columns                = ['flex_a' => $this->flex(['token' => self::FIRST]), 'flex_b' => $this->flex(['token' => self::SECOND])];
        $this->addRow(42, $columns);
        $this->addRow(100, $columns);
        $this->secrets = [self::FIRST => 'synthetic-secret-1', self::SECOND => 'synthetic-secret-2'];

        $this->copy([self::TABLE => [42 => 100]]);

        self::assertSame(self::FIRST, $this->storedAt(100, 'token'));
        $this->assertHoldsACloneOf(self::SECOND, 100, 'token', 'flex_b');
        $this->assertServerLogNames(0, ['table' => self::TABLE, 'flexField' => 'flex_a', 'uid' => 100]);
        $this->assertEditorWasTold(100, 1, 2, 'field "flex_a": ', $this->referenceOf(0));
    }

    #[Test]
    public function anEntryOfTheCopyMapThatNamesNoTwoRecordsIsSkippedAndTheNextOneIsCloned(): void
    {
        $this->addRow(1, ['flex_a' => $this->flex(['token' => self::FIRST, 'other' => ''])]);
        $this->addRow(42, ['flex_a' => $this->flex(['token' => self::SECOND, 'other' => self::THIRD])]);
        $this->addRow(100, ['flex_a' => $this->flex(['token' => self::FIRST, 'other' => ''])]);
        $this->addRow(50, ['flex_a' => $this->flex(['token' => self::THIRD])]);
        $this->addRow(101, ['flex_a' => $this->flex(['token' => self::THIRD])]);
        $this->secrets = [self::FIRST => 'synthetic-secret-1', self::SECOND => 'synthetic-secret-2', self::THIRD => 'synthetic-secret-3'];
        $rows          = $this->rows;

        $this->copy(['tx_unknown' => 'no map', self::TABLE => ['NEW1' => 100, 42 => 'NEW2', 0 => 100, 50 => 101]]);

        $this->assertHoldsACloneOf(self::THIRD, 101, 'token');
        self::assertCount(4, $this->secrets);
        unset($rows[101], $this->rows[101]);
        self::assertSame($rows, $this->rows);
    }

    #[Test]
    public function aCopyThatFailsIsClearedAndItsClonesAreDeleted(): void
    {
        $flex = $this->flex(['label' => 'shown', 'token' => self::FIRST, 'other' => self::SECOND]);
        $this->addRow(42, ['flex_a' => $flex]);
        $this->addRow(100, ['flex_a' => $flex]);
        $this->secrets      = [self::FIRST => 'synthetic-secret-1'];
        $this->withoutValue = [self::SECOND];

        $this->copy([self::TABLE => [42 => 100]]);

        self::assertSame([self::FIRST => 'synthetic-secret-1'], $this->secrets);
        self::assertSame(['shown', '', ''], [$this->storedAt(100, 'label'), $this->storedAt(100, 'token'), $this->storedAt(100, 'other')]);
        $this->assertServerLogNames(0, ['table' => self::TABLE, 'flexField' => 'flex_a', 'uid' => 100, 'identifier' => self::SECOND, 'exceptionClass' => SecretNotFoundException::class]);
        $this->assertEditorWasTold(100, 1, 2, 'field "flex_a": ', $this->referenceOf(0), 'were cleared');
    }

    #[Test]
    public function aCopyThatCannotBeClearedIsReportedWithEveryFailedStep(): void
    {
        $flex = $this->flex(['token' => self::FIRST]);
        $this->addRow(42, ['flex_a' => $flex]);
        $this->addRow(100, ['flex_a' => $flex]);
        $this->secrets           = [self::FIRST => 'synthetic-secret-1'];
        $this->unwritableColumns = ['flex_a'];
        $this->vaultFailure      = static function (string $operation): void {
            if ($operation === 'delete') {
                throw new VaultException('synthetic-cause', 1798800002);
            }
        };

        $this->copy([self::TABLE => [42 => 100]]);

        $clone = array_values(array_diff(array_keys($this->secrets), [self::FIRST]))[0] ?? null;
        self::assertCount(3, $this->serverLog);
        $record = ['table' => self::TABLE, 'flexField' => 'flex_a', 'uid' => 100];
        $this->assertServerLogNames(0, $record + ['identifier' => $clone]);
        $this->assertServerLogNames(1, $record);
        $this->assertServerLogNames(2, $record + ['identifier' => self::FIRST]);
        $this->assertEditorWasTold(100, 1, 2, 'field "flex_a": ', $this->referenceOf(2), 'needs manual review');
    }

    /**
     * Within a copy, the value core submits for the new record is the
     * identifier of the source. It is emptied, and the clone fills it later.
     */
    #[Test]
    public function theCopyEndsWithTheOutermostOfItsCommands(): void
    {
        $this->beginCommand($this->dataHandler, 'copy');
        $this->beginCommand($this->dataHandler, 'copy');
        $this->endCommand($this->dataHandler, 'copy');
        self::assertSame('', $this->valueOfACopiedRecord());

        $this->endCommand($this->dataHandler, 'copy');
        self::assertNotSame('', $this->valueOfACopiedRecord());
    }

    #[Test]
    public function aCopyWhoseRecordsCannotBeReadEndsTheCopyAllTheSame(): void
    {
        $this->unreadableColumns = ['*'];
        $caught                  = null;

        try {
            $this->copy([self::TABLE => [42 => 100]]);
        } catch (RuntimeException $e) {
            $caught = $e;
        }

        self::assertNotNull($caught);
        $this->unreadableColumns = [];
        self::assertNotSame('', $this->valueOfACopiedRecord());
    }

    #[Test]
    public function aCommandThatDuplicatesNothingClonesNothingOfAnEarlierCopy(): void
    {
        $flex = $this->flex(['token' => self::FIRST]);
        $this->addRow(42, ['flex_a' => $flex]);
        $this->addRow(100, ['flex_a' => $flex]);
        $this->secrets = [self::FIRST => 'synthetic-secret-1'];

        $this->copy([self::TABLE => [42 => 100]], 'move');

        self::assertSame(self::FIRST, $this->storedAt(100, 'token'));
        self::assertSame([self::FIRST => 'synthetic-secret-1'], $this->secrets);
    }

    // ---- Delete ----

    /**
     * @return iterable<string, array{string|null}>
     */
    public static function columnsWithoutASecret(): iterable
    {
        yield 'no value' => [null];
        yield 'an empty value' => [''];
        yield 'no identifier' => ['<T3FlexForms/>'];
        yield 'a vault element without text' => ['<T3FlexForms><data><sheet index="sDEF"><language index="lDEF"><field index="token"><value index="vDEF"><part index="nested">' . self::SECOND . '</part></value></field></language></sheet></data></T3FlexForms>'];
    }

    #[Test]
    #[DataProvider('columnsWithoutASecret')]
    public function theSecretOfALaterColumnIsDeletedWithTheRecord(?string $firstColumn): void
    {
        $this->addRow(10, ['title' => 'Ticket ' . self::THIRD, 'flex_a' => $firstColumn, 'flex_b' => $this->flex(['token' => self::FIRST])]);
        $this->secrets = [self::FIRST => 'synthetic-secret-1', self::SECOND => 'synthetic-secret-2', self::THIRD => 'synthetic-secret-3'];

        self::assertFalse($this->deleteRecord(10), 'Core may delete the record');
        self::assertSame([self::SECOND, self::THIRD], array_keys($this->secrets));
        self::assertSame([], $this->editorLog);
    }

    #[Test]
    public function aSharedSecretStaysAndTheNextOneOfTheColumnIsDeleted(): void
    {
        $this->addRow(10, ['flex_a' => $this->flex(['token' => self::FIRST, 'other' => self::SECOND])]);
        $this->addRow(99, ['flex_a' => $this->flex(['token' => self::FIRST])]);
        $this->secrets = [self::FIRST => 'synthetic-secret-1', self::SECOND => 'synthetic-secret-2'];

        $this->deleteRecord(10);

        self::assertSame([self::FIRST], array_keys($this->secrets));
    }

    #[Test]
    public function aSecretAnotherRecordTookOverDuringTheDeleteStays(): void
    {
        $this->addRow(10, ['flex_a' => $this->flex(['token' => self::FIRST])]);
        $this->secrets = [self::FIRST => 'synthetic-secret-1'];

        $this->deleteRecord(10, fn () => $this->addRow(99, ['flex_a' => $this->flex(['token' => self::FIRST])]));

        self::assertSame([self::FIRST], array_keys($this->secrets));
    }

    /**
     * @return iterable<string, array{string, bool}>
     */
    public static function failingStepsOfADirectDelete(): iterable
    {
        yield 'the check before the delete' => ['assertDeletable', false];
        yield 'the delete' => ['delete', true];
    }

    /**
     * The report names the first column that holds the secret, and warns of a
     * deleted secret only once a delete was tried.
     */
    #[Test]
    #[DataProvider('failingStepsOfADirectDelete')]
    public function aFailedDirectDeleteTellsWhetherASecretMayBeGone(string $failingOperation, bool $mayBeGone): void
    {
        $flex = $this->flex(['token' => self::FIRST]);
        $this->addRow(10, ['flex_a' => $flex, 'flex_b' => $flex]);
        $this->secrets      = [self::FIRST => 'synthetic-secret-1'];
        $this->vaultFailure = static function (string $operation) use ($failingOperation): void {
            if ($operation === $failingOperation) {
                throw new VaultException('synthetic-cause', 1798800003);
            }
        };
        $recordWasDeleted = false;

        $this->subject->processCmdmap_deleteAction(self::TABLE, 10, $this->rows[10], $recordWasDeleted, $this->dataHandler);

        self::assertTrue($recordWasDeleted, 'Core keeps the record');
        $this->assertServerLogNames(0, ['table' => self::TABLE, 'flexField' => 'flex_a', 'uid' => 10, 'identifier' => self::FIRST]);
        $this->assertEditorWasTold(10, 3, 1, $this->referenceOf(0));
        self::assertSame($mayBeGone, str_contains($this->editorLog[0][4], 'may already have been deleted'));
    }

    // ---- Discard ----

    #[Test]
    public function aDiscardDeletesTheSecretsOfEveryColumnOfTheVersion(): void
    {
        $this->addVersionToDiscard(['flex_a' => $this->flex(['token' => self::FIRST]), 'flex_b' => $this->flex(['token' => self::SECOND])]);
        $this->link(self::FIRST, 20);
        $this->link(self::SECOND, 10, ['flexField' => 'flex_b']);

        $this->discard(20);

        self::assertSame([], $this->secrets);
        self::assertSame([], $this->editorLog);
    }

    #[Test]
    public function aColumnWithoutADataStructureKeepsItsSecretAndTheNextOneIsDiscarded(): void
    {
        $this->withoutStructure = ['flex_a'];
        $this->addVersionToDiscard(['flex_a' => $this->flex(['token' => self::FIRST]), 'flex_b' => $this->flex(['token' => self::SECOND])]);
        $this->link(self::FIRST, 20);
        $this->link(self::SECOND, 20, ['flexField' => 'flex_b']);

        $this->discard(20);

        self::assertSame([self::FIRST], array_keys($this->secrets));
        $this->assertServerLogNames(0, ['table' => self::TABLE, 'flexField' => 'flex_a', 'uid' => 20]);
        $this->assertEditorWasTold(20, 2, 1, $this->referenceOf(0));
    }

    /**
     * @return iterable<string, array{array<string, mixed>, array<string, mixed>}>
     */
    public static function linksOfOtherSecrets(): iterable
    {
        $versionOfALiveRecord = ['t3ver_oid' => '10'];
        yield 'from another source' => [$versionOfALiveRecord, ['source' => SecretRecordLink::SOURCE_TCA_FIELD]];
        yield 'of another table' => [$versionOfALiveRecord, ['table' => 'tx_other']];
        yield 'of another column' => [$versionOfALiveRecord, ['flexField' => 'flex_b']];
        yield 'without a uid' => [$versionOfALiveRecord, ['uid' => null]];
        yield 'of another record, for a version without a live record' => [['t3ver_oid' => '0'], ['uid' => 0]];
        yield 'of another record, for a version whose live uid is not read' => [['t3ver_oid' => null], ['uid' => 1]];
    }

    /**
     * @param array<string, mixed> $version
     * @param array<string, mixed> $link
     */
    #[Test]
    #[DataProvider('linksOfOtherSecrets')]
    public function aDiscardKeepsASecretWhoseLinkDoesNotNameTheVersion(array $version, array $link): void
    {
        $this->addVersionToDiscard(['flex_a' => $this->flex(['token' => self::FIRST]), ...$version]);
        $this->link(self::FIRST, 20, $link);

        $this->discard(20);

        self::assertSame([self::FIRST], array_keys($this->secrets));
        $this->assertEditorWasTold(20, 2, 4, 'field "flex_a"');
    }

    #[Test]
    public function aDiscardedRowWithoutAUidIsNotHandled(): void
    {
        $this->addVersionToDiscard(['uid' => null, 'flex_a' => $this->flex(['token' => self::FIRST])]);
        $this->link(self::FIRST, 20);

        $this->discard(20);

        self::assertSame([self::FIRST], array_keys($this->secrets));
        self::assertSame([], $this->editorLog);
    }

    #[Test]
    public function aDiscardAfterTheCommandEndedIsNotSettledByALaterCommand(): void
    {
        $this->addVersionToDiscard(['flex_a' => $this->flex(['token' => self::FIRST])]);
        $this->link(self::FIRST, 20);
        $this->beginCommand($this->dataHandler, 'delete');
        $this->endCommand($this->dataHandler, 'delete');

        $this->discardRow(20);
        $this->beginCommand($this->dataHandler, 'move');
        $this->endCommand($this->dataHandler, 'move');

        self::assertSame([self::FIRST], array_keys($this->secrets));
    }

    #[Test]
    public function aDiscardAfterANestedCommandEndedBelongsToTheOuterOne(): void
    {
        $this->addVersionToDiscard(['flex_a' => $this->flex(['token' => self::FIRST])]);
        $this->link(self::FIRST, 20);
        $this->beginCommand($this->dataHandler, 'delete');
        $this->beginCommand($this->dataHandler, 'delete');
        $this->endCommand($this->dataHandler, 'delete');

        $this->discardRow(20);
        $this->endCommand($this->dataHandler, 'delete');

        self::assertSame([], $this->secrets);
    }

    /**
     * @return iterable<string, array{bool, string}>
     */
    public static function endsOfACommandThatThrew(): iterable
    {
        foreach ([true, false] as $nested) {
            $position = $nested ? 'inside' : 'before';
            yield $position . ' the running command, next command map' => [$nested, 'processCmdmap_beforeStart'];
            yield $position . ' the running command, end of its command map' => [$nested, 'processCmdmap_afterFinish'];
        }
    }

    /**
     * Core does not say which DataHandler discards a record, so it is the one
     * whose command runs. One whose command threw does not count any more.
     */
    #[Test]
    #[DataProvider('endsOfACommandThatThrew')]
    public function aDiscardBelongsToTheRunningCommandAndNotToOneThatThrew(bool $nested, string $end): void
    {
        $this->addVersionToDiscard(['flex_a' => $this->flex(['token' => self::FIRST])]);
        $this->link(self::FIRST, 20);
        $threw = $this->createDataHandler();
        foreach ($nested ? [$this->dataHandler, $threw] : [$threw, $this->dataHandler] as $dataHandler) {
            $this->beginCommand($dataHandler, 'delete');
        }

        $end === 'processCmdmap_beforeStart' ? $this->subject->processCmdmap_beforeStart($threw) : $this->subject->processCmdmap_afterFinish($threw);
        $this->discardRow(20);
        $this->endCommand($this->dataHandler, 'delete');

        self::assertSame([], $this->secrets);
    }

    // ---- Publish ----

    #[Test]
    public function everyColumnOfAVersionThatWasNotPublishedGetsItsOwnSecretBack(): void
    {
        $this->seedPublish();

        $this->startPublish();
        self::assertSame([self::FIRST, self::SECOND], [$this->storedAt(20, 'token'), $this->storedAt(20, 'token', 'flex_b')], 'Core copies the live secrets onto the live record');
        $this->endCommand($this->dataHandler, 'version');

        self::assertSame([self::THIRD, self::FOURTH], [$this->storedAt(20, 'token'), $this->storedAt(20, 'token', 'flex_b')]);
        self::assertCount(4, $this->secrets);
        self::assertSame([], $this->editorLog);
    }

    /**
     * After a publish that threw, {@see PreparedVersionRows} puts the version
     * back before the next command on the live record or on the version.
     */
    #[Test]
    #[DataProvider('recordsOfAPublish')]
    public function aVersionWhosePublishThrewIsPutBackBeforeTheNextCommand(int $uid): void
    {
        $this->seedPublish();
        $this->startPublish();

        $this->preparedVersionRows->restoreVersion(self::TABLE, $uid);

        self::assertSame([self::THIRD, self::FOURTH], [$this->storedAt(20, 'token'), $this->storedAt(20, 'token', 'flex_b')]);
    }

    #[Test]
    public function aPublishKeepsTheLiveSecretsAndDeletesThoseOfTheVersion(): void
    {
        $this->seedPublish();
        $this->link(self::THIRD, 10);
        $this->link(self::FOURTH, 10, ['flexField' => 'flex_b']);

        $this->startPublish();
        $this->publishRows();
        $this->endCommand($this->dataHandler, 'version');

        self::assertSame([self::FIRST, self::SECOND], [$this->storedAt(10, 'token'), $this->storedAt(10, 'token', 'flex_b')]);
        self::assertSame([self::FIRST, self::SECOND], array_keys($this->secrets));
        self::assertSame([], $this->editorLog);
    }

    #[Test]
    public function aColumnThatCannotBePutBackIsReportedAndTheNextOneIsPutBack(): void
    {
        $this->seedPublish();

        $this->startPublish();
        $this->unwritableColumns = ['flex_a'];
        $this->endCommand($this->dataHandler, 'version');

        self::assertSame(self::FOURTH, $this->storedAt(20, 'token', 'flex_b'));
        $this->assertServerLogNames(0, ['table' => self::TABLE, 'flexField' => 'flex_a', 'uid' => 20]);
        $this->assertEditorWasTold(20, 2, 1, $this->referenceOf(0));
    }

    #[Test]
    public function aLiveSecretIsKeptAfterASectionItemTheEditorRemoved(): void
    {
        $this->addRow(10, ['flex_a' => $this->flex([], [1 => ['key' => self::FIRST]], ['token' => self::SECOND])]);
        $this->addRow(20, ['t3ver_oid' => '10', 't3ver_wsid' => '1', 'flex_a' => $this->flex(['token' => self::THIRD])]);
        $this->secrets = [self::FIRST => 'synthetic-secret-1', self::SECOND => 'synthetic-secret-2', self::THIRD => 'synthetic-secret-3'];
        $this->link(self::FIRST, 10);
        $this->link(self::THIRD, 10);

        $this->startPublish();
        $this->publishRows();
        $this->endCommand($this->dataHandler, 'version');

        self::assertSame(self::SECOND, $this->storedAt(10, 'token'));
        self::assertSame([self::SECOND], array_keys($this->secrets), 'The secrets of the removed item and of the version are deleted');
    }

    /**
     * @return iterable<string, array{int}>
     */
    public static function recordsOfAPublish(): iterable
    {
        yield 'the live record' => [10];
        yield 'the version' => [20];
    }

    #[Test]
    #[DataProvider('recordsOfAPublish')]
    public function aColumnWithoutAValueIsSkippedAndTheNextLiveSecretIsKept(int $uid): void
    {
        $this->seedPublish();
        $this->rows[$uid]['flex_a'] = null;

        $this->startPublish();

        self::assertSame(self::SECOND, $this->storedAt(20, 'token', 'flex_b'));
        self::assertSame([], $this->editorLog);
    }

    #[Test]
    public function aPublishOfAVersionWhoseLiveRowIsGoneIsNoFailure(): void
    {
        $this->seedPublish();
        unset($this->rows[10]);

        $this->startPublish();

        self::assertSame([self::THIRD, self::FOURTH], [$this->storedAt(20, 'token'), $this->storedAt(20, 'token', 'flex_b')]);
        self::assertSame([], $this->editorLog);
    }

    #[Test]
    public function aPublishOverALiveRecordWithoutASecretNeedsNoDataStructure(): void
    {
        $this->seedPublish();
        $this->withoutStructure   = ['flex_a'];
        $this->rows[10]['flex_a'] = $this->toXml($this->flex(['token' => '']));

        $this->startPublish();

        self::assertSame(self::THIRD, $this->storedAt(20, 'token'));
        self::assertSame([], $this->editorLog);
    }

    /**
     * @return iterable<string, array{list<string>, bool}>
     */
    public static function versionsThatCannotBeCompared(): iterable
    {
        yield 'no data structure' => [['flex_a'], false];
        yield 'unreadable XML' => [[], true];
    }

    /**
     * @param list<string> $withoutStructure
     */
    #[Test]
    #[DataProvider('versionsThatCannotBeCompared')]
    public function aVersionThatCannotBeComparedWithTheLiveRecordIsReported(array $withoutStructure, bool $isBroken): void
    {
        $this->seedPublish();
        $this->withoutStructure = $withoutStructure;
        if ($isBroken) {
            $this->rows[20]['flex_a'] = self::BROKEN_XML;
        }

        $this->startPublish();

        self::assertCount(4, $this->secrets);
        $this->assertServerLogNames(0, ['table' => self::TABLE, 'uid' => 10, 'exceptionClass' => VaultException::class]);
        $this->assertEditorWasTold(10, 2, 1, $this->referenceOf(0));
    }

    // ---- Submissions ----

    /**
     * @return array<string, string>
     */
    private static function rotate(string $identifier): array
    {
        return ['value' => self::NEW_VALUE, '_vault_identifier' => $identifier, '_vault_checksum' => 'synthetic-checksum'];
    }

    /**
     * A clear with a new value.
     *
     * @return array<string, string>
     */
    private static function retype(string $identifier): array
    {
        return ['value' => self::NEW_VALUE, '_vault_identifier' => $identifier, '_vault_checksum' => ''];
    }

    /**
     * @return array<string, string>
     */
    private static function clear(string $identifier): array
    {
        return ['value' => '', '_vault_identifier' => $identifier, '_vault_checksum' => ''];
    }

    /**
     * @return array<string, string>
     */
    private function typed(string $value): array
    {
        return ['value' => $value, '_vault_identifier' => '', '_vault_checksum' => ''];
    }

    /**
     * @return array<string, mixed>
     */
    private static function synchronisedFlexForm(): array
    {
        return ['type' => 'flex', 'behaviour' => ['allowLanguageSynchronization' => true]];
    }

    /**
     * @return array<string, mixed>
     */
    private static function notTranslatableFlexForm(): array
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
    private function flex(array $elements, array $endpoints = [], array $after = []): array
    {
        $inVDef  = static fn (mixed $value): array => ['vDEF' => $value];
        $section = $endpoints === [] ? [] : ['endpoints' => ['el' => array_map(
            static fn (array $item): array => ['_TOGGLE' => '0', 'endpoint' => ['el' => array_map($inVDef, $item)]],
            $endpoints,
        )]];

        return ['data' => ['sDEF' => ['lDEF' => [...array_map($inVDef, $elements), ...$section, ...array_map($inVDef, $after)]]]];
    }

    // ---- What core does around the hook ----

    /**
     * A data map run with one record.
     *
     * @param array<string, mixed> $submitted
     */
    private function save(string|int $id, array $submitted): int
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
    private function submit(string|int $id, array $submitted): void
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
    private function writeRecord(string|int $id, array $submitted, ?int $versionUid = null): array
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

    private function beginCommand(DataHandler $dataHandler, string $command): void
    {
        $this->subject->processCmdmap_preProcess($command, self::TABLE, 42, null, $dataHandler);
    }

    private function endCommand(DataHandler $dataHandler, string $command): void
    {
        $this->subject->processCmdmap_postProcess($command, self::TABLE, 42, null, $dataHandler, false);
    }

    /**
     * @param array<array-key, mixed> $copyMap the records core has duplicated
     */
    private function copy(array $copyMap, string $command = 'copy'): void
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
    private function valueOfACopiedRecord(): mixed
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
    private function deleteRecord(int $uid, ?Closure $meanwhile = null): bool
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

    private function discard(int $uid): void
    {
        $this->beginCommand($this->dataHandler, 'delete');
        $this->discardRow($uid);
        $this->endCommand($this->dataHandler, 'delete');
    }

    private function discardRow(int $uid): void
    {
        $this->subject->processCmdmap_discardAction(self::TABLE, $uid, $this->rows[$uid]);
        unset($this->rows[$uid]);
    }

    private function startPublish(): void
    {
        $this->subject->processCmdmap_preProcess('version', self::TABLE, '10', ['action' => 'swap', 'swapWith' => '20'], $this->dataHandler);
    }

    private function publishRows(): void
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
    private function addRow(int $uid, array $columns): void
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
    private function seedVersion(string $live, string $version): void
    {
        $this->backendUser->workspace = 1;
        $this->addRow(10, ['flex_a' => $this->flex(['token' => $live])]);
        $this->addRow(20, ['t3ver_oid' => '10', 't3ver_wsid' => '1', 'flex_a' => $this->flex(['token' => $version])]);
    }

    private function seedTranslationOfAForbiddenParent(): void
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
    private function addVersionToDiscard(array $columns): void
    {
        $this->backendUser->workspace = 1;
        $this->addRow(20, ['t3ver_oid' => '10', 't3ver_wsid' => '1', ...$columns]);
    }

    /**
     * A secret that exists, with the record link of a FlexForm field.
     *
     * @param array<string, mixed> $link
     */
    private function link(string $identifier, int $uid, array $link = []): void
    {
        $this->secrets[$identifier] ??= 'synthetic-secret';
        $this->links[$identifier] = [...['source' => SecretRecordLink::SOURCE_FLEXFORM_FIELD, 'table' => self::TABLE, 'flexField' => 'flex_a', 'uid' => $uid], ...$link];
    }

    private function secretOf(string $identifier): ?string
    {
        return $this->secrets[$identifier] ?? null;
    }

    private function seedPublish(): void
    {
        $this->addRow(10, ['flex_a' => $this->flex(['token' => self::FIRST]), 'flex_b' => $this->flex(['token' => self::SECOND])]);
        $this->addRow(20, ['t3ver_oid' => '10', 't3ver_wsid' => '1', 'flex_a' => $this->flex(['token' => self::THIRD]), 'flex_b' => $this->flex(['token' => self::FOURTH])]);
        $this->secrets = [self::FIRST => 'synthetic-secret-1', self::SECOND => 'synthetic-secret-2', self::THIRD => 'synthetic-secret-3', self::FOURTH => 'synthetic-secret-4'];
    }

    /**
     * @param string $path an element, or "endpoints/<item>/<element>"
     */
    private function storedAt(int $uid, string $path, string $column = 'flex_a'): string
    {
        $value = $this->valueAt(GeneralUtility::xml2arrayProcess(self::text($this->rows[$uid][$column] ?? null)), $path);
        self::assertIsString($value);

        return $value;
    }

    private function valueAt(mixed $flex, string $path): mixed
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

    private static function text(mixed $value): string
    {
        return is_scalar($value) ? (string) $value : '';
    }

    /**
     * @param array<array-key, mixed> $node
     */
    private function toXml(array $node, string $tag = 'T3FlexForms'): string
    {
        $xml = '';
        foreach ($node as $key => $value) {
            $open = 'node index="' . $key . '"';
            $xml .= is_array($value) ? $this->toXml($value, $open) : '<' . $open . '>' . htmlspecialchars(self::text($value)) . '</node>';
        }

        return '<' . $tag . '>' . $xml . '</' . explode(' ', $tag)[0] . '>';
    }

    // ---- Reports ----

    private function assertHoldsACloneOf(string $source, int $uid, string $path, string $column = 'flex_a'): void
    {
        $clone = $this->storedAt($uid, $path, $column);
        self::assertNotSame($source, $clone, $path);
        self::assertSame($this->secrets[$source], $this->secretOf($clone), $path);
        self::assertSame($source, $this->links[$clone]['copied_from'] ?? null, $path);
    }

    /**
     * One entry in the log the editor sees, for the record, with these parts.
     */
    private function assertEditorWasTold(int $uid, int $action, int $error, string ...$fragments): void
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
    private function assertOneFlashMessage(string ...$fragments): void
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

    private function assertNoSecretOrCauseIsShown(string $message): void
    {
        self::assertStringNotContainsString('synthetic-secret', $message);
        self::assertStringNotContainsString('synthetic-cause', $message);
        self::assertStringNotContainsString('synthetic-secret', (string) json_encode($this->serverLog));
    }

    /**
     * @param array<string, mixed> $expected
     */
    private function assertServerLogNames(int $entry, array $expected): void
    {
        self::assertArrayHasKey($entry, $this->serverLog);
        foreach ($expected as $key => $value) {
            self::assertSame($value, $this->serverLog[$entry][$key] ?? null, $key);
        }
    }

    /**
     * The reference under which the server log holds the cause.
     */
    private function referenceOf(int $entry): string
    {
        $reference = self::text($this->serverLog[$entry]['reference'] ?? null);
        self::assertNotSame('', $reference);

        return $reference;
    }

    // ---- Test doubles ----

    /**
     * @param array<string, array<string, mixed>> $columns configurations that replace or precede the default ones
     */
    private function mockColumns(array $columns = []): void
    {
        $this->mockTcaSchemaForTable(self::TABLE, $columns + ['title' => ['type' => 'input'], 'flex_a' => ['type' => 'flex'], 'flex_b' => ['type' => 'flex']]);
    }

    private function createDataHandler(): DataHandler
    {
        $dataHandler          = self::createStub(DataHandler::class);
        $dataHandler->BE_USER = $this->backendUser;
        $dataHandler->method('log')->willReturnCallback(function (string $table, int $uid, int $action, mixed $unused, int $error, string $message): int {
            $this->editorLog[] = [$table, $uid, $action, $error, $message];

            return 0;
        });

        return $dataHandler;
    }

    private function createSubject(bool $emptiesTranslations = true): FlexFormVaultHook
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

    private function vaultInMemory(): VaultServiceInterface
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

    private function failWhenAsked(string $operation, string $identifier): void
    {
        if ($this->vaultFailure instanceof Closure) {
            ($this->vaultFailure)($operation, $identifier);
        }
    }

    private function requireSecret(string $identifier): void
    {
        if (!isset($this->secrets[$identifier])) {
            throw SecretNotFoundException::forIdentifier($identifier);
        }
    }

    /**
     * Like core, it finds no data structure for a column that is no FlexForm,
     * and TYPO3 14 needs the schema for it.
     */
    private function flexFormTools(): FlexFormTools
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
            ]]]]];
        });
        $tools->method('flexArray2Xml')->willReturnCallback(fn (array $flex): string => $this->toXml($flex));

        return $tools;
    }

    /**
     * Writes to the rows that match every criterion.
     */
    private function connectionToRows(): Connection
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
    private function queryOnRows(): QueryBuilder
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
    private function resultOf(array $rows, array $columns): Result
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
    private function fulfils(array $row, array $where): bool
    {
        foreach ($where as $expression) {
            preg_match_all('/#\d+/', $expression, $names);
            if (array_filter($names[0], fn (string $name): bool => $this->conditions[$name]($row)) === []) {
                return false;
            }
        }

        return true;
    }

    private function expressions(): ExpressionBuilder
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
