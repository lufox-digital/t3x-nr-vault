<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Unit\Hook;

use ArrayObject;
use Doctrine\DBAL\Result;
use Exception;
use Netresearch\NrVault\Domain\Dto\SecretDetails;
use Netresearch\NrVault\Domain\Dto\SecretRecordLink;
use Netresearch\NrVault\Domain\Model\Secret;
use Netresearch\NrVault\Domain\Repository\SecretRepositoryInterface;
use Netresearch\NrVault\Exception\SecretNotFoundException;
use Netresearch\NrVault\Hook\FlexFormVaultHook;
use Netresearch\NrVault\Hook\LanguageParentHook;
use Netresearch\NrVault\Hook\PreparedVersionRows;
use Netresearch\NrVault\Hook\RecordLinkFactory;
use Netresearch\NrVault\Hook\SharedSecretDecision;
use Netresearch\NrVault\Hook\VaultFailureReporter;
use Netresearch\NrVault\Hook\WorkspaceVersionLookup;
use Netresearch\NrVault\Service\VaultServiceInterface;
use Netresearch\NrVault\Tests\Unit\TestCase;
use Netresearch\NrVault\Tests\Unit\Traits\DeletedRecordCleanupTrait;
use Netresearch\NrVault\Tests\Unit\Traits\ReusedObjectIdTrait;
use Netresearch\NrVault\Utility\TranslationSharedSecretResolver;
use Netresearch\NrVault\Utility\VaultFieldResolver;
use PHPUnit\Framework\Attributes\AllowMockObjectsWithoutExpectations;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\MockObject\MockObject;
use Psr\Log\LoggerInterface;
use ReflectionClass;
use ReflectionMethod;
use RuntimeException;
use TYPO3\CMS\Core\Authentication\BackendUserAuthentication;
use TYPO3\CMS\Core\Configuration\FlexForm\FlexFormTools;
use TYPO3\CMS\Core\Database\Connection;
use TYPO3\CMS\Core\Database\ConnectionPool;
use TYPO3\CMS\Core\Database\Query\QueryBuilder;
use TYPO3\CMS\Core\DataHandling\DataHandler;
use TYPO3\CMS\Core\Messaging\FlashMessageService;
use TYPO3\CMS\Core\Schema\TcaSchemaFactory;
use TYPO3\CMS\Core\Utility\ArrayUtility;
use WeakReference;

/**
 * The workspace paths of the FlexForm hook: a publish keeps the live secret, a
 * publish or a discard deletes the secret of the version that nothing holds
 * any more, and only when its record link names that record.
 */
#[CoversClass(FlexFormVaultHook::class)]
#[AllowMockObjectsWithoutExpectations]
final class FlexFormWorkspaceSecretTest extends TestCase
{
    use DeletedRecordCleanupTrait;
    use ReusedObjectIdTrait;

    private const TABLE = 'tx_flex_workspace_probe';

    private const LIVE_UID = 10;

    private const VERSION_UID = 20;

    private const LIVE_IDENTIFIER = '01937b6e-4b6c-7abc-8def-0123456789ab';

    private const VERSION_IDENTIFIER = '01234567-89ab-7cde-8f01-23456789abcd';

    protected TcaSchemaFactory&MockObject $tcaSchemaFactory;

    private ConnectionPool&MockObject $connectionPool;

    private Connection&MockObject $connection;

    private VaultServiceInterface&MockObject $vault;

    private DataHandler&MockObject $dataHandler;

    private FlexFormVaultHook $subject;

    /** @var list<string> */
    private array $deleted = [];

    /** @var list<string> */
    private array $logged = [];

    /** @var ArrayObject<int, string> */
    private ArrayObject $updates;

    /** @var array<int, array<string, mixed>> */
    private array $rows = [];

    /** @var array<string, array<string, mixed>> */
    private array $links = [];

    private bool $versionRowExists = true;

    private int $embeddedCount = 0;

    /** @var array<string, mixed>|null */
    private ?array $versionRow = null;

    protected function setUp(): void
    {
        parent::setUp();
        $this->updates          = new ArrayObject();
        $this->tcaSchemaFactory = $this->createMock(TcaSchemaFactory::class);
        $this->connectionPool   = $this->createMock(ConnectionPool::class);
        $this->connection       = $this->createMock(Connection::class);
        $this->vault            = $this->createMock(VaultServiceInterface::class);
        $this->dataHandler      = $this->createMock(DataHandler::class);
        $this->mockTcaSchemaForTable(self::TABLE, ['flex_a' => ['type' => 'flex']]);
        $GLOBALS['TCA'][self::TABLE]['ctrl'] = ['versioningWS' => true];
        $backendUser                         = self::createStub(BackendUserAuthentication::class);
        $backendUser->workspace              = 1;
        $this->dataHandler->BE_USER          = $backendUser;
        $this->vault->method('exists')->willReturn(true);
        $this->vault->method('delete')->willReturnCallback(function (string $identifier): void {
            $this->deleted[] = $identifier;
        });
        $this->vault->method('getMetadata')->willReturnCallback(function (string $identifier): SecretDetails {
            return SecretDetails::fromSecret(new Secret(identifier: $identifier, metadata: $this->links[$identifier] ?? []));
        });
        $this->dataHandler->method('log')->willReturnCallback(function (string $table, int $uid, int $action, mixed $recuid, int $status, string $message): int {
            $this->logged[] = $message;

            return 0;
        });
        $this->connection->method('update')->willReturnCallback(/** @param array<string, mixed> $changes */
            function (string $table, array $changes): int {
                $written         = $changes['flex_a'] ?? '';
                $this->updates[] = is_string($written) ? $written : '';

                return 1;
            },
        );
        $this->connectionPool->method('getConnectionForTable')->willReturn($this->connection);
        $this->connectionPool->method('getQueryBuilderForTable')->willReturnCallback(fn (): QueryBuilder => $this->queryReturningRows());
        $this->subject = $this->createSubject();
    }

    protected function tearDown(): void
    {
        unset($GLOBALS['TCA'][self::TABLE]);
        parent::tearDown();
    }

    #[Test]
    public function publishingKeepsTheLiveSecretAndRestoresTheVersionWhenCoreLeftItAlone(): void
    {
        $this->seedPublish();

        $this->subject->processCmdmap_preProcess('version', self::TABLE, self::LIVE_UID, ['action' => 'swap', 'swapWith' => self::VERSION_UID], $this->dataHandler);

        self::assertSame(['xml:' . self::LIVE_IDENTIFIER], $this->updates->getArrayCopy(), 'The version must carry the live identifier before core copies it');

        $this->subject->processCmdmap_postProcess('version', self::TABLE, self::LIVE_UID, [], $this->dataHandler, false);

        self::assertSame($this->flexXml(self::VERSION_IDENTIFIER), $this->updates[1] ?? null, 'A version core did not publish gets its XML back');
        self::assertSame([], $this->deleted, 'Nothing is deleted while the version row exists');
    }

    #[Test]
    public function aSecretTheVersionHeldIsDeletedWhenCorePublishedItAndItsLinkNamesTheLiveRecord(): void
    {
        $this->seedPublish();
        $this->links[self::VERSION_IDENTIFIER] = $this->link(self::LIVE_UID);

        $this->subject->processCmdmap_preProcess('version', self::TABLE, self::LIVE_UID, ['action' => 'publish', 'swapWith' => self::VERSION_UID], $this->dataHandler);
        $this->versionRowExists = false;
        $this->subject->processCmdmap_postProcess('version', self::TABLE, self::LIVE_UID, [], $this->dataHandler, false);

        self::assertSame([self::VERSION_IDENTIFIER], $this->deleted);
    }

    #[Test]
    public function aSecretLinkedToAnotherRecordIsNotDeletedAndTheSkipIsLogged(): void
    {
        $this->seedPublish();
        $this->links[self::VERSION_IDENTIFIER] = $this->link(999);

        $this->subject->processCmdmap_preProcess('version', self::TABLE, self::LIVE_UID, ['action' => 'swap', 'swapWith' => self::VERSION_UID], $this->dataHandler);
        $this->versionRowExists = false;
        $this->subject->processCmdmap_postProcess('version', self::TABLE, self::LIVE_UID, [], $this->dataHandler, false);

        self::assertSame([], $this->deleted);
        self::assertCount(1, $this->logged);
        self::assertStringContainsString('was kept', $this->logged[0]);
    }

    #[Test]
    public function aSecretAnotherRowStillHoldsIsNotDeleted(): void
    {
        $this->seedPublish();
        $this->links[self::VERSION_IDENTIFIER] = $this->link(self::LIVE_UID);
        $this->embeddedCount                   = 1;

        $this->subject->processCmdmap_preProcess('version', self::TABLE, self::LIVE_UID, ['action' => 'swap', 'swapWith' => self::VERSION_UID], $this->dataHandler);
        $this->versionRowExists = false;
        $this->subject->processCmdmap_postProcess('version', self::TABLE, self::LIVE_UID, [], $this->dataHandler, false);

        self::assertSame([], $this->deleted);
    }

    #[Test]
    public function aSecretThatIsGoneAlreadyEndsTheSettleQuietly(): void
    {
        $this->seedPublish();
        $vault = $this->createMock(VaultServiceInterface::class);
        $vault->method('exists')->willReturn(true);
        $vault->method('getMetadata')->willThrowException(new SecretNotFoundException('gone', 1792483299));
        $subject = $this->createSubject($vault);

        $subject->processCmdmap_preProcess('version', self::TABLE, self::LIVE_UID, ['action' => 'swap', 'swapWith' => self::VERSION_UID], $this->dataHandler);
        $this->versionRowExists = false;
        $subject->processCmdmap_postProcess('version', self::TABLE, self::LIVE_UID, [], $this->dataHandler, false);

        self::assertSame([], $this->logged);
    }

    #[Test]
    public function aFailingDeleteIsLoggedOnTheDataHandler(): void
    {
        $this->seedPublish();
        $this->links[self::VERSION_IDENTIFIER] = $this->link(self::LIVE_UID);
        $vault                                 = $this->createMock(VaultServiceInterface::class);
        $vault->method('exists')->willReturn(true);
        $vault->method('getMetadata')->willReturn(SecretDetails::fromSecret(new Secret(identifier: self::VERSION_IDENTIFIER, metadata: $this->link(self::LIVE_UID))));
        $vault->method('delete')->willThrowException(new RuntimeException('synthetic failure'));
        $subject = $this->createSubject($vault);

        $subject->processCmdmap_preProcess('version', self::TABLE, self::LIVE_UID, ['action' => 'swap', 'swapWith' => self::VERSION_UID], $this->dataHandler);
        $this->versionRowExists = false;
        $subject->processCmdmap_postProcess('version', self::TABLE, self::LIVE_UID, [], $this->dataHandler, false);

        self::assertCount(1, $this->logged);
        self::assertStringContainsString('Vault error for a workspace FlexForm secret', $this->logged[0]);
    }

    #[Test]
    public function aFailingSettleWriteIsLoggedAndTheOtherVersionsStillSettle(): void
    {
        $this->seedPublish();
        $connection = $this->createMock(Connection::class);
        $connection->method('update')->willThrowException(new RuntimeException('synthetic failure'));
        $pool = $this->createMock(ConnectionPool::class);
        $pool->method('getQueryBuilderForTable')->willReturnCallback(fn (): QueryBuilder => $this->queryReturningRows());
        $pool->method('getConnectionForTable')->willReturnOnConsecutiveCalls($this->connection, $connection);
        $subject = $this->createSubject(connectionPool: $pool);

        $subject->processCmdmap_preProcess('version', self::TABLE, self::LIVE_UID, ['action' => 'swap', 'swapWith' => self::VERSION_UID], $this->dataHandler);
        $subject->processCmdmap_postProcess('version', self::TABLE, self::LIVE_UID, [], $this->dataHandler, false);

        self::assertCount(1, $this->logged);
    }

    /**
     * @return iterable<string, array{string, mixed, bool}>
     */
    public static function commandsThatKeepNothing(): iterable
    {
        yield 'another action' => ['version', ['action' => 'flush', 'swapWith' => self::VERSION_UID], true];
        yield 'no swap target' => ['version', ['action' => 'swap'], true];
        yield 'the live record itself' => ['version', ['action' => 'swap', 'swapWith' => self::LIVE_UID], true];
        yield 'not a version command' => ['delete', ['action' => 'swap', 'swapWith' => self::VERSION_UID], true];
        yield 'a value that is no array' => ['version', 'swap', true];
    }

    #[Test]
    #[DataProvider('commandsThatKeepNothing')]
    public function aCommandThatIsNoPublishWritesNothing(string $command, mixed $value, bool $expectNoWrite): void
    {
        $this->seedPublish();

        $this->subject->processCmdmap_preProcess($command, self::TABLE, self::LIVE_UID, $value, $this->dataHandler);

        self::assertSame($expectNoWrite, $this->updates->count() === 0);
    }

    #[Test]
    public function aVersionOfAnotherLiveRecordIsLeftAlone(): void
    {
        $this->seedPublish(versionOid: 999);

        $this->subject->processCmdmap_preProcess('version', self::TABLE, self::LIVE_UID, ['action' => 'swap', 'swapWith' => self::VERSION_UID], $this->dataHandler);

        self::assertCount(0, $this->updates);
    }

    #[Test]
    public function aLiveRecordWithoutASecretIsLeftAlone(): void
    {
        $this->seedPublish();
        $this->rows[self::LIVE_UID]['flex_a'] = $this->flexXml('plain value');

        $this->subject->processCmdmap_preProcess('version', self::TABLE, self::LIVE_UID, ['action' => 'swap', 'swapWith' => self::VERSION_UID], $this->dataHandler);

        self::assertCount(0, $this->updates);
    }

    #[Test]
    public function aVersionThatHoldsTheLiveSecretAlreadyIsLeftAlone(): void
    {
        $this->seedPublish();
        $this->rows[self::VERSION_UID]['flex_a'] = $this->rows[self::LIVE_UID]['flex_a'];

        $this->subject->processCmdmap_preProcess('version', self::TABLE, self::LIVE_UID, ['action' => 'swap', 'swapWith' => self::VERSION_UID], $this->dataHandler);

        self::assertCount(0, $this->updates);
    }

    #[Test]
    public function aVersionWithAnEmptyColumnGetsTheLiveSecretAndDeletesNothingLater(): void
    {
        $this->seedPublish();
        $this->rows[self::VERSION_UID]['flex_a'] = '';

        $this->subject->processCmdmap_preProcess('version', self::TABLE, self::LIVE_UID, ['action' => 'swap', 'swapWith' => self::VERSION_UID], $this->dataHandler);
        $this->versionRowExists = false;
        $this->subject->processCmdmap_postProcess('version', self::TABLE, self::LIVE_UID, [], $this->dataHandler, false);

        self::assertSame(['xml:' . self::LIVE_IDENTIFIER], $this->updates->getArrayCopy());
        self::assertSame([], $this->deleted);
    }

    #[Test]
    public function aPublishWhoseRowsCannotBeComparedIsLogged(): void
    {
        $this->seedPublish();
        $tools = self::createStub(FlexFormTools::class);
        $tools->method('getDataStructureIdentifier')->willThrowException(new Exception('no structure'));
        $subject = $this->createSubject(flexFormTools: $tools);

        $subject->processCmdmap_preProcess('version', self::TABLE, self::LIVE_UID, ['action' => 'swap', 'swapWith' => self::VERSION_UID], $this->dataHandler);

        self::assertCount(0, $this->updates);
        self::assertCount(1, $this->logged);
    }

    #[Test]
    public function aLookupThatFailsOnPublishIsLogged(): void
    {
        $pool = $this->createMock(ConnectionPool::class);
        $pool->method('getQueryBuilderForTable')->willThrowException(new RuntimeException('synthetic failure'));
        $subject = $this->createSubject(connectionPool: $pool);

        $subject->processCmdmap_preProcess('version', self::TABLE, self::LIVE_UID, ['action' => 'swap', 'swapWith' => self::VERSION_UID], $this->dataHandler);

        self::assertCount(1, $this->logged);
    }

    #[Test]
    public function discardingAVersionDeletesTheSecretOnlyItHeld(): void
    {
        $this->links[self::VERSION_IDENTIFIER] = $this->link(self::VERSION_UID);

        $this->discard(['uid' => self::VERSION_UID, 't3ver_wsid' => 1, 't3ver_oid' => self::LIVE_UID, 'flex_a' => $this->flexXml(self::VERSION_IDENTIFIER)]);

        self::assertSame([self::VERSION_IDENTIFIER], $this->deleted);
    }

    #[Test]
    public function discardingByTheLiveUidFindsTheVersionOfTheUsersWorkspace(): void
    {
        $this->links[self::VERSION_IDENTIFIER] = $this->link(self::VERSION_UID);
        $this->versionRow                      = ['uid' => self::VERSION_UID, 't3ver_wsid' => 1, 't3ver_oid' => self::LIVE_UID, 'flex_a' => $this->flexXml(self::VERSION_IDENTIFIER)];

        $this->discard(['uid' => self::LIVE_UID, 't3ver_wsid' => 0, 'flex_a' => $this->flexXml(self::LIVE_IDENTIFIER)]);

        self::assertSame([self::VERSION_IDENTIFIER], $this->deleted);
    }

    #[Test]
    public function discardingALiveRecordWithoutAVersionDeletesNothing(): void
    {
        $this->discard(['uid' => self::LIVE_UID, 't3ver_wsid' => 0, 'flex_a' => $this->flexXml(self::LIVE_IDENTIFIER)]);

        self::assertSame([], $this->deleted);
    }

    #[Test]
    public function discardingAVersionKeepsASecretLinkedToAnotherRecord(): void
    {
        $this->links[self::VERSION_IDENTIFIER] = $this->link(999);

        $this->discard(['uid' => self::VERSION_UID, 't3ver_wsid' => 1, 't3ver_oid' => self::LIVE_UID, 'flex_a' => $this->flexXml(self::VERSION_IDENTIFIER)]);

        self::assertSame([], $this->deleted);
        self::assertCount(1, $this->logged);
    }

    #[Test]
    public function aSecretOfADiscardedVersionIsLinkedToTheLiveUidAsWell(): void
    {
        $this->links[self::VERSION_IDENTIFIER] = $this->link(self::LIVE_UID);

        $this->discard(['uid' => self::VERSION_UID, 't3ver_wsid' => 1, 't3ver_oid' => self::LIVE_UID, 'flex_a' => $this->flexXml(self::VERSION_IDENTIFIER)]);

        self::assertSame([self::VERSION_IDENTIFIER], $this->deleted);
    }

    /**
     * @return iterable<string, array{array<string, mixed>}>
     */
    public static function recordsThatCollectNothing(): iterable
    {
        yield 'no uid' => [['t3ver_wsid' => 1, 'flex_a' => '<x/>']];
        yield 'a column that is no string' => [['uid' => self::VERSION_UID, 't3ver_wsid' => 1, 'flex_a' => null]];
        yield 'a column without a secret' => [['uid' => self::VERSION_UID, 't3ver_wsid' => 1, 'flex_a' => '<T3FlexForms/>']];
    }

    /**
     * @param array<string, mixed> $record
     */
    #[Test]
    #[DataProvider('recordsThatCollectNothing')]
    public function aRecordWithoutASecretToCollectDeletesNothing(array $record): void
    {
        $this->discard($record);

        self::assertSame([], $this->deleted);
        self::assertSame([], $this->logged);
    }

    #[Test]
    public function aVersionWhosePositionsCannotBeLocatedKeepsItsSecretsAndLogs(): void
    {
        $tools = self::createStub(FlexFormTools::class);
        $tools->method('getDataStructureIdentifier')->willThrowException(new Exception('no structure'));
        $subject = $this->createSubject(flexFormTools: $tools);

        $this->discard(['uid' => self::VERSION_UID, 't3ver_wsid' => 1, 't3ver_oid' => self::LIVE_UID, 'flex_a' => $this->flexXml(self::VERSION_IDENTIFIER)], $subject);

        self::assertSame([], $this->deleted);
        self::assertCount(1, $this->logged);
    }

    #[Test]
    public function aDiscardOutsideACommandOrOfATableWithoutVersionsCollectsNothing(): void
    {
        $record                                = ['uid' => self::VERSION_UID, 't3ver_wsid' => 1, 't3ver_oid' => self::LIVE_UID, 'flex_a' => $this->flexXml(self::VERSION_IDENTIFIER)];
        $this->links[self::VERSION_IDENTIFIER] = $this->link(self::VERSION_UID);

        $this->subject->processCmdmap_discardAction(self::TABLE, self::VERSION_UID, $record);
        $this->subject->processCmdmap_preProcess('delete', self::TABLE, self::VERSION_UID, null, $this->dataHandler);
        $GLOBALS['TCA'][self::TABLE]['ctrl']['versioningWS'] = false;
        $this->subject->processCmdmap_preProcess('delete', self::TABLE, self::VERSION_UID, null, $this->dataHandler);
        $this->subject->processCmdmap_discardAction(self::TABLE, self::VERSION_UID, $record);
        $this->subject->processCmdmap_postProcess('delete', self::TABLE, self::VERSION_UID, null, $this->dataHandler, false);

        self::assertSame([], $this->deleted);
    }

    #[Test]
    public function whatACommandThatThrewLeftBehindIsDroppedWhenTheCommandMapEnds(): void
    {
        $this->links[self::VERSION_IDENTIFIER] = $this->link(self::VERSION_UID);
        $this->subject->processCmdmap_preProcess('delete', self::TABLE, self::VERSION_UID, null, $this->dataHandler);
        $this->subject->processCmdmap_discardAction(self::TABLE, self::VERSION_UID, ['uid' => self::VERSION_UID, 't3ver_wsid' => 1, 't3ver_oid' => self::LIVE_UID, 'flex_a' => $this->flexXml(self::VERSION_IDENTIFIER)]);

        $this->subject->processCmdmap_afterFinish($this->dataHandler);
        $this->subject->processCmdmap_postProcess('delete', self::TABLE, self::VERSION_UID, null, $this->dataHandler, false);

        self::assertSame([], $this->deleted);
    }

    #[Test]
    public function aPublishWithoutALiveRowIsLeftAlone(): void
    {
        $this->seedPublish();
        unset($this->rows[self::LIVE_UID]);

        $this->subject->processCmdmap_preProcess('version', self::TABLE, self::LIVE_UID, ['action' => 'swap', 'swapWith' => self::VERSION_UID], $this->dataHandler);

        self::assertCount(0, $this->updates);
    }

    /**
     * @return iterable<string, array{string|null, string, string|null, bool}>
     */
    public static function liveIdentifiers(): iterable
    {
        yield 'the submitted value is the live identifier' => [self::LIVE_IDENTIFIER, self::LIVE_IDENTIFIER, self::VERSION_IDENTIFIER, true];
        yield 'the stored value is the live identifier' => [self::LIVE_IDENTIFIER, self::VERSION_IDENTIFIER, self::LIVE_IDENTIFIER, true];
        yield 'the live position is unreadable' => [null, self::VERSION_IDENTIFIER, self::VERSION_IDENTIFIER, true];
        yield 'the live record holds none there' => ['', self::VERSION_IDENTIFIER, null, false];
        yield 'neither value is the live identifier' => [self::LIVE_IDENTIFIER, self::VERSION_IDENTIFIER, self::VERSION_IDENTIFIER, false];
    }

    #[Test]
    #[DataProvider('liveIdentifiers')]
    public function aWriteIsRefusedOnlyWhereTheSharedLiveSecretIsAtStake(?string $live, string $submitted, ?string $stored, bool $refused): void
    {
        $fieldData = ['vDEF' => $submitted];

        $result = $this->callPrivate('refusesWorkspaceChange', [&$fieldData, self::TABLE, self::VERSION_UID, 'flex_a', 'sDEF/secret0', $submitted, static fn (): ?string => $stored, static fn (): ?string => $live, $this->dataHandler]);

        self::assertSame($refused, $result);
        self::assertSame($refused ? ($stored ?? '') : $submitted, $fieldData['vDEF']);
        self::assertCount($refused ? 1 : 0, $this->logged);
    }

    #[Test]
    public function aWriteInTheLiveWorkspaceIsNeverRefused(): void
    {
        $fieldData                             = ['vDEF' => self::LIVE_IDENTIFIER];
        $this->dataHandler->BE_USER->workspace = 0;

        $result = $this->callPrivate('refusesWorkspaceChange', [&$fieldData, self::TABLE, self::LIVE_UID, 'flex_a', 'sDEF/secret0', self::LIVE_IDENTIFIER, static fn (): string => self::LIVE_IDENTIFIER, static fn (): string => self::LIVE_IDENTIFIER, $this->dataHandler]);

        self::assertFalse($result);
    }

    #[Test]
    public function aNewRecordHasNoLiveFlexFormToRead(): void
    {
        self::assertSame([], $this->callPrivate('liveFlexArray', [self::TABLE, 'NEW1', 'flex_a']));
    }

    #[Test]
    public function aLiveReadThatFailsIsNotTakenForAnEmptyValue(): void
    {
        $pool = $this->createMock(ConnectionPool::class);
        $pool->method('getConnectionForTable')->willThrowException(new RuntimeException('synthetic failure'));
        $pool->method('getQueryBuilderForTable')->willThrowException(new RuntimeException('synthetic failure'));
        $subject = $this->createSubject(connectionPool: $pool);

        self::assertNull($this->callPrivate('liveFlexArray', [self::TABLE, self::VERSION_UID, 'flex_a'], $subject));
    }

    #[Test]
    public function aSectionItemTheVersionRemovedDoesNotComeBackOnPublish(): void
    {
        $this->rows = [
            self::LIVE_UID    => ['uid' => self::LIVE_UID, 't3ver_oid' => 0, 'flex_a' => $this->sectionXml(self::LIVE_IDENTIFIER)],
            self::VERSION_UID => ['uid' => self::VERSION_UID, 't3ver_oid' => self::LIVE_UID, 'flex_a' => $this->sectionXml(null)],
        ];
        $this->links[self::LIVE_IDENTIFIER] = $this->link(self::LIVE_UID);
        $subject                            = $this->createSubject(flexFormTools: $this->sectionFlexTools());

        $subject->processCmdmap_preProcess('version', self::TABLE, self::LIVE_UID, ['action' => 'swap', 'swapWith' => self::VERSION_UID], $this->dataHandler);
        $this->versionRowExists = false;
        $subject->processCmdmap_postProcess('version', self::TABLE, self::LIVE_UID, [], $this->dataHandler, false);

        self::assertSame([], $this->updates->getArrayCopy(), 'The removed item must not be written back into the version');
        self::assertSame([self::LIVE_IDENTIFIER], $this->deleted, 'Its secret goes with the removal when no row holds it');
    }

    #[Test]
    public function aSectionItemTheVersionKeptKeepsTheLiveSecret(): void
    {
        $this->rows = [
            self::LIVE_UID    => ['uid' => self::LIVE_UID, 't3ver_oid' => 0, 'flex_a' => $this->sectionXml(self::LIVE_IDENTIFIER)],
            self::VERSION_UID => ['uid' => self::VERSION_UID, 't3ver_oid' => self::LIVE_UID, 'flex_a' => $this->sectionXml(self::VERSION_IDENTIFIER)],
        ];
        $subject = $this->createSubject(flexFormTools: $this->sectionFlexTools());

        $subject->processCmdmap_preProcess('version', self::TABLE, self::LIVE_UID, ['action' => 'swap', 'swapWith' => self::VERSION_UID], $this->dataHandler);

        self::assertSame(['xml:' . self::LIVE_IDENTIFIER], $this->updates->getArrayCopy());
    }

    #[Test]
    public function aVersionWithAnotherDataStructureIsNotWrittenInto(): void
    {
        $this->seedPublish();
        $this->links[self::LIVE_IDENTIFIER] = $this->link(self::LIVE_UID);
        $tools                              = self::createStub(FlexFormTools::class);
        $tools->method('getDataStructureIdentifier')->willReturnCallback(
            /** @param array<string, mixed> $row */
            static fn (array $configuration, string $table, string $field, array $row): string => ($row['uid'] ?? null) === self::VERSION_UID ? 'other-ds' : 'vault-ds',
        );
        $vaultStructure = ['sheets' => ['sDEF' => ['ROOT' => ['el' => ['secret0' => ['config' => ['type' => 'input', 'renderType' => 'vaultSecret']]]]]]];
        $tools->method('parseDataStructureByIdentifier')->willReturnCallback(
            static fn (string $identifier): array => $identifier === 'vault-ds' ? $vaultStructure : ['sheets' => ['sDEF' => ['ROOT' => ['el' => []]]]],
        );
        $tools->method('flexArray2Xml')->willReturn('xml:written');
        $subject = $this->createSubject(flexFormTools: $tools);

        $subject->processCmdmap_preProcess('version', self::TABLE, self::LIVE_UID, ['action' => 'swap', 'swapWith' => self::VERSION_UID], $this->dataHandler);
        $this->versionRowExists = false;
        $subject->processCmdmap_postProcess('version', self::TABLE, self::LIVE_UID, [], $this->dataHandler, false);

        self::assertSame([], $this->updates->getArrayCopy());
        self::assertSame([self::LIVE_IDENTIFIER], $this->deleted);
    }

    #[Test]
    public function aDataHandlerWhoseCommandThrewIsNotKeptAlive(): void
    {
        $dataHandler = (new ReflectionClass(DataHandler::class))->newInstanceWithoutConstructor();
        $reference   = WeakReference::create($dataHandler);
        $this->subject->processCmdmap_preProcess('delete', self::TABLE, self::VERSION_UID, null, $dataHandler);

        unset($dataHandler);
        gc_collect_cycles();

        self::assertNull($reference->get());
    }

    #[Test]
    public function whatACommandThatThrewLeftBehindIsDroppedWhenTheDataHandlerStartsTheNextCommandMap(): void
    {
        $this->links[self::VERSION_IDENTIFIER] = $this->link(self::VERSION_UID);
        $this->subject->processCmdmap_preProcess('delete', self::TABLE, self::VERSION_UID, null, $this->dataHandler);
        $this->subject->processCmdmap_discardAction(self::TABLE, self::VERSION_UID, ['uid' => self::VERSION_UID, 't3ver_wsid' => 1, 't3ver_oid' => self::LIVE_UID, 'flex_a' => $this->flexXml(self::VERSION_IDENTIFIER)]);

        $this->subject->processCmdmap_beforeStart($this->dataHandler);
        $this->subject->processCmdmap_postProcess('delete', self::TABLE, self::VERSION_UID, null, $this->dataHandler, false);

        self::assertSame([], $this->deleted);
    }

    /**
     * The version XML a publish that threw replaced, and the secrets of a
     * discard that threw, are settled by no later DataHandler with the same
     * object id.
     */
    #[Test]
    public function aNewDataHandlerSettlesNothingOfAFreedOneWithTheSameObjectId(): void
    {
        $this->seedPublish();
        $this->links[self::VERSION_IDENTIFIER] = $this->link(self::VERSION_UID);

        $reused = $this->dataHandlerWithTheObjectIdOfAFreedOne(function (DataHandler $freed): void {
            $this->subject->processCmdmap_preProcess('version', self::TABLE, self::LIVE_UID, ['action' => 'publish', 'swapWith' => self::VERSION_UID], $freed);
            $this->subject->processCmdmap_discardAction(self::TABLE, self::VERSION_UID, ['uid' => self::VERSION_UID, 't3ver_wsid' => 1, 't3ver_oid' => self::LIVE_UID, 'flex_a' => $this->flexXml(self::VERSION_IDENTIFIER)]);
        }, $this->dataHandler->BE_USER);
        self::assertSame(['xml:' . self::LIVE_IDENTIFIER], $this->updates->getArrayCopy(), 'The publish rewrote the version');

        $this->subject->processCmdmap_postProcess('move', self::TABLE, 3, 1, $reused, false);

        self::assertCount(1, $this->updates, 'The version XML is not written back');
        self::assertSame([], $this->deleted, 'No secret is deleted');
    }

    private function sectionXml(?string $identifier): string
    {
        $item = $identifier === null ? '' : '<section index="1"><itemType index="endpoint"><el index="el"><field index="token"><value index="vDEF">' . $identifier . '</value></field></el></itemType></section>';

        return '<T3FlexForms><data><sheet index="sDEF"><language index="lDEF"><field index="endpoints"><el index="el">' . $item . '</el></field></language></sheet></data></T3FlexForms>';
    }

    private function sectionFlexTools(): FlexFormTools
    {
        $tools = self::createStub(FlexFormTools::class);
        $tools->method('getDataStructureIdentifier')->willReturn('section-ds');
        $tools->method('parseDataStructureByIdentifier')->willReturn([
            'sheets' => ['sDEF' => ['ROOT' => ['el' => ['endpoints' => [
                'section' => '1',
                'el'      => ['endpoint' => ['el' => ['token' => ['config' => ['type' => 'input', 'renderType' => 'vaultSecret']]]]],
            ]]]]],
        ]);
        $tools->method('flexArray2Xml')->willReturnCallback(
            static function (array $data): string {
                $value = $data['data']['sDEF']['lDEF']['endpoints']['el'][1]['endpoint']['el']['token']['vDEF'] ?? '';

                return 'xml:' . (is_string($value) ? $value : '');
            },
        );

        return $tools;
    }

    private function seedPublish(int $versionOid = self::LIVE_UID): void
    {
        $this->rows = [
            self::LIVE_UID    => ['uid' => self::LIVE_UID, 't3ver_oid' => 0, 'flex_a' => $this->flexXml(self::LIVE_IDENTIFIER)],
            self::VERSION_UID => ['uid' => self::VERSION_UID, 't3ver_oid' => $versionOid, 'flex_a' => $this->flexXml(self::VERSION_IDENTIFIER)],
        ];
    }

    /**
     * @param array<string, mixed> $record
     */
    private function discard(array $record, ?FlexFormVaultHook $subject = null): void
    {
        $subject ??= $this->subject;
        $subject->processCmdmap_preProcess('delete', self::TABLE, self::VERSION_UID, null, $this->dataHandler);
        $subject->processCmdmap_discardAction(self::TABLE, is_numeric($record['uid'] ?? null) ? (int) $record['uid'] : self::VERSION_UID, $record);
        $subject->processCmdmap_postProcess('delete', self::TABLE, self::VERSION_UID, null, $this->dataHandler, false);
    }

    /**
     * @return array<string, mixed>
     */
    private function link(int $uid): array
    {
        return [
            'source'    => SecretRecordLink::SOURCE_FLEXFORM_FIELD,
            'table'     => self::TABLE,
            'flexField' => 'flex_a',
            'uid'       => $uid,
        ];
    }

    /**
     * @param list<mixed> $arguments
     */
    private function callPrivate(string $method, array $arguments, ?FlexFormVaultHook $subject = null): mixed
    {
        return (new ReflectionMethod(FlexFormVaultHook::class, $method))->invokeArgs($subject ?? $this->subject, $arguments);
    }

    private function flexXml(string $value): string
    {
        return '<T3FlexForms><data><sheet index="sDEF"><language index="lDEF"><field index="secret0"><value index="vDEF">' . $value . '</value></field></language></sheet></data></T3FlexForms>';
    }

    private function queryReturningRows(): QueryBuilder
    {
        $result = $this->createMock(Result::class);
        $result->method('fetchAllAssociative')->willReturnCallback(fn (): array => array_values($this->rows));
        /** @var ArrayObject<int, string> $selected */
        $selected = new ArrayObject();
        // A lookup of the uid alone asks whether core left the version row.
        $result->method('fetchAssociative')->willReturnCallback(
            fn (): array|false => $selected->getArrayCopy() === ['uid']
                ? ($this->versionRowExists ? ['uid' => self::VERSION_UID] : false)
                : $this->versionRow ?? false,
        );
        $result->method('fetchOne')->willReturnCallback(fn (): int => $this->embeddedCount);
        $query = $this->createMock(QueryBuilder::class);
        foreach (['from', 'where', 'andWhere', 'count'] as $method) {
            $query->method($method)->willReturnSelf();
        }

        $query->method('select')->willReturnCallback(static function (string ...$columns) use ($query, $selected): QueryBuilder {
            $selected->exchangeArray(array_values($columns));

            return $query;
        });

        $query->method('executeQuery')->willReturn($result);

        return $query;
    }

    private function flexTools(): FlexFormTools
    {
        $tools = self::createStub(FlexFormTools::class);
        $tools->method('getDataStructureIdentifier')->willReturn('vault-ds');
        $tools->method('parseDataStructureByIdentifier')->willReturn(
            ['sheets' => ['sDEF' => ['ROOT' => ['el' => ['secret0' => ['config' => ['type' => 'input', 'renderType' => 'vaultSecret']]]]]]],
        );
        $tools->method('flexArray2Xml')->willReturnCallback(
            static function (array $data): string {
                $value = ArrayUtility::getValueByPath($data, 'data/sDEF/lDEF/secret0/vDEF');

                return 'xml:' . (is_string($value) ? $value : '');
            },
        );

        return $tools;
    }

    private function createSubject(?VaultServiceInterface $vault = null, ?ConnectionPool $connectionPool = null, ?FlexFormTools $flexFormTools = null): FlexFormVaultHook
    {
        $vault ??= $this->vault;
        $pool = $connectionPool ?? $this->connectionPool;
        // The command map passes the DataHandler of the test through every hook call.
        $cleanup = $this->cleanupAfterCoreDeleted($vault, self::createStub(LoggerInterface::class));

        return new FlexFormVaultHook(
            $pool,
            $this->tcaSchemaFactory,
            $vault,
            $flexFormTools ?? $this->flexTools(),
            self::createStub(FlashMessageService::class),
            new VaultFailureReporter(self::createStub(LoggerInterface::class)),
            new TranslationSharedSecretResolver($pool, new VaultFieldResolver($vault, $this->tcaSchemaFactory, self::createStub(LoggerInterface::class))),
            new RecordLinkFactory($pool, $this->tcaSchemaFactory),
            $cleanup,
            new WorkspaceVersionLookup($pool),
            $this->cleanupOfReplacedSecrets($vault, self::createStub(LoggerInterface::class)),
            new PreparedVersionRows($pool, self::createStub(LoggerInterface::class), self::createStub(SecretRepositoryInterface::class)),
            new SharedSecretDecision(
                new TranslationSharedSecretResolver($pool, new VaultFieldResolver($vault, $this->tcaSchemaFactory, self::createStub(LoggerInterface::class))),
                new WorkspaceVersionLookup($pool),
                new LanguageParentHook($this->tcaSchemaFactory, $flexFormTools ?? $this->flexTools(), new VaultFailureReporter(self::createStub(LoggerInterface::class))),
            ),
        );
    }
}
