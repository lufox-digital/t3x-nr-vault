<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Unit\Hook;

use Netresearch\NrVault\Adapter\VaultAdapterInterface;
use Netresearch\NrVault\Audit\AuditLogServiceInterface;
use Netresearch\NrVault\Configuration\ExtensionConfigurationInterface;
use Netresearch\NrVault\Crypto\EncryptionServiceInterface;
use Netresearch\NrVault\Exception\ConcurrentModificationException;
use Netresearch\NrVault\Exception\SecretNotFoundException;
use Netresearch\NrVault\Hook\VaultFailureReporter;
use Netresearch\NrVault\Hook\WorkspaceDiscardCleanup;
use Netresearch\NrVault\Hook\WorkspaceVersionLookup;
use Netresearch\NrVault\Http\VaultHttpClientFactoryInterface;
use Netresearch\NrVault\Security\AccessControlServiceInterface;
use Netresearch\NrVault\Service\VaultService;
use Netresearch\NrVault\Service\VaultServiceInterface;
use Netresearch\NrVault\Tests\Unit\Fixtures\SecretFixtureBuilder;
use Netresearch\NrVault\Tests\Unit\TestCase;
use Netresearch\NrVault\Utility\TranslationSharedSecretResolver;
use Netresearch\NrVault\Utility\VaultFieldResolver;
use PHPUnit\Framework\Attributes\AllowMockObjectsWithoutExpectations;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\MockObject\Stub;
use Psr\Log\LoggerInterface;
use RuntimeException;
use TYPO3\CMS\Core\DataHandling\DataHandler;
use TYPO3\CMS\Core\Information\Typo3Version;
use TYPO3\CMS\Core\Schema\TcaSchemaFactory;

use function version_compare;

/**
 * Which secrets a discard takes with it, from the rows there are, and what
 * happens when the vault refuses.
 */
#[CoversClass(WorkspaceDiscardCleanup::class)]
#[AllowMockObjectsWithoutExpectations]
final class WorkspaceDiscardCleanupRowsTest extends TestCase
{
    use WorkspaceVersionLookupRowsTrait;

    private const TABLE = 'tx_parent';

    private const CHILD = 'tx_child';

    private const PLAIN = 'tx_plain';

    private const FIELDS = ['api_key', 'api_token'];

    private const LIVE = '01937b6e-4b6c-7abc-8def-0123456789a0';

    private const DRAFT = '01937b6e-4b6c-7abc-8def-0123456789a1';

    private const SECOND = '01937b6e-4b6c-7abc-8def-0123456789a2';

    private const THIRD = '01937b6e-4b6c-7abc-8def-0123456789a3';

    protected TcaSchemaFactory&Stub $tcaSchemaFactory;

    private DataHandler&MockObject $dataHandler;

    /** @var list<string> identifiers the vault was asked to delete */
    private array $deleted = [];

    /** @var list<array{string, int, int, int, string}> table, uid, action, error and details of each entry */
    private array $logEntries = [];

    /** @var list<array<array-key, mixed>> context of each server log entry */
    private array $diagnostics = [];

    protected function setUp(): void
    {
        parent::setUp();

        $GLOBALS['TCA'][self::TABLE] = [
            'ctrl'    => ['versioningWS' => true],
            'columns' => ['children' => ['config' => ['type' => 'inline', 'foreign_table' => self::CHILD, 'foreign_field' => 'parent']]],
        ];
        $GLOBALS['TCA'][self::CHILD] = ['ctrl' => ['versioningWS' => true]];
        $GLOBALS['TCA'][self::PLAIN] = ['ctrl' => []];

        $this->tcaSchemaFactory = self::createStub(TcaSchemaFactory::class);
        $this->mockTcaSchemaForTable(self::TABLE, ['api_key' => ['renderType' => 'vaultSecret'], 'api_token' => ['renderType' => 'vaultSecret']]);
        $this->mockTcaSchemaForTable(self::CHILD, ['title' => ['type' => 'input'], 'api_key' => ['renderType' => 'vaultSecret'], 'api_token' => ['renderType' => 'vaultSecret']]);

        $this->rows        = [self::TABLE => [], self::CHILD => []];
        $this->dataHandler = $this->dataHandlerIn(1);
    }

    #[Test]
    public function theCandidatesOfEveryDiscardOfACommandAreDeleted(): void
    {
        $subject = $this->subject();

        $subject->beginCommand($this->dataHandler);
        $subject->collect(self::TABLE, 9, ['uid' => 9, 't3ver_wsid' => 1, 'api_key' => self::DRAFT, 'api_token' => self::SECOND], self::FIELDS);
        $subject->collect(self::CHILD, 9, ['uid' => 9, 't3ver_wsid' => 1, 'api_key' => self::THIRD, 'api_token' => ''], self::FIELDS);
        $subject->settle($this->dataHandler);

        self::assertSame([self::DRAFT, self::SECOND, self::THIRD], $this->deleted);
    }

    /**
     * Core may name the live record of the version it discards. The live
     * secret is not the one to delete.
     */
    #[Test]
    public function aDiscardThatNamesTheLiveRecordTakesTheSecretOfItsVersion(): void
    {
        $live                    = ['uid' => 7, 'api_key' => self::LIVE];
        $this->rows[self::TABLE] = [
            $live + ['t3ver_oid' => 0, 't3ver_wsid' => 0],
            ['uid' => 10, 't3ver_oid' => 7, 't3ver_wsid' => 2, 'api_key' => self::SECOND],
            ['uid' => 9, 't3ver_oid' => 7, 't3ver_wsid' => 1, 'api_key' => self::DRAFT],
        ];
        $subject = $this->subject();

        $subject->beginCommand($this->dataHandler);
        $subject->collect(self::TABLE, 7, $live, self::FIELDS);
        array_pop($this->rows[self::TABLE]);
        $subject->settle($this->dataHandler);

        self::assertSame([self::DRAFT], $this->deleted);
    }

    #[Test]
    public function aDiscardOfARecordWithoutAVersionTakesNothing(): void
    {
        $live                    = ['uid' => 7, 't3ver_oid' => 0, 't3ver_wsid' => 0, 'api_key' => self::LIVE];
        $this->rows[self::TABLE] = [$live];
        $subject                 = $this->subject();

        $subject->beginCommand($this->dataHandler);
        $subject->collect(self::TABLE, 7, $live, self::FIELDS);
        $this->rows[self::TABLE] = [];
        $subject->settle($this->dataHandler);

        self::assertSame([], $this->deleted);
    }

    #[Test]
    public function theEndOfACommandLeavesTheCommandsOfOtherDataHandlersRunning(): void
    {
        $inner   = $this->dataHandlerIn(1);
        $subject = $this->subject();
        $subject->beginCommand($this->dataHandler);
        $subject->beginCommand($inner);

        $subject->endCommand($this->dataHandler);

        self::assertSame($inner, $subject->innermostCommandHandler());
    }

    /**
     * A command can start another one on the same DataHandler.
     */
    #[Test]
    public function theEndOfANestedCommandLeavesTheOuterOneRunning(): void
    {
        $subject = $this->subject();
        $subject->beginCommand($this->dataHandler);
        $subject->beginCommand($this->dataHandler);

        $subject->endCommand($this->dataHandler);
        self::assertSame($this->dataHandler, $subject->innermostCommandHandler());

        $subject->endCommand($this->dataHandler);
        self::assertNull($subject->innermostCommandHandler());
    }

    #[Test]
    public function aResetLeavesTheCommandsOfOtherDataHandlersRunning(): void
    {
        $other   = $this->dataHandlerIn(1);
        $subject = $this->subject();
        $subject->beginCommand($this->dataHandler);
        $subject->beginCommand($other);

        $subject->reset($this->dataHandler);
        self::assertSame($other, $subject->innermostCommandHandler());

        $subject->reset($other);
        self::assertNull($subject->innermostCommandHandler());
    }

    /**
     * Numbers are text on some database drivers.
     *
     * @param array<string, mixed>                            $record
     * @param array{uid: int, live: int, workspace: int}|null $expected
     */
    #[Test]
    #[DataProvider('discardedRecords')]
    public function theVersionToDiscardNamesItsLiveRecordAndWorkspace(string $table, array $record, ?array $expected): void
    {
        $this->rows[self::TABLE] = [['uid' => '9', 't3ver_oid' => '7', 't3ver_wsid' => '1']];
        $subject                 = $this->subject();
        $subject->beginCommand($this->dataHandler);

        self::assertSame($expected, $subject->versionToDiscard($table, 7, $record));
    }

    /**
     * @return iterable<string, array{string, array<string, mixed>, array{uid: int, live: int, workspace: int}|null}>
     */
    public static function discardedRecords(): iterable
    {
        yield 'a live record' => [self::TABLE, ['uid' => 7, 't3ver_wsid' => 0], ['uid' => 9, 'live' => 7, 'workspace' => 1]];
        yield 'a version' => [self::TABLE, ['uid' => '10', 't3ver_oid' => '8', 't3ver_wsid' => '2'], ['uid' => 10, 'live' => 8, 'workspace' => 2]];
        yield 'a record that exists in the workspace only' => [self::TABLE, ['uid' => 10, 't3ver_oid' => 0, 't3ver_wsid' => 1], null];
        yield 'a version that does not name its live record' => [self::TABLE, ['uid' => 10, 't3ver_wsid' => 1], null];
        yield 'a version without a uid' => [self::TABLE, ['t3ver_oid' => 7, 't3ver_wsid' => 1], null];
        yield 'a version with the uid 0' => [self::TABLE, ['uid' => 0, 't3ver_oid' => 7, 't3ver_wsid' => 1], null];
        yield 'a table without versions' => [self::PLAIN, ['uid' => 10, 't3ver_oid' => 7, 't3ver_wsid' => 1], null];
    }

    #[Test]
    public function thereIsNoVersionToDiscardOutsideACommandOrWithoutAVersion(): void
    {
        $subject = $this->subject();
        self::assertNull($subject->versionToDiscard(self::TABLE, 9, ['uid' => 9, 't3ver_oid' => 7, 't3ver_wsid' => 1]));

        $subject->beginCommand($this->dataHandler);
        self::assertNull($subject->versionToDiscard(self::TABLE, 7, ['uid' => 7, 't3ver_wsid' => 0]));
    }

    /**
     * @param array<string, mixed>  $record
     * @param array<string, mixed>  $version
     * @param array<string, string> $expected
     */
    #[Test]
    #[DataProvider('placeholders')]
    public function aDeleteTakesTheSecretsOnlyThePlaceholderHolds(array $record, array $version, array $expected): void
    {
        $this->rows[self::TABLE] = [
            $version + ['uid' => 9, 't3ver_oid' => 7, 't3ver_wsid' => 1, 'api_key' => self::DRAFT, 'api_token' => self::SECOND],
            ['uid' => 20, 't3ver_oid' => 0, 't3ver_wsid' => 0, 'api_key' => self::THIRD],
        ];

        $secrets = $this->subject()->secretsOfDiscardedPlaceholder(self::TABLE, $record, self::FIELDS, $this->dataHandler);

        self::assertSame($expected, iterator_to_array($secrets));
    }

    /**
     * @return iterable<string, array{array<string, mixed>, array<string, mixed>, array<string, string>}>
     */
    public static function placeholders(): iterable
    {
        $both = ['api_key' => self::DRAFT, 'api_token' => self::SECOND];

        yield 'a delete placeholder' => [['uid' => 7, 't3ver_wsid' => 0], ['t3ver_state' => 2], $both];
        yield 'text numbers' => [['uid' => '7', 't3ver_wsid' => '0'], ['t3ver_state' => '2'], $both];
        yield 'a modified version' => [['uid' => 7], ['t3ver_state' => 0], []];
        yield 'a modified version with text numbers' => [['uid' => 7], ['t3ver_state' => '0'], []];
        yield 'a version without a state' => [['uid' => 7], [], []];
        yield 'a version with an unreadable state' => [['uid' => 7], ['t3ver_state' => 'x'], []];
        yield 'the record is a workspace row itself' => [['uid' => 7, 't3ver_wsid' => 1], ['t3ver_state' => 2], []];
        yield 'the record has no uid' => [['t3ver_wsid' => 0], ['t3ver_state' => 2], []];
        yield 'the live record shares the first secret' => [['uid' => 7, 'api_key' => self::DRAFT], ['t3ver_state' => 2], ['api_token' => self::SECOND]];
        yield 'another record holds the first secret' => [['uid' => 7], ['t3ver_state' => 2, 'api_key' => self::THIRD], ['api_token' => self::SECOND]];
        yield 'the first field is empty' => [['uid' => 7], ['t3ver_state' => 2, 'api_key' => ''], ['api_token' => self::SECOND]];
    }

    /**
     * The children go with the version core discards, which is not every
     * version of the record a delete names.
     *
     * @param array<string, mixed>       $record
     * @param list<array<string, mixed>> $versions
     */
    #[Test]
    #[DataProvider('deletesWithChildren')]
    public function aDeleteTakesTheSecretsOfTheChildrenOnlyWhenItDiscardsAVersion(string $table, array $record, array $versions, int $workspace, bool $isDiscarded): void
    {
        $this->rows[self::TABLE] = $versions;
        $this->rows[self::CHILD] = [
            ['uid' => 30, 'parent' => 7, 't3ver_wsid' => 1, 'api_key' => self::DRAFT, 'api_token' => ''],
            ['uid' => 31, 'parent' => 9, 't3ver_wsid' => 1, 'api_key' => '', 'api_token' => self::SECOND],
        ];

        $secrets = $this->subject()->secretsOfDiscardedChildren($table, $record, $this->dataHandlerIn($workspace));

        self::assertSame($isDiscarded ? [['api_key', self::DRAFT], ['api_token', self::SECOND]] : [], $this->pairs($secrets));
    }

    /**
     * @return iterable<string, array{string, array<string, mixed>, list<array<string, mixed>>, int, bool}>
     */
    public static function deletesWithChildren(): iterable
    {
        $placeholder = ['uid' => 9, 't3ver_oid' => 7, 't3ver_wsid' => 1, 't3ver_state' => 2];
        $modified    = ['t3ver_state' => 0] + $placeholder;
        $live        = ['uid' => 7, 't3ver_oid' => 0, 't3ver_wsid' => 0];

        yield 'a live record with a placeholder' => [self::TABLE, $live, [$placeholder], 1, true];
        yield 'text numbers' => [self::TABLE, ['uid' => '7', 't3ver_wsid' => '0'], [['uid' => '9', 't3ver_state' => '2'] + $placeholder], 1, true];
        yield 'a live record without a workspace column' => [self::TABLE, ['uid' => 7], [$placeholder], 1, true];
        yield 'a live record with a modified version' => [self::TABLE, $live, [$modified], 1, false];
        yield 'a live record with a modified version, as text' => [self::TABLE, $live, [['t3ver_state' => '0'] + $modified], 1, false];
        yield 'a live record whose version has no state' => [self::TABLE, $live, [['uid' => 9, 't3ver_oid' => 7, 't3ver_wsid' => 1]], 1, false];
        yield 'a live record whose version has an unreadable state' => [self::TABLE, $live, [['t3ver_state' => 'x'] + $placeholder], 1, false];
        yield 'a live record without a version' => [self::TABLE, $live, [], 1, false];
        yield 'a live record in the live workspace' => [self::TABLE, $live, [$placeholder], 0, false];
        yield 'a placeholder itself' => [self::TABLE, $placeholder, [$placeholder], 1, true];
        yield 'a placeholder itself, as text' => [self::TABLE, ['t3ver_wsid' => '1', 't3ver_state' => '2'] + $placeholder, [$placeholder], 1, true];
        yield 'a version of another workspace' => [self::TABLE, ['t3ver_wsid' => 2] + $placeholder, [$placeholder], 1, false];
        yield 'a record without a uid' => [self::TABLE, ['t3ver_wsid' => 1, 't3ver_oid' => 7, 't3ver_state' => 2], [$placeholder], 1, false];
        yield 'a record with an unreadable workspace' => [self::TABLE, ['t3ver_wsid' => 'x'] + $live, [$placeholder], 1, false];
        yield 'a table without versions' => [self::PLAIN, $placeholder, [$placeholder], 1, false];
    }

    /**
     * From 14.3.11 on a delete of the version makes core delete its live
     * record. The version stays, and so do its children.
     */
    #[Test]
    public function aVersionThatBecomesAPlaceholderKeepsItsChildren(): void
    {
        $modified                = ['uid' => 9, 't3ver_oid' => 7, 't3ver_wsid' => 1, 't3ver_state' => 0];
        $this->rows[self::TABLE] = [$modified];
        $this->rows[self::CHILD] = [['uid' => 30, 'parent' => 7, 't3ver_wsid' => 1, 'api_key' => self::DRAFT]];

        $isKept = version_compare((new Typo3Version())->getVersion(), '14.3.11', '>=');

        self::assertSame(
            $isKept ? [] : [['api_key', self::DRAFT]],
            $this->pairs($this->subject()->secretsOfDiscardedChildren(self::TABLE, $modified, $this->dataHandler)),
        );
    }

    /**
     * The rows the discard removes do not hold a secret for each other; any
     * other row does.
     */
    #[Test]
    public function aSecretThatOnlyDiscardedRowsHoldIsTaken(): void
    {
        $GLOBALS['TCA'][self::CHILD]['columns'] = ['nested' => ['config' => ['type' => 'inline', 'foreign_table' => self::TABLE, 'foreign_field' => 'parent']]];
        $placeholder                            = ['uid' => '9', 't3ver_oid' => 7, 't3ver_wsid' => 1, 't3ver_state' => 2, 'api_key' => self::THIRD];
        $this->rows[self::TABLE]                = [
            $placeholder,
            ['uid' => 50, 'parent' => 30, 't3ver_wsid' => 1, 'api_key' => self::THIRD],
        ];
        $this->rows[self::CHILD] = [
            ['uid' => 30, 'parent' => 9, 't3ver_wsid' => 1, 'api_key' => self::LIVE, 'api_token' => self::DRAFT],
            ['uid' => 31, 'parent' => 9, 't3ver_wsid' => 1, 'api_key' => self::SECOND, 'api_token' => self::DRAFT],
            ['uid' => 40, 'parent' => 8, 't3ver_wsid' => 0, 'api_key' => self::LIVE, 'api_token' => ''],
        ];

        self::assertSame([
            ['api_token', self::DRAFT],
            ['api_key', self::THIRD],
            ['api_key', self::SECOND],
            ['api_token', self::DRAFT],
        ], $this->pairs($this->subject()->secretsOfDiscardedChildren(self::TABLE, $placeholder, $this->dataHandler)));
    }

    #[Test]
    public function aDeletedSecretIsReportedAsGone(): void
    {
        self::assertTrue($this->subject()->deleteUnlessHeld($this->dataHandler, self::TABLE, 9, 'api_key', self::DRAFT, 'Publish'));
        self::assertSame([self::DRAFT], $this->deleted);
        self::assertSame([], $this->logEntries);
    }

    #[Test]
    public function aSecretThatIsGoneAlreadyIsReportedAsGone(): void
    {
        $vaultService = self::createStub(VaultServiceInterface::class);
        $vaultService->method('delete')->willThrowException(SecretNotFoundException::forIdentifier(self::DRAFT));

        self::assertTrue($this->subject($vaultService)->deleteUnlessHeld($this->dataHandler, self::TABLE, 9, 'api_key', self::DRAFT, 'Publish'));
        self::assertSame([], $this->logEntries);
    }

    #[Test]
    public function aSecretAnotherRowHoldsIsKeptUnlessThatRowIsExcluded(): void
    {
        $this->rows[self::TABLE] = [['uid' => 20, 'api_key' => self::DRAFT]];
        $subject                 = $this->subject();

        self::assertFalse($subject->deleteUnlessHeld($this->dataHandler, self::TABLE, 9, 'api_key', self::DRAFT, 'Publish'));
        self::assertSame([], $this->deleted);

        self::assertTrue($subject->deleteUnlessHeld($this->dataHandler, self::TABLE, 9, 'api_key', self::DRAFT, 'Publish', [20]));
        self::assertSame([self::DRAFT], $this->deleted);
    }

    /**
     * A lookup that fails proves nothing about the holders.
     */
    #[Test]
    public function aSecretWhoseHoldersCannotBeReadIsKeptAndReported(): void
    {
        $this->brokenTables = [self::TABLE];

        self::assertFalse($this->subject()->deleteUnlessHeld($this->dataHandler, self::TABLE, 9, 'api_key', self::DRAFT, 'Publish'));
        self::assertSame([], $this->deleted);
        $this->assertFailureIsLogged('discard_lookup', 'holders could not be checked');
    }

    /**
     * Without an expected revision a conflict is a failed delete like any other.
     */
    #[Test]
    #[DataProvider('failedDeletes')]
    public function aFailedDeleteIsReported(RuntimeException $failure): void
    {
        $vaultService = self::createStub(VaultServiceInterface::class);
        $vaultService->method('delete')->willThrowException($failure);

        self::assertFalse($this->subject($vaultService)->deleteUnlessHeld($this->dataHandler, self::TABLE, 9, 'api_key', self::DRAFT, 'Publish'));
        $this->assertFailureIsLogged('discard', 'could not be deleted');
    }

    /**
     * @return iterable<string, array{RuntimeException}>
     */
    public static function failedDeletes(): iterable
    {
        yield 'the vault refuses' => [new RuntimeException('The vault refused ' . self::DRAFT, 1798794003)];
        yield 'another write was faster' => [ConcurrentModificationException::forIdentifier(self::DRAFT)];
    }

    /**
     * A publish may delete only the secret it has read.
     */
    #[Test]
    public function aSecretIsDeletedOnlyAtTheExpectedRevision(): void
    {
        $adapter = $this->createMock(VaultAdapterInterface::class);
        $adapter->method('retrieveIncludingDisabled')->willReturn(SecretFixtureBuilder::create(self::DRAFT)->withUid(3)->buildSecret()->withRevision(4));
        $adapter->expects(self::once())->method('delete')->with(self::DRAFT);
        $subject = $this->subject($this->vaultServiceWith($adapter));

        self::assertTrue($subject->deleteUnlessHeld($this->dataHandler, self::TABLE, 9, 'api_key', self::DRAFT, 'Publish', [], 4));

        $this->expectException(ConcurrentModificationException::class);

        $subject->deleteUnlessHeld($this->dataHandler, self::TABLE, 9, 'api_key', self::DRAFT, 'Publish', [], 3);
    }

    #[Test]
    public function aDeleteThatFailsForAnotherReasonIsReportedDespiteAnExpectedRevision(): void
    {
        $adapter = self::createStub(VaultAdapterInterface::class);
        $adapter->method('retrieveIncludingDisabled')->willThrowException(new RuntimeException('The backend is down', 1798794004));

        self::assertFalse($this->subject($this->vaultServiceWith($adapter))->deleteUnlessHeld($this->dataHandler, self::TABLE, 9, 'api_key', self::DRAFT, 'Publish', [], 4));
        $this->assertFailureIsLogged('discard', 'could not be deleted');
    }

    /**
     * A vault service of another extension knows no revision.
     */
    #[Test]
    public function aVaultServiceWithoutRevisionsIsAskedWithoutOne(): void
    {
        $arguments    = [];
        $vaultService = self::createStub(VaultServiceInterface::class);
        $vaultService->method('delete')->willReturnCallback(static function (mixed ...$passed) use (&$arguments): void {
            $arguments = $passed;
        });

        self::assertTrue($this->subject($vaultService)->deleteUnlessHeld($this->dataHandler, self::TABLE, 9, 'api_key', self::DRAFT, 'Publish', [], 4));
        self::assertSame([self::DRAFT, 'Publish'], $arguments);
    }

    private function subject(?VaultServiceInterface $vaultService = null): WorkspaceDiscardCleanup
    {
        if (!$vaultService instanceof VaultServiceInterface) {
            $vaultService = self::createStub(VaultServiceInterface::class);
            $vaultService->method('delete')->willReturnCallback(function (string $identifier): void {
                $this->deleted[] = $identifier;
            });
        }

        $logger = self::createStub(LoggerInterface::class);
        $logger->method('error')->willReturnCallback(function (string $message, array $context): void {
            $this->diagnostics[] = $context;
        });
        $pool     = $this->poolOverRows();
        $resolver = new VaultFieldResolver($vaultService, $this->tcaSchemaFactory, $logger);

        return new WorkspaceDiscardCleanup(
            $vaultService,
            new TranslationSharedSecretResolver($pool, $resolver),
            new WorkspaceVersionLookup($pool),
            new VaultFailureReporter($logger),
            $resolver,
        );
    }

    private function vaultServiceWith(VaultAdapterInterface $adapter): VaultService
    {
        $accessControl = self::createStub(AccessControlServiceInterface::class);
        $accessControl->method('canDelete')->willReturn(true);
        $accessControl->method('isGranted')->willReturn(true);

        return new VaultService(
            $adapter,
            self::createStub(EncryptionServiceInterface::class),
            $accessControl,
            self::createStub(AuditLogServiceInterface::class),
            self::createStub(ExtensionConfigurationInterface::class),
            self::createStub(VaultHttpClientFactoryInterface::class),
        );
    }

    private function dataHandlerIn(int $workspace): DataHandler&MockObject
    {
        $dataHandler                     = $this->createMock(DataHandler::class);
        $dataHandler->BE_USER            = $this->createMockBackendUser();
        $dataHandler->BE_USER->workspace = $workspace;
        $dataHandler->method('log')->willReturnCallback(
            function (string $table, int $uid, int $action, ?int $pid, int $error, string $details): int {
                $this->logEntries[] = [$table, $uid, $action, $error, $details];

                return 0;
            },
        );

        return $dataHandler;
    }

    /**
     * Two children can name the same field, so the keys are kept as values.
     *
     * @param iterable<string, string> $secrets
     *
     * @return list<array{string, string}>
     */
    private function pairs(iterable $secrets): array
    {
        $pairs = [];
        foreach ($secrets as $field => $identifier) {
            $pairs[] = [$field, $identifier];
        }

        return $pairs;
    }

    /**
     * The editor reads the field and the outcome, the server log the record.
     */
    private function assertFailureIsLogged(string $operation, string $outcome): void
    {
        self::assertCount(1, $this->diagnostics);
        $diagnostic = $this->diagnostics[0];
        self::assertSame(
            [self::TABLE, 'api_key', 9, $operation],
            [$diagnostic['table'] ?? null, $diagnostic['field'] ?? null, $diagnostic['uid'] ?? null, $diagnostic['operation'] ?? null],
        );
        self::assertIsString($diagnostic['reference'] ?? null);

        self::assertCount(1, $this->logEntries);
        [$table, $uid, $action, $error, $details] = $this->logEntries[0];
        self::assertSame([self::TABLE, 9, 3, 1], [$table, $uid, $action, $error]);
        self::assertStringContainsString('"api_key"', $details);
        self::assertStringContainsString($outcome, $details);
        self::assertStringContainsString($diagnostic['reference'], $details);
        self::assertStringNotContainsString(self::DRAFT, $details);
    }
}
