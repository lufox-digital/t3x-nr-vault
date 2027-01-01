<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Unit\Hook;

use Closure;
use Netresearch\NrVault\Adapter\VaultAdapterInterface;
use Netresearch\NrVault\Audit\AuditLogServiceInterface;
use Netresearch\NrVault\Configuration\ExtensionConfigurationInterface;
use Netresearch\NrVault\Configuration\SiteSecretNamespaceValidator;
use Netresearch\NrVault\Crypto\EncryptedData;
use Netresearch\NrVault\Crypto\EncryptionServiceInterface;
use Netresearch\NrVault\Domain\Model\Secret;
use Netresearch\NrVault\Domain\Repository\SecretRepositoryInterface;
use Netresearch\NrVault\Exception\AccessDeniedException;
use Netresearch\NrVault\Exception\ConcurrentModificationException;
use Netresearch\NrVault\Exception\MutationNotificationException;
use Netresearch\NrVault\Form\FieldWizard\VaultSecretRevision;
use Netresearch\NrVault\Hook\SecretTcaHook;
use Netresearch\NrVault\Hook\VaultFailureReporter;
use Netresearch\NrVault\Http\VaultHttpClientFactoryInterface;
use Netresearch\NrVault\Security\AccessControlServiceInterface;
use Netresearch\NrVault\Security\VaultPermission;
use Netresearch\NrVault\Service\VaultService;
use Netresearch\NrVault\Service\VaultServiceInterface;
use Netresearch\NrVault\Tests\Unit\Fixtures\SecretFixtureBuilder;
use Netresearch\NrVault\Tests\Unit\TestCase;
use PHPUnit\Framework\Attributes\AllowMockObjectsWithoutExpectations;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\MockObject\Stub;
use Psr\Log\LoggerInterface;
use RuntimeException;
use Throwable;
use TYPO3\CMS\Core\DataHandling\DataHandler;
use TYPO3\CMS\Core\Exception\SiteNotFoundException;
use TYPO3\CMS\Core\Site\Entity\Site;
use TYPO3\CMS\Core\Site\SiteFinder;

use function array_slice;
use function count;
use function is_int;

/**
 * Whole saves and commands of the record form against rows held in memory:
 * what the row, the groups, the vault and the audit trail hold afterwards, and
 * what the editor is told. {@see writeUpdate()} and {@see create()} do what
 * core does between the hook calls.
 */
#[CoversClass(SecretTcaHook::class)]
#[AllowMockObjectsWithoutExpectations]
final class SecretTcaHookRowsTest extends TestCase
{
    use WorkspaceVersionLookupRowsTrait;

    private const TABLE = 'tx_nrvault_secret';

    private const READ_GROUPS = 'tx_nrvault_secret_begroups_mm';

    private const WRITE_GROUPS = 'tx_nrvault_secret_writegroups_mm';

    private const GROUP_TABLES = ['allowed_groups' => self::READ_GROUPS, 'write_groups' => self::WRITE_GROUPS];

    private const AUDIT_FAILURE = 'audit sink down';

    private SecretTcaHook $hook;

    private AuditLogServiceInterface&Stub $auditService;

    private AccessControlServiceInterface&Stub $accessControl;

    private DataHandler&MockObject $dataHandler;

    private bool $isAdmin = true;

    private int $actorUid = 1;

    private bool $canCreate = true;

    private bool $canManagePolicy = false;

    private bool $canRotate = false;

    private ?Throwable $vaultFailure = null;

    /** @var (Closure(): void)|null what happens before an entry is written */
    private ?Closure $onAudit = null;

    /** @var list<list<string>> method and arguments of each change the vault was asked for */
    private array $vaultCalls = [];

    /** @var list<array{string, string, bool, string|null, string|null}> identifier, action, success, error and reason */
    private array $auditEntries = [];

    /** @var list<array{string, int, int, int, string}> table, uid, action, error and details of each entry */
    private array $logEntries = [];

    /** Revision of the row at the moment core writes it. */
    private mixed $revisionAtWrite = null;

    protected function setUp(): void
    {
        parent::setUp();

        $this->rows = [
            self::TABLE        => [$this->secretRow(1, 'first_key'), $this->secretRow(2, 'second_key')],
            self::READ_GROUPS  => [],
            self::WRITE_GROUPS => [],
        ];

        $vaultService = self::createStub(VaultServiceInterface::class);
        foreach (['store', 'rotate', 'delete'] as $method) {
            $vaultService->method($method)->willReturnCallback(function (mixed ...$arguments) use ($method): void {
                // A copy of each text, because the hook wipes its own value.
                $this->vaultCalls[] = [$method, ...array_map(
                    static fn (string $text): string => implode('', str_split($text)),
                    array_values(array_filter($arguments, is_string(...))),
                )];
                if ($this->vaultFailure instanceof Throwable) {
                    throw $this->vaultFailure;
                }
            });
        }

        $this->auditService = self::createStub(AuditLogServiceInterface::class);
        $this->auditService->method('log')->willReturnCallback(
            function (string $identifier, string $action, bool $success, ?string $error = null, ?string $reason = null): void {
                if ($this->onAudit instanceof Closure) {
                    ($this->onAudit)();
                }

                $this->auditEntries[] = [$identifier, $action, $success, $error, $reason];
            },
        );

        $this->accessControl = self::createStub(AccessControlServiceInterface::class);
        $this->accessControl->method('isCurrentActorAdmin')->willReturnCallback(fn (): bool => $this->isAdmin);
        $this->accessControl->method('getCurrentActorUid')->willReturnCallback(fn (): int => $this->actorUid);
        $this->accessControl->method('canCreate')->willReturn(true);
        $this->accessControl->method('canWrite')->willReturn(true);
        $this->accessControl->method('isGranted')->willReturnCallback(fn (VaultPermission $permission): bool => match ($permission) {
            VaultPermission::SecretCreate       => $this->canCreate,
            VaultPermission::SecretManagePolicy => $this->canManagePolicy,
            VaultPermission::SecretRotate       => $this->canRotate,
            default                             => false,
        });

        $this->dataHandler = $this->createMock(DataHandler::class);
        $this->dataHandler->method('log')->willReturnCallback(
            function (string $table, int $uid, int $action, ?int $pid, int $error, string $details): int {
                $this->logEntries[] = [$table, $uid, $action, $error, $details];

                return 0;
            },
        );

        $this->hook = $this->hookWith($vaultService);
    }

    #[Test]
    public function theIdentifierOfASecretStaysWhenAnEditSubmitsAnotherOne(): void
    {
        $this->save(1, ['identifier' => 'renamed_key', 'description' => 'new']);

        self::assertSame(['first_key', 'new'], [$this->row(self::TABLE, 1)['identifier'], $this->row(self::TABLE, 1)['description']]);
        $this->assertOnlyLogged(1, 2, 'identifier cannot be changed');
    }

    #[Test]
    public function anEditThatSubmitsTheSameIdentifierIsNotReported(): void
    {
        $this->save(1, ['identifier' => 'first_key', 'description' => 'new']);

        self::assertSame('new', $this->row(self::TABLE, 1)['description']);
        self::assertSame([], $this->logEntries);
    }

    /**
     * Core calls the hook after the write later for a record whose relations
     * it has to remap, so several records can be under way at once.
     */
    #[Test]
    public function recordsUnderWayTogetherKeepTheirOwnValues(): void
    {
        $first  = $this->writeUpdate(1, ['description' => 'new', 'secret_input' => 'synthetic-one']);
        $second = $this->writeUpdate(2, ['description' => 'new', 'secret_input' => 'synthetic-two']);
        $this->finishUpdate(1, $first);
        $this->finishUpdate(2, $second);

        self::assertSame([
            ['rotate', 'first_key', 'synthetic-one', 'FormEngine edit'],
            ['rotate', 'second_key', 'synthetic-two', 'FormEngine edit'],
        ], $this->vaultCalls);
        self::assertArrayNotHasKey('secret_input', $this->row(self::TABLE, 1));
    }

    #[Test]
    public function recordsUnderWayTogetherAreBothTakenBackWithoutTheirAuditEntry(): void
    {
        $this->rows[self::READ_GROUPS] = [$this->member(1, 3, 1), $this->member(2, 5, 1)];
        $this->failAudit();

        $first  = $this->writeUpdate(1, ['description' => 'new', 'allowed_groups' => '4']);
        $second = $this->writeUpdate(2, ['description' => 'new', 'allowed_groups' => '6']);
        $this->finishUpdate(1, $first);
        $this->finishUpdate(2, $second);

        self::assertSame(['stored 1', 'stored 2'], array_column($this->rows[self::TABLE], 'description'));
        self::assertSame([3], $this->memberGroups(self::READ_GROUPS, 1));
        self::assertSame([5], $this->memberGroups(self::READ_GROUPS, 2));
    }

    /**
     * A store that read the row before the edit is refused, whether it writes
     * before or after core does.
     */
    #[Test]
    public function anEditMovesTheRevisionBeforeAndAfterTheWrite(): void
    {
        $this->save(1, ['description' => 'new']);

        self::assertSame(5, $this->revisionAtWrite);
        self::assertSame(6, $this->row(self::TABLE, 1)['revision']);
        self::assertSame(4, $this->row(self::TABLE, 2)['revision']);
        self::assertSame([], $this->logEntries);
    }

    /**
     * The row holds the number of groups only, so core has no column to write.
     */
    #[Test]
    public function swappingOneGroupForAnotherMovesTheRevisionToo(): void
    {
        $this->rows[self::READ_GROUPS] = [$this->member(1, 3, 1), $this->member(2, 3, 1)];

        $first  = $this->writeUpdate(1, ['allowed_groups' => '4']);
        $second = $this->writeUpdate(2, ['allowed_groups' => '4']);
        self::assertSame([[], []], [$first, $second]);
        $this->finishUpdate(1, $first);
        $this->finishUpdate(2, $second);

        self::assertSame([6, 6], array_column($this->rows[self::TABLE], 'revision'));
    }

    #[Test]
    public function aRecordOfAnotherTableWithTheSameUidMovesNoRevision(): void
    {
        $this->dataHandler->datamap = [self::TABLE => [1 => ['description' => 'new']], 'pages' => [1 => ['title' => 'new']]];
        $fieldArray                 = ['title' => 'new'];

        $this->hook->processDatamap_postProcessFieldArray('update', 'pages', 1, $fieldArray, $this->dataHandler);
        $this->hook->processDatamap_afterDatabaseOperations('update', 'pages', 1, $fieldArray, $this->dataHandler);

        self::assertSame(['title' => 'new'], $fieldArray);
        self::assertSame(4, $this->row(self::TABLE, 1)['revision']);
        self::assertSame([], $this->auditEntries);
    }

    /**
     * Another hook can make core write a record nobody submitted.
     */
    #[Test]
    public function aRecordNobodySubmittedMovesItsRevisionOnlyWhenItWasWritten(): void
    {
        $fieldArray = ['description' => 'new'];
        $this->hook->processDatamap_postProcessFieldArray('update', self::TABLE, 1, $fieldArray, $this->dataHandler);
        self::assertSame(4, $this->row(self::TABLE, 1)['revision']);

        $this->finishUpdate(1, []);
        self::assertSame(4, $this->row(self::TABLE, 1)['revision']);

        $this->finishUpdate(1, $fieldArray);
        self::assertSame(5, $this->row(self::TABLE, 1)['revision']);
    }

    #[Test]
    public function anEditGoesOnWhenItsRevisionCannotBeMoved(): void
    {
        $fieldArray                 = ['description' => 'new'];
        $this->dataHandler->datamap = [self::TABLE => [1 => $fieldArray]];
        $this->brokenTables         = [self::TABLE];
        $this->hook->processDatamap_postProcessFieldArray('update', self::TABLE, 1, $fieldArray, $this->dataHandler);
        $this->brokenTables = [];
        $this->assertOnlyLogged(1, 2, 'revision');

        $this->finishUpdate(1, $fieldArray);
        self::assertCount(1, $this->auditEntries);
    }

    #[Test]
    #[DataProvider('openedForms')]
    public function aFormIsSavedOnlyAtTheRevisionItWasOpenedWith(mixed $opened, bool $isSaved): void
    {
        $this->save(1, ['description' => 'new', VaultSecretRevision::FIELD => $opened]);

        self::assertSame($isSaved ? 'new' : 'stored 1', $this->row(self::TABLE, 1)['description']);
        self::assertSame($isSaved ? 7 : 4, $this->row(self::TABLE, 1)['revision']);
        self::assertArrayNotHasKey(VaultSecretRevision::FIELD, $this->row(self::TABLE, 1));
        if ($isSaved) {
            self::assertSame([], $this->logEntries);

            return;
        }

        $this->assertOnlyLogged(1, 2, 'Nothing was saved');
        self::assertSame([], $this->auditEntries);
    }

    /**
     * @return iterable<string, array{mixed, bool}>
     */
    public static function openedForms(): iterable
    {
        yield 'the current revision' => ['4', true];
        yield 'an older revision' => ['3', false];
        yield 'no number' => ['4x', false];
        yield 'a list' => [['4'], false];
    }

    #[Test]
    public function aNewRecordIsNotComparedWithARevision(): void
    {
        self::assertTrue($this->create('NEW1', 42, ['identifier' => 'new_key', VaultSecretRevision::FIELD => '3']));

        self::assertArrayNotHasKey(VaultSecretRevision::FIELD, $this->row(self::TABLE, 42));
        self::assertSame(0, $this->row(self::TABLE, 42)['revision']);
    }

    /**
     * The form was current when the save started.
     */
    #[Test]
    public function aWriteThatComesInDuringTheSaveIsReportedToTheEditor(): void
    {
        $first  = $this->writeUpdate(1, ['description' => 'new', VaultSecretRevision::FIELD => '4']);
        $second = $this->writeUpdate(2, ['description' => 'new', VaultSecretRevision::FIELD => '4']);
        $this->changeRow(1, ['revision' => 9]);
        $this->finishUpdate(1, $first);
        $this->finishUpdate(2, $second);

        self::assertSame([10, 7], array_column($this->rows[self::TABLE], 'revision'));
        $this->assertOnlyLogged(1, 2, 'changed by another write');
    }

    /**
     * @param list<string> $expected
     */
    #[Test]
    #[DataProvider('refusedValues')]
    public function aValueTheVaultDidNotStoreIsReportedWithItsReason(Throwable $failure, bool $fromForm, array $expected, string $unexpected): void
    {
        $this->vaultFailure = $failure;

        $written = $this->writeUpdate(1, ['secret_input' => 'synthetic-one', 'description' => 'new'] + ($fromForm ? [VaultSecretRevision::FIELD => '4'] : []));
        if ($failure instanceof ConcurrentModificationException) {
            $this->changeRow(1, ['revision' => 9]);
        }

        $this->finishUpdate(1, $written);

        self::assertSame('new', $this->row(self::TABLE, 1)['description']);
        $this->assertOnlyLogged(1, 2, ...$expected);
        self::assertStringNotContainsString($unexpected, $this->logEntries[0][4]);
        self::assertStringNotContainsString('synthetic-one', $this->logEntries[0][4]);
    }

    /**
     * @return iterable<string, array{Throwable, bool, list<string>, string}>
     */
    public static function refusedValues(): iterable
    {
        $conflict = ConcurrentModificationException::forIdentifier('first_key');
        $refusal  = new RuntimeException('the adapter refused', 1798794010);

        yield 'another write was faster than the form' => [$conflict, true, ['changed by another write', 'not stored'], 'Failed to store'];
        yield 'another write was faster, no form' => [$conflict, false, ['Failed to store secret: ' . $conflict->getMessage()], 'by another write during this save'];
        yield 'another reason, from a form' => [$refusal, true, ['Failed to store secret: the adapter refused'], 'by another write'];
        yield 'another reason, no form' => [$refusal, false, ['Failed to store secret: the adapter refused'], 'by another write'];
    }

    /**
     * The value of a form replaces only the secret the form has seen.
     */
    #[Test]
    #[DataProvider('rotationsOfAForm')]
    public function aFormReplacesTheValueOnlyAtTheRevisionItLeft(bool $isOvertaken): void
    {
        $adapter = $this->createMock(VaultAdapterInterface::class);
        $adapter->method('retrieveIncludingDisabled')->willReturnCallback(
            fn (): Secret => SecretFixtureBuilder::create('first_key')->withUid(1)->buildSecret()->withRevision(self::number($this->row(self::TABLE, 1)['revision'])),
        );
        $adapter->expects($isOvertaken ? self::never() : self::once())->method('store')->willReturnArgument(0);
        $encryption = self::createStub(EncryptionServiceInterface::class);
        $encryption->method('encrypt')->willReturn(new EncryptedData('value', 'dek', 'nonce1', 'nonce2', 'checksum'));
        $this->canRotate = true;
        $this->hook      = $this->hookWith(new VaultService(
            $adapter,
            $encryption,
            $this->accessControl,
            $this->auditService,
            self::createStub(ExtensionConfigurationInterface::class),
            self::createStub(VaultHttpClientFactoryInterface::class),
        ));

        $written = $this->writeUpdate(1, ['secret_input' => 'synthetic-one', 'description' => 'new', VaultSecretRevision::FIELD => '4']);
        if ($isOvertaken) {
            $this->changeRow(1, ['revision' => 9]);
        }

        $this->finishUpdate(1, $written);

        if ($isOvertaken) {
            $this->assertOnlyLogged(1, 2, 'changed by another write', 'not stored');

            return;
        }

        self::assertSame([], $this->logEntries);
    }

    /**
     * @return iterable<string, array{bool}>
     */
    public static function rotationsOfAForm(): iterable
    {
        yield 'nobody else wrote' => [false];
        yield 'another write came in during the save' => [true];
    }

    /**
     * The vault writes the audit entry of a value itself.
     */
    #[Test]
    public function aSaveOfTheValueAloneAddsNoAuditEntryOfTheHook(): void
    {
        $this->save(1, ['secret_input' => 'synthetic-one']);

        self::assertCount(1, $this->vaultCalls);
        self::assertSame([], $this->auditEntries);
        self::assertSame([], $this->logEntries);
    }

    #[Test]
    public function aNewRecordWithoutAValueStaysAndIsAudited(): void
    {
        self::assertTrue($this->create('NEW1', 42, ['identifier' => 'new_key', 'description' => 'later', 'allowed_groups' => '3,4']));
        $this->hook->processDatamap_afterAllOperations($this->dataHandler);

        self::assertSame('new_key', $this->row(self::TABLE, 42)['identifier']);
        self::assertSame([3, 4], $this->memberGroups(self::READ_GROUPS, 42));
        self::assertSame(2, $this->row(self::TABLE, 42)['allowed_groups']);
        self::assertSame([], $this->vaultCalls);
        self::assertSame([], $this->logEntries);
        self::assertSame([['new_key', 'create', true, null, 'FormEngine create: identifier, description, allowed_groups']], $this->auditEntries);
    }

    #[Test]
    public function aNewRecordWithAValueIsStoredAndAuditedByTheVaultOnly(): void
    {
        self::assertTrue($this->create('NEW1', 42, ['identifier' => 'new_key', 'secret_input' => 'synthetic-one']));

        self::assertSame([['store', 'new_key', 'synthetic-one']], $this->vaultCalls);
        self::assertSame('new_key', $this->row(self::TABLE, 42)['identifier']);
        self::assertSame([], $this->auditEntries);
        self::assertSame([], $this->logEntries);
    }

    #[Test]
    public function newRecordsWithoutTheirAuditEntryAreRemovedWithTheirGroups(): void
    {
        $this->failAudit();

        $this->create('NEW1', 42, ['identifier' => 'new_key', 'allowed_groups' => '3']);
        $this->create('NEW2', 43, ['identifier' => 'newer_key', 'write_groups' => '4']);
        $this->hook->processDatamap_afterAllOperations($this->dataHandler);

        self::assertSame([1, 2], array_column($this->rows[self::TABLE], 'uid'));
        self::assertSame([[], []], [$this->rows[self::READ_GROUPS], $this->rows[self::WRITE_GROUPS]]);
        self::assertCount(2, $this->logEntries);
        $this->assertLogged($this->logEntries[0], 42, 1, 'audit logging failed: ' . self::AUDIT_FAILURE, 'creation was reverted');
        $this->assertLogged($this->logEntries[1], 43, 1, 'audit logging failed: ' . self::AUDIT_FAILURE, 'creation was reverted');
    }

    /**
     * An empty row would keep the identifier from everybody else.
     */
    #[Test]
    public function aNewRecordWhoseValueWasRefusedIsRemovedWithItsGroups(): void
    {
        $this->vaultFailure = AccessDeniedException::forIdentifier('new_key');

        $this->create('NEW1', 42, ['identifier' => 'new_key', 'secret_input' => 'synthetic-one', 'allowed_groups' => '3']);
        $this->hook->processDatamap_afterAllOperations($this->dataHandler);

        self::assertSame([1, 2], array_column($this->rows[self::TABLE], 'uid'));
        self::assertSame([], $this->rows[self::READ_GROUPS]);
        self::assertSame([], $this->auditEntries);
        self::assertCount(2, $this->logEntries);
        $this->assertLogged($this->logEntries[0], 42, 2, 'Failed to store secret');
        $this->assertLogged($this->logEntries[1], 42, 2, 'no vault secret was created', 'removed again');
    }

    /**
     * A row that points at an external secret is needed to find that secret.
     */
    #[Test]
    public function aNewRecordThatPointsAtAnExternalSecretStaysWithItsGroups(): void
    {
        $this->vaultFailure = new RuntimeException('the adapter refused', 1798794011);

        $this->create('NEW1', 42, ['identifier' => 'new_key', 'secret_input' => 'synthetic-one', 'allowed_groups' => '3'], ['external_reference' => 'synthetic-reference']);
        $this->hook->processDatamap_afterAllOperations($this->dataHandler);

        self::assertSame('new_key', $this->row(self::TABLE, 42)['identifier']);
        self::assertSame([3], $this->memberGroups(self::READ_GROUPS, 42));
        self::assertCount(2, $this->logEntries);
        $this->assertLogged($this->logEntries[1], 42, 2, 'external secret', 'Manual reconciliation');
    }

    /**
     * The value is stored; the editor gets a warning and no error.
     */
    #[Test]
    public function aFailedListenerLeavesTheNewRecordInPlace(): void
    {
        $this->vaultFailure = MutationNotificationException::forListenerFailure(new RuntimeException('listener failed', 1798794012));

        $this->create('NEW1', 42, ['identifier' => 'new_key', 'secret_input' => 'synthetic-one']);

        self::assertSame('new_key', $this->row(self::TABLE, 42)['identifier']);
        self::assertCount(1, $this->logEntries);
        self::assertSame([self::TABLE, 42, 2, 4], array_slice($this->logEntries[0], 0, 4));
        self::assertStringContainsString('"secret_input"', $this->logEntries[0][4]);
    }

    #[Test]
    public function aNewRecordCoreDidNotNameIsReportedWithoutATarget(): void
    {
        $fieldArray                         = ['identifier' => 'new_key'];
        $this->dataHandler->substNEWwithIDs = ['NEW1' => 2];

        $this->hook->processDatamap_afterDatabaseOperations('new', self::TABLE, 'NEW1', $fieldArray, $this->dataHandler);

        self::assertSame('second_key', $this->row(self::TABLE, 2)['identifier']);
        self::assertSame([], $this->auditEntries);
        $this->assertOnlyLogged(0, 1, 'could not be found');
    }

    #[Test]
    public function groupsOfARemovedRecordThatCannotBePurgedAreReported(): void
    {
        $this->failAudit();
        $this->create('NEW1', 42, ['identifier' => 'new_key', 'allowed_groups' => '3']);
        $this->logEntries   = [];
        $this->brokenTables = [self::WRITE_GROUPS];

        $this->hook->processDatamap_afterAllOperations($this->dataHandler);

        self::assertSame([], $this->rows[self::READ_GROUPS]);
        $this->assertOnlyLogged(42, 2, 'could not be purged', 'manual reconciliation');
    }

    #[Test]
    public function anEditWithoutItsAuditEntryIsTakenBack(): void
    {
        $this->rows[self::READ_GROUPS]  = [$this->member(1, '3', '2', '8'), $this->member(1, '5', '1', '9')];
        $this->rows[self::WRITE_GROUPS] = [$this->member(1, 7, 1)];
        $revision                       = null;
        $this->failAudit(function () use (&$revision): void {
            $revision = $this->row(self::TABLE, 1)['revision'];
        });
        $this->changeRow(1, ['allowed_groups' => 2, 'write_groups' => 1]);

        $this->save(1, ['description' => 'new', 'context' => 'stored', 'hidden' => 1, 'allowed_groups' => '4', 'write_groups' => '7,8']);

        $row = $this->row(self::TABLE, 1);
        self::assertSame(['stored 1', 'stored', 0, 2, 1], [$row['description'], $row['context'], $row['hidden'], $row['allowed_groups'], $row['write_groups']]);
        self::assertSame([
            ['uid_local' => 1, 'uid_foreign' => 5, 'sorting' => 1, 'sorting_foreign' => 9],
            ['uid_local' => 1, 'uid_foreign' => 3, 'sorting' => 2, 'sorting_foreign' => 8],
        ], $this->rows[self::READ_GROUPS]);
        self::assertSame([7], $this->memberGroups(self::WRITE_GROUPS, 1));
        self::assertGreaterThan($revision, $row['revision'], 'A store that read the edited row has to be refused');
        $this->assertOnlyLogged(1, 2, 'audit logging failed: ' . self::AUDIT_FAILURE, 'change was reverted');
    }

    #[Test]
    public function aTakenBackColumnMovesTheRevision(): void
    {
        $revision = null;
        $this->failAudit(function () use (&$revision): void {
            $revision = $this->row(self::TABLE, 1)['revision'];
        });

        $this->save(1, ['description' => 'new']);

        self::assertSame('stored 1', $this->row(self::TABLE, 1)['description']);
        self::assertGreaterThan($revision, $this->row(self::TABLE, 1)['revision']);
    }

    /**
     * Only the second of the two group columns is part of the save.
     */
    #[Test]
    public function theWriteGroupsAloneAreTakenBack(): void
    {
        $this->rows[self::READ_GROUPS]  = [$this->member(1, 3, 1)];
        $this->rows[self::WRITE_GROUPS] = [$this->member(1, 7, 1)];
        $this->failAudit();

        $this->save(1, ['write_groups' => '7,8', 'description' => 'new']);

        self::assertSame([7], $this->memberGroups(self::WRITE_GROUPS, 1));
        self::assertSame([3], $this->memberGroups(self::READ_GROUPS, 1));
        $this->assertOnlyLogged(1, 2, 'change was reverted');
    }

    /**
     * The other write has an audit entry of its own, so what it wrote stays.
     * The group this edit added goes.
     */
    #[Test]
    public function whatAnotherWriteChangedSinceStaysAndIsNamed(): void
    {
        $this->rows[self::READ_GROUPS]  = [$this->member(1, 3, 1)];
        $this->rows[self::WRITE_GROUPS] = [$this->member(1, 7, 1)];
        $this->failAudit(function (): void {
            $this->changeRow(1, ['context' => 'of the other write', 'metadata' => '{"by":"other"}']);
            $this->rows[self::READ_GROUPS] = [$this->member(1, 9, 1), $this->member(1, 4, 2)];
        });

        $this->save(1, ['description' => 'new', 'context' => 'new', 'metadata' => '{"by":"editor"}', 'allowed_groups' => '4,5', 'write_groups' => '8']);

        $row = $this->row(self::TABLE, 1);
        self::assertSame(['stored 1', 'of the other write', '{"by":"other"}'], [$row['description'], $row['context'], $row['metadata']]);
        self::assertSame([9], $this->memberGroups(self::READ_GROUPS, 1));
        self::assertSame(1, $row['allowed_groups']);
        self::assertSame([7], $this->memberGroups(self::WRITE_GROUPS, 1));
        $this->assertOnlyLogged(1, 2, 'not reverted in full', 'since: allowed_groups, context, metadata.', 'without the groups that this edit added');
    }

    /**
     * Metadata that the other write stored in another notation is no change,
     * and neither are the same groups in another order.
     */
    #[Test]
    public function theSameContentInAnotherNotationIsTakenBack(): void
    {
        $this->rows[self::READ_GROUPS] = [$this->member(1, 3, 1)];
        $this->failAudit(function (): void {
            $this->changeRow(1, ['metadata' => '{ "limit": 1 }']);
            $this->rows[self::READ_GROUPS] = [$this->member(1, 5, 1), $this->member(1, 4, 2)];
        });

        $this->save(1, ['metadata' => '{"limit":1.0}', 'allowed_groups' => '4,5']);

        self::assertSame('{"stored":true}', $this->row(self::TABLE, 1)['metadata']);
        self::assertSame([3], $this->memberGroups(self::READ_GROUPS, 1));
        $this->assertOnlyLogged(1, 2, 'change was reverted');
    }

    /**
     * This edit left the groups as they were, so it has nothing to remove.
     */
    #[Test]
    public function groupsThatOnlyAnotherWriteChangedStay(): void
    {
        $this->rows[self::READ_GROUPS] = [$this->member(1, 3, 1)];
        $this->failAudit(function (): void {
            $this->rows[self::READ_GROUPS] = [$this->member(1, 3, 1), $this->member(1, 9, 2)];
        });

        $this->save(1, ['description' => 'new', 'allowed_groups' => '3']);

        self::assertSame([3, 9], $this->memberGroups(self::READ_GROUPS, 1));
        self::assertSame('stored 1', $this->row(self::TABLE, 1)['description']);
        $this->assertOnlyLogged(1, 2, 'change was reverted');
    }

    #[Test]
    public function aDeletedSecretCanNoLongerBeChanged(): void
    {
        $this->changeRow(1, ['deleted' => 1]);

        self::assertNull($this->preProcess(1, ['description' => 'new']));
        self::assertSame([['first_key', 'access_denied', false, 'Update denied: the vault secret is deleted', null]], $this->auditEntries);
        $this->assertOnlyLogged(1, 2, 'is deleted');
    }

    #[Test]
    public function anEditOfARecordThatDoesNotExistIsRefusedWithoutAnAuditEntry(): void
    {
        self::assertNull($this->preProcess(99, ['description' => 'new']));
        self::assertSame([], $this->auditEntries);
        $this->assertOnlyLogged(99, 2, 'No vault secret exists');
    }

    /**
     * The audit column holds 255 characters, whatever their length in bytes.
     */
    #[Test]
    public function aRefusedIdentifierIsAuditedAsFarAsTheColumnHoldsIt(): void
    {
        self::assertNull($this->preProcess('NEW1', ['identifier' => 'x' . str_repeat('ä', 300)]));

        self::assertCount(1, $this->auditEntries);
        self::assertSame('x' . str_repeat('ä', 254), $this->auditEntries[0][0]);
        self::assertSame(['access_denied', false], [$this->auditEntries[0][1], $this->auditEntries[0][2]]);
        $this->assertOnlyLogged(0, 1, 'identifier is invalid');
        self::assertStringNotContainsString('ä', $this->logEntries[0][4]);
    }

    /**
     * Spaces around a plain name are dropped. A site namespace is exact.
     */
    #[Test]
    public function aSiteNamespaceIsNotCorrected(): void
    {
        self::assertNotNull($this->preProcess('NEW1', ['identifier' => 'site:main:api_key']));
        self::assertSame([], $this->logEntries);

        self::assertNull($this->preProcess('NEW2', ['identifier' => ' site:main:api_key']));
        $this->assertOnlyLogged(0, 1, 'identifier is invalid');
    }

    #[Test]
    public function aNamespaceOfASiteThatIsNotConfiguredIsRefused(): void
    {
        self::assertNull($this->preProcess('NEW1', ['identifier' => 'site:unknown:api_key']));

        self::assertSame(['site:unknown:api_key', 'access_denied', false], array_slice($this->auditEntries[0], 0, 3));
        $this->assertOnlyLogged(0, 1, 'identifier is invalid');
    }

    #[Test]
    public function aRefusedIdentifierStaysRefusedWithoutItsAuditEntry(): void
    {
        $this->failAudit();

        self::assertNull($this->preProcess('NEW1', ['identifier' => 'no identifier']));
        self::assertCount(2, $this->logEntries);
        $this->assertLogged($this->logEntries[0], 0, 1, 'refused secret identifier failed: ' . self::AUDIT_FAILURE, 'refused regardless');
        $this->assertLogged($this->logEntries[1], 0, 1, 'identifier is invalid');
    }

    #[Test]
    public function aRefusedCreationStaysRefusedWithoutItsAuditEntry(): void
    {
        $this->canCreate = false;
        $this->failAudit();

        self::assertNull($this->preProcess('NEW1', ['identifier' => 'new_key']));
        self::assertCount(2, $this->logEntries);
        $this->assertLogged($this->logEntries[0], 0, 1, self::AUDIT_FAILURE);
        $this->assertLogged($this->logEntries[1], 0, 1, 'secret.create');
    }

    #[Test]
    #[DataProvider('submittedMetadata')]
    public function metadataTheVaultCannotReadBackIsRefused(int|string $id, mixed $metadata, bool $isAccepted): void
    {
        $this->changeRow(1, ['metadata' => "{broken\nby hand"]);
        $this->changeRow(2, ['metadata' => "{broken\r\nby hand\r\n"]);

        $fieldArray = $this->preProcess($id, ['identifier' => $id === 2 ? 'second_key' : 'first_key', 'metadata' => $metadata]);

        self::assertSame($isAccepted, $fieldArray !== null);
        if ($isAccepted) {
            self::assertSame($metadata, $fieldArray['metadata'] ?? null);
            self::assertSame([], $this->logEntries);

            return;
        }

        $this->assertOnlyLogged(is_int($id) ? $id : 0, is_int($id) ? 2 : 1, 'Custom Metadata', 'Nothing was saved');
    }

    /**
     * @return iterable<string, array{int|string, mixed, bool}>
     */
    public static function submittedMetadata(): iterable
    {
        yield 'an object' => [1, '{"note":"text"}', true];
        yield 'broken text' => [1, '{broken', false];
        yield 'no text' => [1, ['note' => 'text'], false];
        yield 'broken text in a new record' => ['NEW1', '{broken', false];
        // The form submits what the record holds already, with its own line breaks.
        yield 'the broken text the record holds' => [2, " {broken\nby hand ", true];
        yield 'the broken text the record holds, from a browser' => [1, "{broken\r\nby hand", true];
        yield 'other broken text' => [2, '{broken', false];
    }

    /**
     * @param array<string, mixed> $submitted
     * @param list<string>         $attempted
     */
    #[Test]
    #[DataProvider('policyChanges')]
    public function aUserWhoMayNotManageThePolicyChangesNoColumnOfIt(array $submitted, array $attempted): void
    {
        $this->isAdmin = false;

        $this->save(1, $submitted + ['description' => 'new']);

        $stored = ['description' => 'new', 'revision' => 6] + $this->secretRow(1, 'first_key');
        self::assertEquals($stored, $this->row(self::TABLE, 1));
        self::assertSame([[], []], [$this->rows[self::READ_GROUPS], $this->rows[self::WRITE_GROUPS]]);
        $denials = array_values(array_filter($this->auditEntries, static fn (array $entry): bool => $entry[1] === 'access_denied'));
        if ($attempted === []) {
            self::assertSame([], $denials);
            self::assertSame([], $this->logEntries);

            return;
        }

        self::assertSame([['first_key', 'access_denied', false, 'Policy change denied: ' . implode(', ', $attempted), null]], $denials);
        $this->assertOnlyLogged(1, 2, 'secret.manage_policy');
    }

    /**
     * @return iterable<string, array{array<string, mixed>, list<string>}>
     */
    public static function policyChanges(): iterable
    {
        yield 'the values the record holds' => [
            ['owner_uid' => 'be_users_7', 'scope_pid' => 'pages_12', 'frontend_accessible' => '1', 'hidden' => false, 'expires_at' => '2030-01-01T00:00:00+00:00', 'metadata' => '{"stored":true}', 'context' => 'stored'],
            [],
        ];
        yield 'another owner' => [['owner_uid' => 'be_users_1'], ['owner_uid']];
        yield 'another scope' => [['scope_pid' => 'pages_13'], ['scope_pid']];
        yield 'the last column alone' => [['context' => 'new'], ['context']];
        yield 'the last group column alone' => [['write_groups' => '4'], ['write_groups']];
        yield 'several columns' => [['hidden' => '1', 'expires_at' => '', 'allowed_groups' => '4'], ['hidden', 'expires_at', 'allowed_groups']];
    }

    /**
     * @param array<string, mixed> $row
     */
    #[Test]
    #[DataProvider('policyManagers')]
    public function thePolicyIsManagedByTheOwnerWithTheGrantOnly(int $actorUid, bool $hasGrant, array $row, bool $isAllowed): void
    {
        $this->isAdmin         = false;
        $this->actorUid        = $actorUid;
        $this->canManagePolicy = $hasGrant;
        $this->changeRow(1, $row);

        $fieldArray = $this->preProcess(1, ['context' => 'new']);

        self::assertSame($isAllowed ? ['context' => 'new'] : [], $fieldArray);
        self::assertCount($isAllowed ? 0 : 1, $this->logEntries);
    }

    /**
     * @return iterable<string, array{int, bool, array<string, mixed>, bool}>
     */
    public static function policyManagers(): iterable
    {
        yield 'the owner with the grant' => [7, true, ['owner_uid' => 7], true];
        yield 'the owner with the grant, the uid as text' => [7, true, ['owner_uid' => '7'], true];
        yield 'the owner without the grant' => [7, false, ['owner_uid' => 7], false];
        yield 'another user with the grant' => [8, true, ['owner_uid' => 7], false];
        yield 'nobody is the owner of a secret without one' => [0, true, ['owner_uid' => 0], false];
        yield 'the first user is not the owner of a secret without one' => [1, true, ['owner_uid' => null], false];
    }

    #[Test]
    public function everyRefusedCommandOfARunIsCancelled(): void
    {
        $this->hook->processCmdmap_preProcess('copy', self::TABLE, 1, 5, $this->dataHandler);
        $this->hook->processCmdmap_preProcess('move', self::TABLE, 1, 5, $this->dataHandler);

        self::assertSame([true, true, false], [$this->isCancelled('copy', 1), $this->isCancelled('move', 1), $this->isCancelled('copy', 2)]);
        self::assertSame([
            ['first_key', 'access_denied', false, 'Command refused: copy', null],
            ['first_key', 'access_denied', false, 'Command refused: move', null],
        ], $this->auditEntries);
        self::assertCount(2, $this->logEntries);
        $this->assertLogged($this->logEntries[0], 1, 2, 'cannot be copied');
        $this->assertLogged($this->logEntries[1], 1, 2, 'cannot be moved');
    }

    #[Test]
    public function aDeleteOfARecordTheVaultDoesNotKnowIsLeftToCore(): void
    {
        $this->hook->processCmdmap_preProcess('delete', self::TABLE, 99, 1, $this->dataHandler);

        self::assertFalse($this->isCancelled('delete', 99));
        self::assertSame([], $this->vaultCalls);
        self::assertSame([], $this->logEntries);
    }

    #[Test]
    #[DataProvider('refusedDeletes')]
    public function aDeleteTheVaultRefusedIsReportedAndKeptFromCore(Throwable $failure, string $expected): void
    {
        $this->vaultFailure = $failure;

        $this->hook->processCmdmap_preProcess('delete', self::TABLE, 1, 1, $this->dataHandler);

        self::assertTrue($this->isCancelled('delete', 1));
        $this->assertOnlyLogged(1, 2, $expected);
    }

    /**
     * Without a DataHandler there is nobody to tell, and core must still not
     * delete the record.
     */
    #[Test]
    public function aDeleteTheVaultRefusedIsKeptFromCoreWithoutADataHandler(): void
    {
        $this->vaultFailure = AccessDeniedException::forIdentifier('first_key');
        $this->hook->processCmdmap_preProcess('delete', self::TABLE, 1);

        $this->vaultFailure = new RuntimeException('the adapter refused', 1798794017);
        $this->hook->processCmdmap_preProcess('delete', self::TABLE, 2);

        self::assertCount(2, $this->vaultCalls);
        self::assertSame([true, true], [$this->isCancelled('delete', 1), $this->isCancelled('delete', 2)]);
    }

    /**
     * @return iterable<string, array{Throwable, string}>
     */
    public static function refusedDeletes(): iterable
    {
        yield 'no permission' => [AccessDeniedException::forIdentifier('first_key'), 'secret.delete permission'];
        yield 'another reason' => [new RuntimeException('the adapter refused', 1798794013), 'Vault delete failed: the adapter refused'];
    }

    /**
     * The secret is deleted; the editor gets a warning and no error.
     */
    #[Test]
    public function aFailedListenerDoesNotMakeADeleteAFailure(): void
    {
        $this->vaultFailure = MutationNotificationException::forListenerFailure(new RuntimeException('listener failed', 1798794014));

        $this->hook->processCmdmap_preProcess('delete', self::TABLE, 1, 1, $this->dataHandler);

        self::assertTrue($this->isCancelled('delete', 1));
        self::assertCount(1, $this->logEntries);
        self::assertSame([self::TABLE, 1, 2, 4], array_slice($this->logEntries[0], 0, 4));
    }

    private function hookWith(VaultServiceInterface $vaultService): SecretTcaHook
    {
        $secretRepository = self::createStub(SecretRepositoryInterface::class);
        $secretRepository->method('findByUidIncludingDisabled')->willReturnCallback($this->liveSecret(...));

        $site = self::createStub(Site::class);
        $site->method('getIdentifier')->willReturn('main');
        $siteFinder = self::createStub(SiteFinder::class);
        $siteFinder->method('getSiteByIdentifier')->willReturnCallback(static fn (string $identifier): Site => $identifier === 'main'
            ? $site
            : throw new SiteNotFoundException('No site ' . $identifier, 1798794016));

        return new SecretTcaHook(
            $vaultService,
            $this->auditService,
            $this->accessControl,
            $secretRepository,
            $this->poolOverRows(),
            new SiteSecretNamespaceValidator($siteFinder),
            new VaultFailureReporter(self::createStub(LoggerInterface::class)),
        );
    }

    /**
     * @param array<string, mixed> $submitted
     *
     * @return array<array-key, mixed>|null the fields core goes on with, null when the record was refused
     */
    private function preProcess(int|string $id, array $submitted): ?array
    {
        $this->dataHandler->datamap[self::TABLE][$id] = $submitted;
        $this->hook->processDatamap_preProcessFieldArray($submitted, self::TABLE, $id, $this->dataHandler);

        return $submitted;
    }

    /**
     * @param array<string, mixed> $submitted
     */
    private function save(int $uid, array $submitted): void
    {
        $written = $this->writeUpdate($uid, $submitted);
        if ($written !== null) {
            $this->finishUpdate($uid, $written);
        }
    }

    /**
     * An edit up to the write of the row: core writes the groups first, and it
     * drops a column whose value does not change.
     *
     * @param array<string, mixed> $submitted
     *
     * @return array<string, mixed>|null
     */
    private function writeUpdate(int $uid, array $submitted): ?array
    {
        $fieldArray = $this->preProcess($uid, $submitted);
        if ($fieldArray === null) {
            return null;
        }

        $stored  = $this->row(self::TABLE, $uid);
        $written = [];
        foreach ($this->withGroupCounts($uid, $fieldArray) as $column => $value) {
            if (!self::sameValue($stored[$column] ?? null, $value)) {
                $written[$column] = $value;
            }
        }

        $this->hook->processDatamap_postProcessFieldArray('update', self::TABLE, $uid, $written, $this->dataHandler);
        $this->revisionAtWrite = $this->row(self::TABLE, $uid)['revision'];
        $this->changeRow($uid, $written);

        return $written;
    }

    /**
     * @param array<string, mixed>|null $written
     */
    private function finishUpdate(int $uid, ?array $written): void
    {
        self::assertNotNull($written, 'The hook must not refuse this record');
        $this->hook->processDatamap_afterDatabaseOperations('update', self::TABLE, $uid, $written, $this->dataHandler);
    }

    /**
     * A new record: core writes its groups after the last hook of the record.
     *
     * @param array<string, mixed> $submitted
     * @param array<string, mixed> $columns   what the row holds besides
     */
    private function create(string $newId, int $uid, array $submitted, array $columns = []): bool
    {
        $fieldArray = $this->preProcess($newId, $submitted);
        if ($fieldArray === null) {
            return false;
        }

        $groups  = $fieldArray;
        $written = [];
        foreach ($fieldArray as $column => $value) {
            $written[(string) $column] = isset(self::GROUP_TABLES[$column]) && \is_string($value) ? count(explode(',', $value)) : $value;
        }

        $this->hook->processDatamap_postProcessFieldArray('new', self::TABLE, $newId, $written, $this->dataHandler);
        $this->rows[self::TABLE][]                  = $written + $columns + ['uid' => $uid, 'owner_uid' => 0, 'scope_pid' => 0, 'allowed_groups' => null, 'write_groups' => null, 'deleted' => 0, 'revision' => 0, 'external_reference' => ''];
        $this->dataHandler->substNEWwithIDs[$newId] = $uid;
        $this->hook->processDatamap_afterDatabaseOperations('new', self::TABLE, $newId, $written, $this->dataHandler);
        $this->withGroupCounts($uid, $groups);

        return true;
    }

    /**
     * Write the submitted groups and put their number into the column.
     *
     * @param array<array-key, mixed> $fieldArray
     *
     * @return array<string, mixed>
     */
    private function withGroupCounts(int $uid, array $fieldArray): array
    {
        $counted = [];
        foreach ($fieldArray as $column => $value) {
            $mmTable = self::GROUP_TABLES[$column] ?? null;
            if ($mmTable !== null && \is_string($value)) {
                $groups               = explode(',', $value);
                $this->rows[$mmTable] = [
                    ...array_values(array_filter($this->rows[$mmTable], static fn (array $row): bool => $row['uid_local'] !== $uid)),
                    ...array_map(fn (string $group, int $position): array => $this->member($uid, (int) $group, $position + 1), $groups, array_keys($groups)),
                ];
                $value = count($groups);
            }

            $counted[(string) $column] = $value;
        }

        return $counted;
    }

    private function isCancelled(string $command, int $uid): bool
    {
        $commandIsProcessed = false;
        $this->hook->processCmdmap($command, self::TABLE, $uid, null, $commandIsProcessed, $this->dataHandler, false);

        return $commandIsProcessed;
    }

    /**
     * No audit entry can be written. $before is what else happens up to then.
     *
     * @param (Closure(): void)|null $before
     */
    private function failAudit(?Closure $before = null): void
    {
        $this->onAudit = static function () use ($before): void {
            if ($before instanceof Closure) {
                $before();
            }

            throw new RuntimeException(self::AUDIT_FAILURE, 1798794015);
        };
    }

    /**
     * @return array<string, mixed>
     */
    private function secretRow(int $uid, string $identifier): array
    {
        return [
            'uid'                 => $uid,
            'identifier'          => $identifier,
            'description'         => 'stored ' . $uid,
            'context'             => 'stored',
            'owner_uid'           => 7,
            'scope_pid'           => 12,
            'frontend_accessible' => 1,
            'hidden'              => 0,
            // 2030-01-01T00:00:00+00:00
            'expires_at'         => 1893456000,
            'metadata'           => '{"stored":true}',
            'allowed_groups'     => 1,
            'write_groups'       => 1,
            'external_reference' => '',
            'revision'           => 4,
            'deleted'            => 0,
        ];
    }

    /**
     * @return array<string, mixed>
     */
    private function member(int $uid, int|string $group, int|string $sorting, int|string $sortingForeign = 0): array
    {
        return ['uid_local' => $uid, 'uid_foreign' => $group, 'sorting' => $sorting, 'sorting_foreign' => $sortingForeign];
    }

    /**
     * @return list<mixed> the groups of the secret in the order of the rows
     */
    private function memberGroups(string $mmTable, int $uid): array
    {
        return array_column(array_filter($this->rows[$mmTable], static fn (array $row): bool => $row['uid_local'] === $uid), 'uid_foreign');
    }

    /**
     * @param array<string, mixed> $columns
     */
    private function changeRow(int $uid, array $columns): void
    {
        foreach ($this->rows[self::TABLE] as $position => $row) {
            if ($row['uid'] === $uid) {
                $this->rows[self::TABLE][$position] = [...$row, ...$columns];
            }
        }
    }

    private function liveSecret(int $uid): ?Secret
    {
        foreach ($this->rows[self::TABLE] as $row) {
            if ($row['uid'] === $uid && $row['deleted'] === 0 && \is_string($row['identifier'])) {
                return SecretFixtureBuilder::create($row['identifier'])->withUid($uid)->buildSecret();
            }
        }

        return null;
    }

    private function assertOnlyLogged(int $uid, int $action, string ...$details): void
    {
        self::assertCount(1, $this->logEntries);
        $this->assertLogged($this->logEntries[0], $uid, $action, ...$details);
    }

    /**
     * The entry is an error of the named record that says why.
     *
     * @param array{string, int, int, int, string} $entry
     */
    private function assertLogged(array $entry, int $uid, int $action, string ...$details): void
    {
        self::assertSame([self::TABLE, $uid, $action, 1], array_slice($entry, 0, 4));
        foreach ($details as $detail) {
            self::assertStringContainsString($detail, $entry[4]);
        }
    }
}
