<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Unit\Hook;

use Closure;
use Netresearch\NrVault\Exception\SecretNotFoundException;
use Netresearch\NrVault\Hook\ClearedTranslationCleanup;
use Netresearch\NrVault\Hook\PendingSecretPersister;
use Netresearch\NrVault\Hook\VaultFailureReporter;
use Netresearch\NrVault\Hook\WorkspaceVersionLookup;
use Netresearch\NrVault\Service\VaultServiceInterface;
use Netresearch\NrVault\Tests\Unit\TestCase;
use Netresearch\NrVault\Utility\TranslationSharedSecretResolver;
use Netresearch\NrVault\Utility\VaultFieldResolver;
use PHPUnit\Framework\Attributes\AllowMockObjectsWithoutExpectations;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\MockObject\Stub;
use Psr\Log\LoggerInterface;
use RuntimeException;
use TYPO3\CMS\Core\DataHandling\DataHandler;
use TYPO3\CMS\Core\Messaging\FlashMessage;
use TYPO3\CMS\Core\Messaging\FlashMessageQueue;
use TYPO3\CMS\Core\Messaging\FlashMessageService;
use TYPO3\CMS\Core\Schema\TcaSchemaFactory;
use TYPO3\CMS\Core\Type\ContextualFeedbackSeverity;

/**
 * Which translations lose the cleared secret, which keep what they hold, and
 * what the editor is told about it.
 */
#[CoversClass(ClearedTranslationCleanup::class)]
#[AllowMockObjectsWithoutExpectations]
final class ClearedTranslationCleanupRowsTest extends TestCase
{
    use WorkspaceVersionLookupRowsTrait;

    private const TABLE = 'tx_translated';

    private const CLEARED = '01937b6e-4b6c-7abc-8def-0123456789ab';

    private const DRAFT = '01937b6e-4b6c-7abc-8def-0123456789ac';

    private const OTHER = '01937b6e-4b6c-7abc-8def-0123456789ad';

    protected TcaSchemaFactory&Stub $tcaSchemaFactory;

    private VaultServiceInterface&MockObject $vaultService;

    private DataHandler&MockObject $dataHandler;

    private ClearedTranslationCleanup $subject;

    /** @var list<FlashMessage> */
    private array $flashMessages = [];

    /** @var list<array{string, int, int, int, string}> table, uid, action, error and details of each entry */
    private array $logEntries = [];

    /** @var list<array<array-key, mixed>> context of each server log entry */
    private array $diagnostics = [];

    /** @var list<array{int, int}> live uid and version uid of each recorded clear */
    private array $recorded = [];

    protected function setUp(): void
    {
        parent::setUp();

        $GLOBALS['TCA'][self::TABLE]['ctrl'] = [
            'versioningWS'          => true,
            'transOrigPointerField' => 'l10n_parent',
            'translationSource'     => 'l10n_source',
            'delete'                => 'deleted',
        ];

        $this->vaultService     = $this->createMock(VaultServiceInterface::class);
        $this->tcaSchemaFactory = self::createStub(TcaSchemaFactory::class);
        $this->mockTcaSchemaForTable(self::TABLE, [
            'api_token' => ['renderType' => 'vaultSecret', 'behaviour' => ['allowLanguageSynchronization' => true]],
            'settings'  => ['type' => 'flex'],
        ]);

        $queue = self::createStub(FlashMessageQueue::class);
        $queue->method('addMessage')->willReturnCallback(function (FlashMessage $message): void {
            $this->flashMessages[] = $message;
        });
        $flashMessageService = self::createStub(FlashMessageService::class);
        $flashMessageService->method('getMessageQueueByIdentifier')->willReturn($queue);

        $this->dataHandler = $this->createMock(DataHandler::class);
        $this->dataHandler->method('log')->willReturnCallback(
            function (string $table, int $uid, int $action, ?int $pid, int $error, string $details): int {
                $this->logEntries[] = [$table, $uid, $action, $error, $details];

                return 0;
            },
        );

        $pool   = $this->poolOverRows();
        $logger = self::createStub(LoggerInterface::class);
        $logger->method('error')->willReturnCallback(function (string $message, array $context): void {
            $this->diagnostics[] = $context;
        });
        $this->subject = new ClearedTranslationCleanup(
            $pool,
            $this->vaultService,
            new TranslationSharedSecretResolver($pool, new VaultFieldResolver($this->vaultService, $this->tcaSchemaFactory, $logger)),
            new WorkspaceVersionLookup($pool),
            new PendingSecretPersister($this->vaultService, $flashMessageService),
            new VaultFailureReporter($logger),
        );
    }

    #[Test]
    public function aClearEmptiesEveryTranslationOfTheRecordThatHoldsTheSecret(): void
    {
        $this->rows[self::TABLE] = [
            $this->translation(6),
            $this->translation(7, ['l10n_parent' => 50, 'l10n_source' => 5]),
            $this->translation(8, ['api_token' => self::OTHER]),
            $this->translation(9, ['l10n_parent' => 50]),
        ];
        $this->vaultService->expects(self::never())->method('delete');

        $this->clear();
        $this->subject->settle($this->dataHandler);

        self::assertSame(['', '', self::OTHER, self::CLEARED], array_column($this->rows[self::TABLE], 'api_token'));
        self::assertSame([], $this->logEntries);
        self::assertCount(1, $this->flashMessages);
        /** @phpstan-ignore method.internal */
        self::assertSame(ContextualFeedbackSeverity::WARNING, $this->flashMessages[0]->getSeverity());
        self::assertStringContainsString('"api_token"', $this->flashMessages[0]->getMessage());
        self::assertStringContainsString(' 2 translation', $this->flashMessages[0]->getMessage());
        self::assertStringNotContainsString('workspace', $this->flashMessages[0]->getMessage());
        self::assertStringNotContainsString(self::CLEARED, $this->flashMessages[0]->getMessage());
    }

    /**
     * A translation with a value of its own keeps the secret it shares. In a
     * soft-deleted one the identifier would name a secret that is gone.
     */
    #[Test]
    public function aTranslationWithAValueOfItsOwnIsEmptiedOnlyWhenItIsDeleted(): void
    {
        $custom                  = ['l10n_state' => '{"api_token":"custom"}'];
        $this->rows[self::TABLE] = [
            $this->translation(6),
            $this->translation(7, $custom + ['deleted' => 1]),
            $this->translation(8, $custom),
        ];

        $this->clear();
        $this->subject->settle($this->dataHandler);

        self::assertSame(['', '', self::CLEARED], array_column($this->rows[self::TABLE], 'api_token'));
        self::assertCount(1, $this->flashMessages);
        self::assertStringContainsString(' 2 translation', $this->flashMessages[0]->getMessage());
    }

    #[Test]
    public function theEditorIsToldNothingWhenNoTranslationWasEmptied(): void
    {
        $this->rows[self::TABLE] = [$this->translation(8, ['l10n_state' => '{"api_token":"custom"}'])];

        $this->clear();
        $this->subject->settle($this->dataHandler);

        self::assertSame(self::CLEARED, $this->row(self::TABLE, 8)['api_token']);
        self::assertSame([], $this->flashMessages);
    }

    #[Test]
    public function everyClearOfARunIsSettledOnce(): void
    {
        $this->rows[self::TABLE] = [
            $this->translation(6),
            $this->translation(7, ['l10n_parent' => 50, 'api_token' => self::OTHER]),
        ];

        $this->clear();
        $this->subject->collect($this->dataHandler, self::TABLE, 'api_token', self::OTHER, 50, 0, false);
        $this->subject->settle($this->dataHandler);

        self::assertSame(['', ''], array_column($this->rows[self::TABLE], 'api_token'));
        self::assertCount(2, $this->flashMessages);

        $this->rows[self::TABLE] = [$this->translation(6)];
        $this->subject->settle($this->dataHandler);

        self::assertSame(self::CLEARED, $this->row(self::TABLE, 6)['api_token'], 'The next run starts without the clears of this one');
    }

    #[Test]
    public function aResetDropsTheClearsOfThatDataHandlerOnly(): void
    {
        $this->rows[self::TABLE] = [
            $this->translation(6),
            $this->translation(7, ['l10n_parent' => 50, 'api_token' => self::OTHER]),
        ];
        $other = $this->createMock(DataHandler::class);

        $this->clear();
        $this->subject->collect($other, self::TABLE, 'api_token', self::OTHER, 50, 0, false);
        $this->subject->reset($this->dataHandler);
        $this->subject->settle($this->dataHandler);
        $this->subject->settle($other);

        self::assertSame([self::CLEARED, ''], array_column($this->rows[self::TABLE], 'api_token'));
    }

    /**
     * The draft stayed in the vault because the translation held it.
     */
    #[Test]
    public function aClearedDraftLeavesTheVaultOnceNoTranslationHoldsIt(): void
    {
        $this->rows[self::TABLE] = [
            $this->translation(7),
            $this->version(70, 7, ['api_token' => self::DRAFT]),
        ];
        $this->vaultService->expects(self::once())->method('delete')->with(self::DRAFT, self::isString());

        $this->clearDraft(self::DRAFT);
        $this->subject->settle($this->dataHandler);

        self::assertSame([self::CLEARED, ''], array_column($this->rows[self::TABLE], 'api_token'));
        self::assertSame([[7, 70]], $this->recorded);
        self::assertSame([], $this->logEntries);
        self::assertCount(1, $this->flashMessages);
        self::assertStringContainsString('"api_token"', $this->flashMessages[0]->getMessage());
        self::assertStringContainsString('workspace', $this->flashMessages[0]->getMessage());
        self::assertStringContainsString(' 1 translation', $this->flashMessages[0]->getMessage());
    }

    #[Test]
    public function aClearedDraftStaysInTheVaultWhileAnotherRowHoldsIt(): void
    {
        $this->rows[self::TABLE] = [
            $this->translation(7),
            $this->version(70, 7, ['api_token' => self::DRAFT]),
            $this->version(80, 8, ['api_token' => self::DRAFT, 'l10n_parent' => 50]),
        ];
        $this->vaultService->expects(self::never())->method('delete');

        $this->clearDraft(self::DRAFT);
        $this->subject->settle($this->dataHandler);

        self::assertSame('', $this->row(self::TABLE, 70)['api_token']);
        self::assertSame(self::DRAFT, $this->row(self::TABLE, 80)['api_token']);
    }

    #[Test]
    public function aDraftNoTranslationWasEmptiedOfIsLeftToTheSaveItself(): void
    {
        $this->rows[self::TABLE] = [$this->translation(7)];
        $this->vaultService->expects(self::never())->method('delete');

        $this->clearDraft(self::DRAFT);
        $this->subject->settle($this->dataHandler);

        self::assertSame([], $this->flashMessages);
    }

    /**
     * The live secret goes with the publish, not with the staged clear.
     */
    #[Test]
    public function aStagedClearNeverDeletesTheLiveSecret(): void
    {
        $this->rows[self::TABLE] = [$this->translation(7), $this->version(70, 7)];
        $this->vaultService->expects(self::never())->method('delete');

        $this->clearDraft(self::CLEARED);
        $this->subject->settle($this->dataHandler);

        self::assertSame([self::CLEARED, ''], array_column($this->rows[self::TABLE], 'api_token'));
        self::assertSame([[7, 70]], $this->recorded);
    }

    /**
     * Publishing the clear would delete the secret the live translation holds,
     * which is not the one the editor may delete.
     */
    #[Test]
    public function aVersionWhoseLiveTranslationHoldsAnotherSecretIsLeftAlone(): void
    {
        $this->rows[self::TABLE] = [
            $this->translation(7, ['api_token' => self::OTHER]),
            $this->version(70, 7, ['api_token' => self::DRAFT]),
        ];
        $this->vaultService->expects(self::never())->method('delete');

        $this->clearDraft(self::DRAFT);
        $this->subject->settle($this->dataHandler);

        self::assertSame([self::OTHER, self::DRAFT], array_column($this->rows[self::TABLE], 'api_token'));
        self::assertSame([], $this->recorded);
        self::assertSame([], $this->flashMessages);
    }

    /**
     * It has no live record a publish could clear.
     */
    #[Test]
    public function aTranslationThatExistsInTheWorkspaceOnlyIsEmptiedWithoutARecordedClear(): void
    {
        $this->rows[self::TABLE] = [$this->version(70, 0, ['api_token' => self::DRAFT])];
        $this->vaultService->expects(self::once())->method('delete')->with(self::DRAFT);

        $this->clearDraft(self::DRAFT);
        $this->subject->settle($this->dataHandler);

        self::assertSame('', $this->row(self::TABLE, 70)['api_token']);
        self::assertSame([], $this->recorded);
    }

    #[Test]
    public function aVersionKeepsItsSecretWhenItsClearCannotBeRecorded(): void
    {
        $this->rows[self::TABLE] = [
            $this->translation(7),
            $this->version(70, 7, ['api_token' => self::DRAFT]),
        ];
        $this->vaultService->expects(self::never())->method('delete');

        $this->clearDraft(self::DRAFT, static function (): never {
            throw new RuntimeException('The clear cannot be recorded', 1798794001);
        });
        $this->subject->settle($this->dataHandler);

        self::assertSame(self::DRAFT, $this->row(self::TABLE, 70)['api_token']);
        self::assertSame([], $this->flashMessages);
        $this->assertFailureIsLogged(self::DRAFT);
    }

    #[Test]
    public function aFailedLookupIsReportedAndTheNextClearStillSettled(): void
    {
        $GLOBALS['TCA']['tx_broken'] = $GLOBALS['TCA'][self::TABLE];
        $this->brokenTables          = ['tx_broken'];
        $this->rows[self::TABLE]     = [$this->translation(6)];

        $this->subject->collect($this->dataHandler, 'tx_broken', 'api_token', self::OTHER, 3, 0, false);
        $this->clear();
        $this->subject->settle($this->dataHandler);

        self::assertSame('', $this->row(self::TABLE, 6)['api_token']);
        self::assertCount(1, $this->flashMessages);
        $this->assertFailureIsLogged(self::OTHER, 'tx_broken', 3);
    }

    #[Test]
    public function aDraftThatIsGoneAlreadyIsNoFailure(): void
    {
        $this->rows[self::TABLE] = [$this->translation(7), $this->version(70, 7, ['api_token' => self::DRAFT])];
        $this->vaultService->expects(self::once())->method('delete')->willThrowException(SecretNotFoundException::forIdentifier(self::DRAFT));

        $this->clearDraft(self::DRAFT);
        $this->subject->settle($this->dataHandler);

        self::assertSame([], $this->logEntries);
        self::assertCount(1, $this->flashMessages);
    }

    #[Test]
    public function aDraftThatCannotBeDeletedIsReported(): void
    {
        $this->rows[self::TABLE] = [$this->translation(7), $this->version(70, 7, ['api_token' => self::DRAFT])];
        $this->vaultService->expects(self::once())->method('delete')->willThrowException(new RuntimeException('The vault refused ' . self::DRAFT, 1798794002));

        $this->clearDraft(self::DRAFT);
        $this->subject->settle($this->dataHandler);

        self::assertSame('', $this->row(self::TABLE, 70)['api_token']);
        $this->assertFailureIsLogged(self::DRAFT);
    }

    /**
     * Only an element that holds the identifier as its whole value is changed.
     */
    #[Test]
    public function aSecretInsideAFlexFormIsRemovedFromItsElement(): void
    {
        $holding = '<data><key>' . self::CLEARED . '</key><label>kept</label></data>';
        $naming  = '<data><note>was ' . self::CLEARED . ' before</note></data>';

        $this->rows[self::TABLE] = [
            $this->translation(6, ['settings' => $holding]),
            $this->translation(7, ['settings' => $naming]),
        ];

        $this->subject->collect($this->dataHandler, self::TABLE, 'settings', self::CLEARED, 5, 0, true);
        $this->subject->settle($this->dataHandler);

        self::assertSame(
            ['<data><key></key><label>kept</label></data>', $naming],
            array_column($this->rows[self::TABLE], 'settings'),
        );
        self::assertCount(1, $this->flashMessages);
        self::assertStringContainsString(' 1 translation', $this->flashMessages[0]->getMessage());
    }

    /**
     * The live record 5 lost its secret.
     */
    private function clear(): void
    {
        $this->subject->collect($this->dataHandler, self::TABLE, 'api_token', self::CLEARED, 5, 0, false);
    }

    /**
     * The version of record 5 in workspace 1 was cleared; the record itself
     * holds the secret CLEARED.
     *
     * @param (Closure(int, int): void)|null $record
     */
    private function clearDraft(string $identifier, ?Closure $record = null): void
    {
        $this->subject->collect($this->dataHandler, self::TABLE, 'api_token', $identifier, 5, 1, false, [
            'live'   => self::CLEARED,
            'record' => $record ?? function (int $liveUid, int $versionUid): void {
                $this->recorded[] = [$liveUid, $versionUid];
            },
        ]);
    }

    /**
     * @param array<string, mixed> $columns
     *
     * @return array<string, mixed>
     */
    private function translation(int $uid, array $columns = []): array
    {
        $columns += ['l10n_parent' => 5];

        return $columns + [
            'uid'         => $uid,
            'l10n_source' => $columns['l10n_parent'],
            'l10n_state'  => null,
            't3ver_oid'   => 0,
            't3ver_wsid'  => 0,
            'deleted'     => 0,
            'api_token'   => self::CLEARED,
        ];
    }

    /**
     * @param array<string, mixed> $columns
     *
     * @return array<string, mixed>
     */
    private function version(int $uid, int $liveUid, array $columns = []): array
    {
        return $this->translation($uid, $columns + ['t3ver_oid' => $liveUid, 't3ver_wsid' => 1]);
    }

    /**
     * The editor reads the field and a reference, the server log the record.
     */
    private function assertFailureIsLogged(string $identifier, string $table = self::TABLE, int $uid = 5): void
    {
        self::assertCount(1, $this->diagnostics);
        $diagnostic = $this->diagnostics[0];
        self::assertSame([$table, 'api_token', $uid], [$diagnostic['table'] ?? null, $diagnostic['field'] ?? null, $diagnostic['uid'] ?? null]);
        self::assertIsString($diagnostic['reference'] ?? null);

        self::assertCount(1, $this->logEntries);
        [$loggedTable, $loggedUid, $action, $error, $details] = $this->logEntries[0];
        self::assertSame([$table, $uid, 2, 1], [$loggedTable, $loggedUid, $action, $error]);
        self::assertStringContainsString('"api_token"', $details);
        self::assertStringContainsString($diagnostic['reference'], $details);
        self::assertStringNotContainsString($identifier, $details);
    }
}
