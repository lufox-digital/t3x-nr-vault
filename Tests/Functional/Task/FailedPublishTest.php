<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Functional\Task;

use Netresearch\NrVault\Audit\AuditLogServiceInterface;
use Netresearch\NrVault\Crypto\EncryptionServiceInterface;
use Netresearch\NrVault\Hook\DataHandlerHook;
use Netresearch\NrVault\Hook\FlexFormVaultHook;
use Netresearch\NrVault\Hook\PreparedVersionRows;
use Netresearch\NrVault\Hook\WorkspaceSecretDrafts;
use Netresearch\NrVault\Service\VaultServiceInterface;
use Netresearch\NrVault\Tests\Functional\AbstractVaultFunctionalTestCase;
use Netresearch\NrVault\Tests\Functional\Fixtures\CallbackDataHandlerHook;
use Netresearch\NrVault\Tests\Functional\Fixtures\EventListenerTrait;
use Netresearch\NrVault\Tests\Functional\Fixtures\QueryRecorder\QueryRecordingMiddleware;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use Symfony\Component\Process\Process;
use TYPO3\CMS\Core\Core\Environment;
use TYPO3\CMS\Core\Database\Connection;
use TYPO3\CMS\Core\DataHandling\DataHandler;
use TYPO3\CMS\Core\Information\Typo3Version;
use TYPO3\CMS\Core\Utility\GeneralUtility;
use TYPO3\CMS\Workspaces\Event\AfterRecordPublishedEvent;
use TYPO3\TestingFramework\Core\Functional\Framework\DataHandling\ActionService;
use UnexpectedValueException;

use function array_map;
use function dirname;
use function implode;
use function is_scalar;

/**
 * A publish that throws after the vault hooks set the fields of the version to
 * the live identifiers (#677). The version gets back what it held.
 */
#[CoversClass(DataHandlerHook::class)]
#[CoversClass(FlexFormVaultHook::class)]
#[CoversClass(PreparedVersionRows::class)]
#[CoversClass(WorkspaceSecretDrafts::class)]
final class FailedPublishTest extends AbstractVaultFunctionalTestCase
{
    use EventListenerTrait;

    private const TABLE = 'tx_nrvaulttest_versioned';

    private const FLEX_TABLE = 'tx_nrvaulttest_versionedflex';

    /** Translated, with an `l10n_mode = exclude` vault field. */
    private const TRANSLATED_TABLE = 'tx_nrvaulttest_versionedl10n';

    private const WORKSPACE = 1;

    private const FAILURE = 1798052501;

    private const IDENTIFIER_PATTERN = '/[0-9a-f]{8}-[0-9a-f-]{27}/';

    /** @var list<string> */
    protected array $testExtensionsToLoad = [
        'netresearch/nr-vault',
        __DIR__ . '/../Fixtures/Extensions/nr_vault_test',
    ];

    /** @var list<string> */
    protected array $coreExtensionsToLoad = ['backend', 'frontend', 'scheduler', 'workspaces'];

    /** @var array<string, mixed> */
    protected array $configurationToUseInTestInstance = [
        'DB' => [
            'Connections' => [
                'Default' => [
                    'driverMiddlewares' => [
                        'nr-vault-test-query-recorder' => [
                            'target' => QueryRecordingMiddleware::class,
                        ],
                    ],
                ],
            ],
        ],
        'SC_OPTIONS' => [
            't3lib/class.t3lib_tcemain.php' => [
                'processCmdmapClass' => ['nr_vault_test_callback' => CallbackDataHandlerHook::class],
            ],
        ],
    ];

    protected ?string $backendUserFixture = __DIR__ . '/../Hook/Fixtures/be_users.csv';

    private ActionService $actionService;

    private VaultServiceInterface $vaultService;

    protected function setUp(): void
    {
        parent::setUp();

        $this->importCSVDataSet(__DIR__ . '/../Hook/Fixtures/pages.csv');
        $this->importCSVDataSet(__DIR__ . '/Fixtures/sys_workspace.csv');
        $this->actionService = new ActionService();
        $this->vaultService  = $this->get(VaultServiceInterface::class);
    }

    protected function tearDown(): void
    {
        CallbackDataHandlerHook::$beforeCommand   = null;
        QueryRecordingMiddleware::$refusedPattern = null;

        try {
            self::assertTrue($this->get(AuditLogServiceInterface::class)->verifyHashChain()->isValid(), 'The audit chain must verify after the scenario');
        } finally {
            parent::tearDown();
        }
    }

    #[Test]
    public function theNextCommandGivesTheVersionItsDraftBack(): void
    {
        [$liveUid, $versionUid, $liveId, $draftId] = $this->createStagedDraft();
        $otherUid                                  = $this->createRecord(self::TABLE, []);
        $this->failPublish(self::TABLE, $liveUid, $versionUid);
        self::assertSame($liveId, $this->columnOf(self::TABLE, $versionUid, 'api_key'), 'The failed publish left the prepared row');

        $this->actionService->deleteRecord(self::TABLE, $otherUid);

        self::assertSame($draftId, $this->columnOf(self::TABLE, $versionUid, 'api_key'));
        $this->publish(self::TABLE, $liveUid, $versionUid);
        self::assertSame('draft-value', $this->vaultService->retrieve($liveId), 'The staged change is still there to publish');
    }

    /**
     * The same version is published again at once, while the DataHandler of the
     * first attempt is still referenced.
     */
    #[Test]
    public function aRepeatedPublishAppliesTheStagedChange(): void
    {
        [$liveUid, $versionUid, $liveId, $draftId] = $this->createStagedDraft();
        $failedDataHandler                         = $this->failPublish(self::TABLE, $liveUid, $versionUid);

        $this->publish(self::TABLE, $liveUid, $versionUid);

        self::assertNotSame([], $failedDataHandler->cmdmap);
        self::assertSame('draft-value', $this->vaultService->retrieve($liveId));
        self::assertFalse($this->vaultService->exists($draftId));
    }

    /**
     * The version could not be put back before it is published again, so its
     * row still names the live secret.
     */
    #[Test]
    public function aRepeatedPublishAppliesTheStagedChangeOfAVersionThatCouldNotBePutBack(): void
    {
        [$liveUid, $versionUid, $liveId, $draftId] = $this->createStagedDraft();
        $failedDataHandler                         = $this->failPublish(self::TABLE, $liveUid, $versionUid);

        $this->publishWithoutPuttingBack(self::TABLE, $liveUid, $versionUid);

        self::assertNotSame([], $failedDataHandler->cmdmap);
        self::assertSame($liveId, $this->columnOf(self::TABLE, $liveUid, 'api_key'));
        self::assertSame('draft-value', $this->vaultService->retrieve($liveId), 'The staged change is applied');
        self::assertFalse($this->vaultService->exists($draftId));
    }

    /**
     * The workspace cleared the field, and the first publish could not read
     * that. The version could not be put back since, so it names the live
     * secret, and core publishes what it names. The live secret is deleted
     * only when the column could be emptied after all.
     */
    #[Test]
    #[DataProvider('outcomesOfEmptyingTheVersion')]
    public function aRepeatedPublishNeverLeavesTheIdentifierOfADeletedSecret(?int $refusals): void
    {
        $liveUid = $this->createRecord(self::TABLE, ['api_key' => 'live-value']);
        $liveId  = $this->columnOf(self::TABLE, $liveUid, 'api_key');
        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $this->actionService->modifyRecord(self::TABLE, $liveUid, ['api_key' => ['value' => '', '_vault_identifier' => $liveId, '_vault_checksum' => '']]);
        $GLOBALS['BE_USER']->setWorkspace(0);
        $versionUid = $this->versionOf(self::TABLE, $liveUid);
        self::assertSame('', $this->columnOf(self::TABLE, $versionUid, 'api_key'));
        QueryRecordingMiddleware::refuse('/^SELECT .*tx_nrvault_workspace_draft/i');
        $failedDataHandler                        = $this->failPublish(self::TABLE, $liveUid, $versionUid);
        QueryRecordingMiddleware::$refusedPattern = null;
        self::assertSame($liveId, $this->columnOf(self::TABLE, $versionUid, 'api_key'), 'The failed publish left the prepared row');

        $this->publishWithoutPuttingBack(self::TABLE, $liveUid, $versionUid, $refusals);

        self::assertNotSame([], $failedDataHandler->cmdmap);
        $isCleared = $refusals !== null;
        self::assertSame($isCleared ? '' : $liveId, $this->columnOf(self::TABLE, $liveUid, 'api_key'));
        self::assertSame(!$isCleared, $this->vaultService->exists($liveId));
    }

    /**
     * Two tries to put the version back come before the publish reads it.
     *
     * @return iterable<string, array{int|null}>
     */
    public static function outcomesOfEmptyingTheVersion(): iterable
    {
        yield 'the version can be emptied' => [2];
        yield 'the version cannot be emptied' => [null];
    }

    /**
     * As for a TCA field. The secret the version held is deleted, because the
     * live record keeps its own.
     */
    #[Test]
    public function aRepeatedPublishSettlesAFlexFormVersionThatCouldNotBePutBack(): void
    {
        [$liveUid, $versionUid, $versionXml] = $this->createFlexVersion();
        self::assertSame(1, preg_match(self::IDENTIFIER_PATTERN, $versionXml, $match));
        $liveXml           = $this->columnOf(self::FLEX_TABLE, $liveUid, 'settings');
        $failedDataHandler = $this->failPublish(self::FLEX_TABLE, $liveUid, $versionUid);

        $this->publishWithoutPuttingBack(self::FLEX_TABLE, $liveUid, $versionUid);

        self::assertNotSame([], $failedDataHandler->cmdmap);
        self::assertSame($liveXml, $this->columnOf(self::FLEX_TABLE, $liveUid, 'settings'));
        self::assertFalse($this->vaultService->exists($match[0]), 'No secret is left that no row holds');
    }

    /**
     * The same DataHandler runs its command map again.
     */
    #[Test]
    public function theSameDataHandlerPublishesTheStagedChangeOnItsSecondRun(): void
    {
        [$liveUid, $versionUid, $liveId] = $this->createStagedDraft();
        $dataHandler                     = $this->failPublish(self::TABLE, $liveUid, $versionUid);

        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $dataHandler->process_cmdmap();
        $GLOBALS['BE_USER']->setWorkspace(0);

        self::assertSame('draft-value', $this->vaultService->retrieve($liveId));
    }

    #[Test]
    public function aFlexFormVersionGetsItsValueBack(): void
    {
        [$liveUid, $versionUid, $versionXml] = $this->createFlexVersion();
        $otherUid                            = $this->createRecord(self::TABLE, []);

        $this->failPublish(self::FLEX_TABLE, $liveUid, $versionUid);
        self::assertNotSame($versionXml, $this->columnOf(self::FLEX_TABLE, $versionUid, 'settings'), 'The failed publish left the prepared row');
        $this->actionService->deleteRecord(self::TABLE, $otherUid);

        self::assertSame($versionXml, $this->columnOf(self::FLEX_TABLE, $versionUid, 'settings'));
    }

    /**
     * Another request wrote the field after the failed publish.
     */
    #[Test]
    public function aLaterWriteOfTheVersionIsNotOverwritten(): void
    {
        [$liveUid, $versionUid] = $this->createStagedDraft();
        $otherUid               = $this->createRecord(self::TABLE, []);
        $this->failPublish(self::TABLE, $liveUid, $versionUid);
        $this->getConnectionPool()->getConnectionForTable(self::TABLE)->update(self::TABLE, ['api_key' => 'later-value'], ['uid' => $versionUid]);

        $this->actionService->deleteRecord(self::TABLE, $otherUid);

        self::assertSame('later-value', $this->columnOf(self::TABLE, $versionUid, 'api_key'));
    }

    /**
     * The version of a translation shares the draft. While the publish of the
     * default record is prepared, that version is the only row that names the
     * draft; it must not be deleted with it.
     */
    #[Test]
    #[DataProvider('commandsThatRemoveAVersion')]
    public function aDraftOfAPreparedVersionIsNotDeletedWithTheVersionOfItsTranslation(string $action): void
    {
        [$liveUid, $translationUid, $liveId] = $this->createTranslatedRecord();
        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $this->actionService->modifyRecord(self::TRANSLATED_TABLE, $translationUid, ['title' => 'Translation of the version']);
        $this->actionService->modifyRecord(self::TRANSLATED_TABLE, $liveUid, ['api_token' => $this->changed($liveId)]);
        $versionUid            = $this->versionOf(self::TRANSLATED_TABLE, $liveUid);
        $translationVersionUid = $this->versionOf(self::TRANSLATED_TABLE, $translationUid);
        $draftId               = $this->columnOf(self::TRANSLATED_TABLE, $versionUid, 'api_token');
        self::assertSame($draftId, $this->columnOf(self::TRANSLATED_TABLE, $translationVersionUid, 'api_token'));
        $failedDataHandler = $this->failPublish(self::TRANSLATED_TABLE, $liveUid, $versionUid);

        if ($action === 'publish') {
            $this->publish(self::TRANSLATED_TABLE, $translationUid, $translationVersionUid);
        } else {
            $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
            $this->actionService->clearWorkspaceRecord(self::TRANSLATED_TABLE, $translationVersionUid);
        }

        self::assertSame(0, $this->getConnectionPool()->getConnectionForTable(self::TRANSLATED_TABLE)->count('*', self::TRANSLATED_TABLE, ['uid' => $translationVersionUid]), 'The version of the translation is gone');
        self::assertTrue($this->vaultService->exists($draftId), 'The draft is kept for the prepared version');
        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $failedDataHandler->process_cmdmap();
        $GLOBALS['BE_USER']->setWorkspace(0);
        self::assertSame('draft-value', $this->vaultService->retrieve($liveId), 'The staged change is still there to publish');
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function commandsThatRemoveAVersion(): iterable
    {
        yield 'publish' => ['publish'];
        yield 'discard' => ['discard'];
    }

    /**
     * The version is discarded while its failed publish is still noted. The
     * draft goes with the last version that holds it.
     */
    #[Test]
    #[DataProvider('discardedVersions')]
    public function aDiscardAfterAFailedPublishLeavesNoDraftBehind(bool $translated, string $command): void
    {
        if (!str_starts_with($command, 'flush') && (new Typo3Version())->getMajorVersion() < 14) {
            self::markTestSkipped('TYPO3 13.4 has no "discard" command; it discards with the version command');
        }

        $table = $translated ? self::TRANSLATED_TABLE : self::TABLE;
        if ($translated) {
            [$liveUid, $translationUid, $liveId] = $this->createTranslatedRecord();
            $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
            $this->actionService->modifyRecord($table, $translationUid, ['title' => 'Translation of the version']);
            $this->actionService->modifyRecord($table, $liveUid, ['api_token' => $this->changed($liveId)]);
            $versionUid = $this->versionOf($table, $liveUid);
            $draftId    = $this->columnOf($table, $versionUid, 'api_token');
            $versions   = [$versionUid, $this->versionOf($table, $translationUid)];
        } else {
            [$liveUid, $versionUid, , $draftId] = $this->createStagedDraft();
            $versions                           = [str_ends_with($command, 'by the live uid') ? $liveUid : $versionUid];
        }

        $failedDataHandler = $this->failPublish($table, $liveUid, $versionUid);
        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        foreach ($versions as $version) {
            $dataHandler = GeneralUtility::makeInstance(DataHandler::class);
            $dataHandler->start([], [$table => [$version => str_starts_with($command, 'flush') ? ['version' => ['action' => 'flush']] : ['discard' => 1]]]);
            $dataHandler->process_cmdmap();
            self::assertSame(0, $this->getConnectionPool()->getConnectionForTable($table)->count('*', $table, ['uid' => $version, 't3ver_wsid' => self::WORKSPACE]), 'The version is gone');
        }

        $GLOBALS['BE_USER']->setWorkspace(0);
        self::assertNotSame([], $failedDataHandler->cmdmap, 'The failed DataHandler is still referenced');
        self::assertFalse($this->vaultService->exists($draftId), 'No secret is left that no row holds');
    }

    /**
     * Another hook runs a command for the version while it is being published.
     */
    #[Test]
    #[DataProvider('nestedCommands')]
    public function aCommandForTheSameVersionInsideAPublishKeepsItsPreparation(bool $isFlexForm, bool $byLiveUid, string $action): void
    {
        $table = $isFlexForm ? self::FLEX_TABLE : self::TABLE;
        if ($isFlexForm) {
            [$liveUid, $versionUid] = $this->createFlexVersion();
        } else {
            [$liveUid, $versionUid] = $this->createStagedDraft();
        }

        $column                                 = $isFlexForm ? 'settings' : 'api_key';
        $liveValue                              = $this->columnOf($table, $liveUid, $column);
        CallbackDataHandlerHook::$beforeCommand = static function () use ($table, $liveUid, $versionUid, $byLiveUid, $action): void {
            $dataHandler = GeneralUtility::makeInstance(DataHandler::class);
            $dataHandler->start([], [$table => [$byLiveUid ? $liveUid : $versionUid => ['version' => ['action' => $action, 'stageId' => -10, 'swapWith' => $versionUid]]]]);
            $dataHandler->process_cmdmap();
        };

        $this->publish($table, $liveUid, $versionUid);

        self::assertNull(CallbackDataHandlerHook::$beforeCommand, 'The nested command ran');
        self::assertSame($liveValue, $this->columnOf($table, $liveUid, $column), 'The live record keeps its identifier');
        preg_match(self::IDENTIFIER_PATTERN, $liveValue, $match);
        self::assertSame($isFlexForm ? 'live-value' : 'draft-value', $this->vaultService->retrieve($match[0] ?? ''));
    }

    /**
     * @return iterable<string, array{bool, bool, string}>
     */
    public static function nestedCommands(): iterable
    {
        foreach (['TCA field' => false, 'FlexForm' => true] as $name => $isFlexForm) {
            yield $name . ', another stage' => [$isFlexForm, false, 'setStage'];
            yield $name . ', a publish' => [$isFlexForm, true, 'publish'];
        }
    }

    /**
     * @return iterable<string, array{bool, string}>
     */
    public static function discardedVersions(): iterable
    {
        yield 'without a translation' => [false, 'discard'];
        yield 'with a translation' => [true, 'discard'];
        yield 'by the live uid' => [false, 'discard by the live uid'];
        yield 'by the version command' => [false, 'flush'];
        yield 'by the live uid, by the version command' => [false, 'flush by the live uid'];
        yield 'with a translation, by the version command' => [true, 'flush'];
    }

    /**
     * Another process deleted the draft meanwhile. The version keeps naming the
     * live secret: a field that names a deleted secret refuses a new value.
     */
    #[Test]
    public function aVersionDoesNotGetADeletedSecretBack(): void
    {
        [$liveUid, $versionUid, $liveId, $draftId] = $this->createStagedDraft();
        $otherUid                                  = $this->createRecord(self::TABLE, []);
        $this->failPublish(self::TABLE, $liveUid, $versionUid);
        $this->vaultService->delete($draftId);

        $this->actionService->deleteRecord(self::TABLE, $otherUid);

        self::assertSame($liveId, $this->columnOf(self::TABLE, $versionUid, 'api_key'));
        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $this->actionService->modifyRecord(self::TABLE, $liveUid, ['api_key' => $this->changed($liveId)]);
        $this->publish(self::TABLE, $liveUid, $versionUid);
        self::assertSame('draft-value', $this->vaultService->retrieve($liveId), 'The change can be entered again');
    }

    #[Test]
    public function aFlexFormVersionDoesNotGetADeletedSecretBack(): void
    {
        [$liveUid, $versionUid, $versionXml] = $this->createFlexVersion();
        $otherUid                            = $this->createRecord(self::TABLE, []);
        $this->failPublish(self::FLEX_TABLE, $liveUid, $versionUid);
        $prepared = $this->columnOf(self::FLEX_TABLE, $versionUid, 'settings');
        self::assertSame(1, preg_match(self::IDENTIFIER_PATTERN, $versionXml, $match));
        $this->vaultService->delete($match[0]);

        $this->actionService->deleteRecord(self::TABLE, $otherUid);

        self::assertSame($prepared, $this->columnOf(self::FLEX_TABLE, $versionUid, 'settings'));
    }

    /**
     * A command that another hook runs inside a publish must not take the
     * preparation back: core would publish the identifier of the draft.
     */
    #[Test]
    public function aCommandInsideAPublishKeepsItsPreparation(): void
    {
        [$liveUid, $versionUid, $liveId]        = $this->createStagedDraft();
        $otherUid                               = $this->createRecord(self::TABLE, []);
        CallbackDataHandlerHook::$beforeCommand = static function () use ($otherUid): void {
            (new ActionService())->deleteRecord(self::TABLE, $otherUid);
        };

        $this->publish(self::TABLE, $liveUid, $versionUid);

        self::assertSame($liveId, $this->columnOf(self::TABLE, $liveUid, 'api_key'), 'The live record keeps its identifier');
        self::assertSame('draft-value', $this->vaultService->retrieve($liveId));
    }

    /**
     * #681 (3): another request rotates the live secret after the publish
     * compared it and before core published the version.
     */
    #[Test]
    public function aRotationDuringThePublishKeepsItsValueAndTheDraft(): void
    {
        [$liveUid, $versionUid, $liveId, $draftId] = $this->createStagedDraft();
        CallbackDataHandlerHook::$beforeCommand    = fn () => $this->vaultService->rotate($liveId, 'newer-value', 'Rotated by another request');

        $errors = $this->publishAndReadErrors($liveUid, $versionUid);

        self::assertSame($liveId, $this->columnOf(self::TABLE, $liveUid, 'api_key'));
        self::assertSame('newer-value', $this->vaultService->retrieve($liveId));
        self::assertSame('draft-value', $this->vaultService->retrieve($draftId), 'The staged value is not lost');
        self::assertStringContainsString('The secret staged for field "api_key" was not applied', $errors);
        self::assertStringNotContainsString('-value', $errors);
    }

    /**
     * The version of a translation shares the draft. It names the live secret
     * afterwards, so its own publish does not bring the draft back.
     */
    #[Test]
    public function aRotationDuringThePublishLeavesNoVersionWithTheDraft(): void
    {
        [$liveUid, $translationUid, $liveId] = $this->createTranslatedRecord();
        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $this->actionService->modifyRecord(self::TRANSLATED_TABLE, $translationUid, ['title' => 'Translation of the version']);
        $this->actionService->modifyRecord(self::TRANSLATED_TABLE, $liveUid, ['api_token' => $this->changed($liveId)]);
        $GLOBALS['BE_USER']->setWorkspace(0);
        $versionUid            = $this->versionOf(self::TRANSLATED_TABLE, $liveUid);
        $translationVersionUid = $this->versionOf(self::TRANSLATED_TABLE, $translationUid);
        $draftId               = $this->columnOf(self::TRANSLATED_TABLE, $versionUid, 'api_token');
        self::assertSame($draftId, $this->columnOf(self::TRANSLATED_TABLE, $translationVersionUid, 'api_token'));
        CallbackDataHandlerHook::$beforeCommand = fn () => $this->vaultService->rotate($liveId, 'newer-value', 'Rotated by another request');

        $errors = $this->publishAndReadErrors($liveUid, $versionUid, self::TRANSLATED_TABLE);

        self::assertStringContainsString('The secret staged for field "api_token" was not applied', $errors);
        self::assertSame($liveId, $this->columnOf(self::TRANSLATED_TABLE, $translationVersionUid, 'api_token'));
        self::assertSame('newer-value', $this->vaultService->retrieve($liveId));
        self::assertSame('draft-value', $this->vaultService->retrieve($draftId));
    }

    /**
     * #681 (3), for a field the workspace cleared: the live record goes on
     * using the newer value.
     */
    #[Test]
    public function aRotationDuringThePublishOfAClearKeepsTheSecretInUse(): void
    {
        $liveUid = $this->createRecord(self::TABLE, ['api_key' => 'live-value']);
        $liveId  = $this->columnOf(self::TABLE, $liveUid, 'api_key');
        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $this->actionService->modifyRecord(self::TABLE, $liveUid, ['api_key' => ['value' => '', '_vault_identifier' => $liveId, '_vault_checksum' => '']]);
        $GLOBALS['BE_USER']->setWorkspace(0);
        CallbackDataHandlerHook::$beforeCommand = fn () => $this->vaultService->rotate($liveId, 'newer-value', 'Rotated by another request');

        $errors = $this->publishAndReadErrors($liveUid, $this->versionOf(self::TABLE, $liveUid));

        self::assertSame('newer-value', $this->vaultService->retrieve($liveId));
        self::assertSame($liveId, $this->columnOf(self::TABLE, $liveUid, 'api_key'));
        self::assertStringContainsString('The clear staged for field "api_key" was not applied', $errors);
        self::assertStringNotContainsString('-value', $errors);
    }

    /**
     * Somebody also entered another secret in the live field before the clear
     * was given up.
     */
    #[Test]
    public function aLiveFieldFilledDuringThePublishOfAClearIsLeftAlone(): void
    {
        $liveUid = $this->createRecord(self::TABLE, ['api_key' => 'live-value']);
        $liveId  = $this->columnOf(self::TABLE, $liveUid, 'api_key');
        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $this->actionService->modifyRecord(self::TABLE, $liveUid, ['api_key' => ['value' => '', '_vault_identifier' => $liveId, '_vault_checksum' => '']]);
        $GLOBALS['BE_USER']->setWorkspace(0);
        $this->listen(AfterRecordPublishedEvent::class, function () use ($liveUid, $liveId): void {
            $this->vaultService->rotate($liveId, 'newer-value', 'Rotated by another request');
            $this->getConnectionPool()->getConnectionForTable(self::TABLE)->update(self::TABLE, ['api_key' => 'entered-since'], ['uid' => $liveUid]);
        });

        $this->publishAndReadErrors($liveUid, $this->versionOf(self::TABLE, $liveUid));

        self::assertSame('entered-since', $this->columnOf(self::TABLE, $liveUid, 'api_key'));
        self::assertSame('newer-value', $this->vaultService->retrieve($liveId));
    }

    /**
     * Core has written the live record when its event is dispatched, and the
     * row of the version holds the former live record until it is deleted. It
     * is no version any more that could get anything back.
     */
    #[Test]
    public function aFailureAfterCoreWroteTheLiveRecordChangesNoRow(): void
    {
        [$liveUid, $versionUid, $liveId] = $this->createStagedDraft();
        $otherUid                        = $this->createRecord(self::TABLE, []);
        $this->listen(AfterRecordPublishedEvent::class, static function (): never {
            throw new UnexpectedValueException('The listener failed', self::FAILURE);
        });

        $this->failPublish(self::TABLE, $liveUid, $versionUid, inHook: false);
        $this->actionService->deleteRecord(self::TABLE, $otherUid);

        self::assertSame($liveId, $this->columnOf(self::TABLE, $liveUid, 'api_key'));
        self::assertSame($liveId, $this->columnOf(self::TABLE, $versionUid, 'api_key'));
        self::assertSame('live-value', $this->vaultService->retrieve($liveId));
    }

    /**
     * No command follows in the request: PHP ends with the exception, or with
     * an error that no code can catch.
     */
    #[Test]
    #[DataProvider('endsOfARequest')]
    public function theEndOfTheRequestGivesTheVersionItsDraftBack(string $end, string $message): void
    {
        [, $versionUid, $liveId, $draftId] = $this->createStagedDraft();
        $configuration                     = $GLOBALS['TYPO3_CONF_VARS'];
        self::assertIsArray($configuration);
        $settings = $this->instancePath . '/failed-publish.json';
        file_put_contents($settings, json_encode([
            'autoload' => dirname(__DIR__, 3) . '/.Build/vendor/autoload.php',
            'project'  => Environment::getProjectPath(),
            'database' => $configuration['DB'] ?? null,
            'row'      => [self::TABLE, $versionUid, self::WORKSPACE, 'api_key', $draftId, $liveId],
            'end'      => $end,
        ], JSON_THROW_ON_ERROR));

        $process = new Process([PHP_BINARY, __DIR__ . '/Fixtures/failed-publish-worker.php', $settings], env: getenv());
        $process->run();

        $output = $process->getOutput() . $process->getErrorOutput();
        self::assertStringContainsString('prepared ' . $liveId, $output, 'The worker reached the prepared state');
        self::assertStringContainsString($message, $output);
        self::assertSame($draftId, $this->columnOf(self::TABLE, $versionUid, 'api_key'), $output);
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function endsOfARequest(): iterable
    {
        yield 'an exception nobody catches' => ['exception', 'The publish failed'];
        yield 'an exhausted memory limit' => ['memory', 'Allowed memory size'];
    }

    /**
     * @return DataHandler the one whose command threw
     */
    private function failPublish(string $table, int $liveUid, int $versionUid, bool $inHook = true): DataHandler
    {
        if ($inHook) {
            CallbackDataHandlerHook::$beforeCommand = static function (): never {
                throw new UnexpectedValueException('The publish failed', self::FAILURE);
            };
        }

        $dataHandler = GeneralUtility::makeInstance(DataHandler::class);
        $failure     = 0;

        try {
            $this->publish($table, $liveUid, $versionUid, $dataHandler);
        } catch (UnexpectedValueException $e) {
            $failure = $e->getCode();
        }

        self::assertSame(self::FAILURE, $failure, 'The publish must throw');

        return $dataHandler;
    }

    private function publish(string $table, int $liveUid, int $versionUid, ?DataHandler $dataHandler = null): void
    {
        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $dataHandler ??= GeneralUtility::makeInstance(DataHandler::class);
        $dataHandler->start([], [$table => [$liveUid => ['version' => ['action' => 'publish', 'swapWith' => $versionUid]]]]);

        try {
            $dataHandler->process_cmdmap();
        } finally {
            $GLOBALS['BE_USER']->setWorkspace(0);
        }
    }

    private function publishAndReadErrors(int $liveUid, int $versionUid, string $table = self::TABLE): string
    {
        $dataHandler = GeneralUtility::makeInstance(DataHandler::class);
        $this->publish($table, $liveUid, $versionUid, $dataHandler);

        /** @phpstan-ignore property.internal */
        return implode("\n", array_map(static fn (mixed $entry): string => is_scalar($entry) ? (string) $entry : '', $dataHandler->errorLog));
    }

    /**
     * Only the write that puts a version back asks for its workspace.
     */
    private function publishWithoutPuttingBack(string $table, int $liveUid, int $versionUid, ?int $refusals = null): void
    {
        QueryRecordingMiddleware::refuse('/^UPDATE\W+' . $table . '\W.* WHERE .*t3ver_wsid/i', $refusals);

        try {
            $this->publish($table, $liveUid, $versionUid);
        } finally {
            QueryRecordingMiddleware::$refusedPattern = null;
        }

        self::assertGreaterThan(0, QueryRecordingMiddleware::$refusals, 'The version could not be put back');
    }

    /**
     * @return array{int, int, string, string} live uid, version uid, live identifier, draft identifier
     */
    private function createStagedDraft(): array
    {
        $liveUid = $this->createRecord(self::TABLE, ['api_key' => 'live-value']);
        $liveId  = $this->columnOf(self::TABLE, $liveUid, 'api_key');
        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $this->actionService->modifyRecord(self::TABLE, $liveUid, ['api_key' => $this->changed($liveId)]);
        $GLOBALS['BE_USER']->setWorkspace(0);
        $versionUid = $this->versionOf(self::TABLE, $liveUid);
        $draftId    = $this->columnOf(self::TABLE, $versionUid, 'api_key');
        self::assertNotSame($liveId, $draftId);

        return [$liveUid, $versionUid, $liveId, $draftId];
    }

    /**
     * The form's value for a field that is changed from live-value to
     * draft-value.
     *
     * @return array<string, string>
     */
    private function changed(string $liveId): array
    {
        return [
            'value'             => 'draft-value',
            '_vault_identifier' => $liveId,
            '_vault_checksum'   => $this->get(EncryptionServiceInterface::class)->calculateChecksum('live-value'),
        ];
    }

    /**
     * A record and its translation, which shares its vault field.
     *
     * @return array{int, int, string} default uid, translation uid, live identifier
     */
    private function createTranslatedRecord(): array
    {
        $liveUid    = $this->createRecord(self::TRANSLATED_TABLE, ['api_token' => 'live-value']);
        $liveId     = $this->columnOf(self::TRANSLATED_TABLE, $liveUid, 'api_token');
        $connection = $this->getConnectionPool()->getConnectionForTable(self::TRANSLATED_TABLE);
        $connection->insert(self::TRANSLATED_TABLE, ['pid' => 1, 'title' => 'Translation', 'sys_language_uid' => 1, 'l10n_parent' => $liveUid, 'api_token' => $liveId]);

        return [$liveUid, (int) $connection->lastInsertId(), $liveId];
    }

    /**
     * A version whose FlexForm holds a secret of its own, while the live record
     * got one after the version was created.
     *
     * @return array{int, int, string} live uid, version uid, XML of the version
     */
    private function createFlexVersion(): array
    {
        $liveUid = $this->createRecord(self::FLEX_TABLE, []);
        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $this->actionService->modifyRecord(self::FLEX_TABLE, $liveUid, ['settings' => $this->flex('version-value')]);
        $versionUid = $this->versionOf(self::FLEX_TABLE, $liveUid);
        $versionXml = $this->columnOf(self::FLEX_TABLE, $versionUid, 'settings');
        $GLOBALS['BE_USER']->setWorkspace(0);
        $this->actionService->modifyRecord(self::FLEX_TABLE, $liveUid, ['settings' => $this->flex('live-value')]);

        return [$liveUid, $versionUid, $versionXml];
    }

    /**
     * @param array<string, mixed> $values
     */
    private function createRecord(string $table, array $values): int
    {
        $created = $this->actionService->createNewRecord($table, 1, ['title' => 'Record'] + $values);
        $uids    = $created[$table] ?? null;
        self::assertIsArray($uids);
        $uid = $uids[0] ?? null;
        self::assertIsInt($uid);

        return $uid;
    }

    /**
     * @return array<string, mixed>
     */
    private function flex(string $value): array
    {
        return ['data' => ['sDEF' => ['lDEF' => ['apiKey' => ['vDEF' => ['value' => $value]]]]]];
    }

    private function versionOf(string $table, int $liveUid): int
    {
        $uid = $this->firstValue($table, 'uid', ['t3ver_oid' => $liveUid, 't3ver_wsid' => self::WORKSPACE]);
        self::assertIsNumeric($uid);

        return (int) $uid;
    }

    private function columnOf(string $table, int $uid, string $column): string
    {
        $value = $this->firstValue($table, $column, ['uid' => $uid]);
        self::assertIsString($value);

        return $value;
    }

    /**
     * @param array<string, int> $conditions
     */
    private function firstValue(string $table, string $column, array $conditions): mixed
    {
        $queryBuilder = $this->getConnectionPool()->getQueryBuilderForTable($table);
        $queryBuilder->getRestrictions()->removeAll();
        $queryBuilder->select($column)->from($table);
        foreach ($conditions as $name => $value) {
            $queryBuilder->andWhere($queryBuilder->expr()->eq($name, $queryBuilder->createNamedParameter($value, Connection::PARAM_INT)));
        }

        return $queryBuilder->executeQuery()->fetchOne();
    }
}
