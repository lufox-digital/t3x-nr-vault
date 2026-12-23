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
use Netresearch\NrVault\Service\VaultServiceInterface;
use Netresearch\NrVault\Tests\Functional\AbstractVaultFunctionalTestCase;
use Netresearch\NrVault\Tests\Functional\Fixtures\CallbackDataHandlerHook;
use Netresearch\NrVault\Tests\Functional\Fixtures\EventListenerTrait;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use Symfony\Component\Process\Process;
use TYPO3\CMS\Core\Core\Environment;
use TYPO3\CMS\Core\Database\Connection;
use TYPO3\CMS\Core\DataHandling\DataHandler;
use TYPO3\CMS\Core\Utility\GeneralUtility;
use TYPO3\CMS\Workspaces\Event\AfterRecordPublishedEvent;
use TYPO3\TestingFramework\Core\Functional\Framework\DataHandling\ActionService;
use UnexpectedValueException;

use function dirname;

/**
 * A publish that throws after the vault hooks set the fields of the version to
 * the live identifiers (#677). The version gets back what it held.
 */
#[CoversClass(DataHandlerHook::class)]
#[CoversClass(FlexFormVaultHook::class)]
#[CoversClass(PreparedVersionRows::class)]
final class FailedPublishTest extends AbstractVaultFunctionalTestCase
{
    use EventListenerTrait;

    private const TABLE = 'tx_nrvaulttest_versioned';

    private const FLEX_TABLE = 'tx_nrvaulttest_versionedflex';

    private const WORKSPACE = 1;

    private const FAILURE = 1798052501;

    /** @var list<string> */
    protected array $testExtensionsToLoad = [
        'netresearch/nr-vault',
        __DIR__ . '/../Fixtures/Extensions/nr_vault_test',
    ];

    /** @var list<string> */
    protected array $coreExtensionsToLoad = ['backend', 'frontend', 'scheduler', 'workspaces'];

    /** @var array<string, mixed> */
    protected array $configurationToUseInTestInstance = [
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
        CallbackDataHandlerHook::$beforeCommand = null;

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
        $liveUid = $this->createRecord(self::FLEX_TABLE, []);
        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $this->actionService->modifyRecord(self::FLEX_TABLE, $liveUid, ['settings' => $this->flex('version-value')]);
        $versionUid = $this->versionOf(self::FLEX_TABLE, $liveUid);
        $versionXml = $this->columnOf(self::FLEX_TABLE, $versionUid, 'settings');
        $GLOBALS['BE_USER']->setWorkspace(0);
        $this->actionService->modifyRecord(self::FLEX_TABLE, $liveUid, ['settings' => $this->flex('live-value')]);
        $otherUid = $this->createRecord(self::TABLE, []);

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

    /**
     * @return array{int, int, string, string} live uid, version uid, live identifier, draft identifier
     */
    private function createStagedDraft(): array
    {
        $liveUid = $this->createRecord(self::TABLE, ['api_key' => 'live-value']);
        $liveId  = $this->columnOf(self::TABLE, $liveUid, 'api_key');
        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $this->actionService->modifyRecord(self::TABLE, $liveUid, ['api_key' => [
            'value'             => 'draft-value',
            '_vault_identifier' => $liveId,
            '_vault_checksum'   => $this->get(EncryptionServiceInterface::class)->calculateChecksum('live-value'),
        ]]);
        $GLOBALS['BE_USER']->setWorkspace(0);
        $versionUid = $this->versionOf(self::TABLE, $liveUid);
        $draftId    = $this->columnOf(self::TABLE, $versionUid, 'api_key');
        self::assertNotSame($liveId, $draftId);

        return [$liveUid, $versionUid, $liveId, $draftId];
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
