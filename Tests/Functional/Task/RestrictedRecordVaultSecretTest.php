<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Functional\Task;

use Netresearch\NrVault\Crypto\EncryptionServiceInterface;
use Netresearch\NrVault\Hook\DataHandlerHook;
use Netresearch\NrVault\Hook\FlexFormVaultHook;
use Netresearch\NrVault\Hook\WorkspaceSecretDrafts;
use Netresearch\NrVault\Hook\WorkspaceVersionLookup;
use Netresearch\NrVault\Service\VaultServiceInterface;
use Netresearch\NrVault\Tests\Functional\AbstractVaultFunctionalTestCase;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use TYPO3\CMS\Core\Database\Connection;
use TYPO3\CMS\Core\DataHandling\DataHandler;
use TYPO3\CMS\Core\Information\Typo3Version;
use TYPO3\CMS\Core\Localization\LanguageServiceFactory;
use TYPO3\CMS\Core\Schema\TcaSchemaFactory;
use TYPO3\CMS\Core\Utility\GeneralUtility;
use TYPO3\TestingFramework\Core\Functional\Framework\DataHandling\ActionService;

use function sprintf;

/**
 * A record that is hidden, not started yet or expired is an ordinary record
 * to the backend. Core deletes, copies, saves and publishes it, so every row
 * lookup of the vault hooks has to see it (#665).
 */
#[CoversClass(DataHandlerHook::class)]
#[CoversClass(FlexFormVaultHook::class)]
#[CoversClass(WorkspaceVersionLookup::class)]
final class RestrictedRecordVaultSecretTest extends AbstractVaultFunctionalTestCase
{
    private const TABLE = 'tx_nrvaulttest_versioned';

    private const FLEX_TABLE = 'tx_nrvaulttest_versionedflex';

    private const WORKSPACE = 1;

    private const DATA_STRUCTURE = '<T3DataStructure><sheets><sDEF><ROOT><type>array</type><el>
        <apiKey><label>API Key</label><config><type>input</type>%s</config></apiKey>
    </el></ROOT></sDEF></sheets></T3DataStructure>';

    /** @var list<string> */
    protected array $testExtensionsToLoad = [
        'netresearch/nr-vault',
        __DIR__ . '/../Fixtures/Extensions/nr_vault_test',
    ];

    /** @var list<string> */
    protected array $coreExtensionsToLoad = ['backend', 'frontend', 'scheduler', 'workspaces'];

    protected ?string $backendUserFixture = __DIR__ . '/../Hook/Fixtures/be_users.csv';

    protected function setUp(): void
    {
        parent::setUp();

        $this->importCSVDataSet(__DIR__ . '/../Hook/Fixtures/pages.csv');
        $this->importCSVDataSet(__DIR__ . '/Fixtures/sys_workspace.csv');
        $GLOBALS['LANG'] = $this->get(LanguageServiceFactory::class)->createFromUserPreferences(null);
    }

    /**
     * @return iterable<string, array{array<string, int>}>
     */
    public static function restrictions(): iterable
    {
        yield 'hidden' => [['hidden' => 1]];
        yield 'before its start time' => [['starttime' => 2147483647]];
        yield 'past its end time' => [['endtime' => 1]];
    }

    /**
     * @param array<string, int> $restriction
     */
    #[Test]
    #[DataProvider('restrictions')]
    public function deletingTheRecordDeletesItsSecret(array $restriction): void
    {
        $actionService = new ActionService();
        $uid           = $this->createRecord($actionService, self::TABLE, ['api_key' => 'live-value']);
        $identifier    = $this->fieldOf($uid);
        $this->restrict(self::TABLE, $uid, $restriction);

        $actionService->deleteRecord(self::TABLE, $uid);

        self::assertSame('1', $this->columnOf(self::TABLE, $uid, 'deleted'));
        self::assertFalse($this->get(VaultServiceInterface::class)->exists($identifier));
    }

    /**
     * @param array<string, int> $restriction
     */
    #[Test]
    #[DataProvider('restrictions')]
    public function copyingTheRecordGivesTheCopyItsOwnSecret(array $restriction): void
    {
        $actionService = new ActionService();
        $uid           = $this->createRecord($actionService, self::TABLE, ['api_key' => 'live-value']);
        $identifier    = $this->fieldOf($uid);
        $this->restrict(self::TABLE, $uid, $restriction);

        $copied = $actionService->copyRecord(self::TABLE, $uid, 1);
        $copies = $copied[self::TABLE] ?? null;
        self::assertIsArray($copies);
        $copyUid = $copies[$uid] ?? null;
        self::assertIsInt($copyUid);

        $copyIdentifier = $this->fieldOf($copyUid);
        self::assertNotSame('', $copyIdentifier, 'The copy must reference a secret');
        self::assertNotSame($identifier, $copyIdentifier, 'The copy must not share the secret');
        self::assertSame('live-value', $this->get(VaultServiceInterface::class)->retrieve($copyIdentifier));
    }

    /**
     * A save by the live uid reaches the existing version, whose row says
     * which live record the submitted value belongs to.
     *
     * @param array<string, int> $restriction
     */
    #[Test]
    #[DataProvider('restrictions')]
    public function aNewSecretIsStoredForAnExistingVersion(array $restriction): void
    {
        $actionService = new ActionService();
        $liveUid       = $this->createRecord($actionService, self::TABLE, []);
        $versionUid    = $this->createVersion($actionService, self::TABLE, $liveUid);
        $this->restrict(self::TABLE, $versionUid, $restriction);

        $actionService->modifyRecord(self::TABLE, $liveUid, ['api_key' => 'version-value']);

        $identifier = $this->fieldOf($versionUid);
        self::assertNotSame('', $identifier);
        self::assertSame('version-value', $this->get(VaultServiceInterface::class)->retrieve($identifier));
    }

    /**
     * Core did not publish the version: its row is still there, so the change
     * staged on it is not applied and the version keeps it.
     *
     * @param array<string, int> $restriction
     */
    #[Test]
    #[DataProvider('restrictions')]
    public function aStagedChangeOfAVersionCoreDidNotPublishIsNotApplied(array $restriction): void
    {
        $actionService                   = new ActionService();
        $vaultService                    = $this->get(VaultServiceInterface::class);
        [$liveUid, $versionUid, $liveId] = $this->stageOnVersion($actionService, 'staged-value');
        $draftId                         = $this->fieldOf($versionUid);
        $this->restrict(self::TABLE, $versionUid, $restriction);

        $this->publishWithoutCore(self::TABLE, $liveUid, $versionUid);

        self::assertSame('live-value', $vaultService->retrieve($liveId), 'The live secret is not changed');
        self::assertSame($draftId, $this->fieldOf($versionUid), 'The version gets its draft back');
        self::assertSame('staged-value', $vaultService->retrieve($draftId), 'The draft stays');
        self::assertSame($draftId, $this->recordedFor($liveUid), 'The workspace still records the change');
    }

    /**
     * @param array<string, int> $restriction
     */
    #[Test]
    #[DataProvider('restrictions')]
    public function aStagedClearOfAVersionCoreDidNotPublishIsNotApplied(array $restriction): void
    {
        $actionService                   = new ActionService();
        [$liveUid, $versionUid, $liveId] = $this->stageOnVersion($actionService, '');
        $this->restrict(self::TABLE, $versionUid, $restriction);

        $this->publishWithoutCore(self::TABLE, $liveUid, $versionUid);

        self::assertTrue($this->get(VaultServiceInterface::class)->exists($liveId), 'The live secret stays');
        self::assertSame('', $this->recordedFor($liveUid), 'The workspace still records the clear');
    }

    /**
     * @param array<string, int> $restriction
     */
    #[Test]
    #[DataProvider('restrictions')]
    public function aVersionCoreDidNotDiscardKeepsItsRecordedChange(array $restriction): void
    {
        $actionService          = new ActionService();
        [$liveUid, $versionUid] = $this->stageOnVersion($actionService, 'staged-value');
        $draftId                = $this->fieldOf($versionUid);
        $this->restrict(self::TABLE, $versionUid, $restriction);

        $hook        = $this->get(DataHandlerHook::class);
        $dataHandler = GeneralUtility::makeInstance(DataHandler::class);
        $dataHandler->start([], []);
        $hook->processCmdmap_preProcess('version', self::TABLE, $liveUid, ['action' => 'clearWSID'], $dataHandler, false);
        $hook->processCmdmap_discardAction(self::TABLE, $versionUid, $this->rowOf(self::TABLE, $versionUid));
        $hook->processCmdmap_postProcess('version', self::TABLE, $liveUid, ['action' => 'clearWSID'], $dataHandler, false);

        self::assertSame($draftId, $this->recordedFor($liveUid));
    }

    /**
     * @param array<string, int> $restriction
     */
    #[Test]
    #[DataProvider('restrictions')]
    public function aFlexFormVersionCoreDidNotPublishGetsItsSecretBack(array $restriction): void
    {
        $actionService = new ActionService();
        $liveUid       = $this->createRecord($actionService, self::FLEX_TABLE, []);
        $versionUid    = $this->createVersion($actionService, self::FLEX_TABLE, $liveUid);
        $actionService->modifyRecord(self::FLEX_TABLE, $versionUid, ['settings' => $this->flex('version-value')]);
        $versionXml = $this->columnOf(self::FLEX_TABLE, $versionUid, 'settings');
        $versionId  = $this->flexIdentifierIn($versionXml);
        $GLOBALS['BE_USER']->setWorkspace(0);
        $actionService->modifyRecord(self::FLEX_TABLE, $liveUid, ['settings' => $this->flex('live-value')]);
        $this->restrict(self::FLEX_TABLE, $versionUid, $restriction);

        $this->publishWithoutCore(self::FLEX_TABLE, $liveUid, $versionUid);

        self::assertSame($versionXml, $this->columnOf(self::FLEX_TABLE, $versionUid, 'settings'));
        self::assertSame('version-value', $this->get(VaultServiceInterface::class)->retrieve($versionId));
    }

    /**
     * The record type selects the data structure. A save that submits only
     * the FlexForm column takes the type from the stored row.
     *
     * @param array<string, int> $restriction
     */
    #[Test]
    #[DataProvider('restrictions')]
    public function aFlexFormSecretIsStoredWhereTheStoredTypeSelectsTheDataStructure(array $restriction): void
    {
        $this->registerDataStructureOfType('text');
        $actionService = new ActionService();
        $uid           = $this->createRecord($actionService, 'tt_content', ['CType' => 'text'], 'header');
        $this->restrict('tt_content', $uid, $restriction);

        $actionService->modifyRecord('tt_content', $uid, ['pi_flexform' => $this->flex('typed-value')]);

        $identifier = $this->flexIdentifierIn($this->columnOf('tt_content', $uid, 'pi_flexform'));
        self::assertSame('typed-value', $this->get(VaultServiceInterface::class)->retrieve($identifier));
    }

    /**
     * A record whose live secret has a change staged on its version: a new
     * value, or a clear for ''. Leaves the backend user in the workspace.
     *
     * @return array{int, int, string} live uid, version uid, live identifier
     */
    private function stageOnVersion(ActionService $actionService, string $value): array
    {
        $liveUid    = $this->createRecord($actionService, self::TABLE, ['api_key' => 'live-value']);
        $liveId     = $this->fieldOf($liveUid);
        $versionUid = $this->createVersion($actionService, self::TABLE, $liveUid);
        $actionService->modifyRecord(self::TABLE, $versionUid, ['api_key' => [
            'value'             => $value,
            '_vault_identifier' => $liveId,
            '_vault_checksum'   => $value === '' ? '' : $this->get(EncryptionServiceInterface::class)->calculateChecksum('live-value'),
        ]]);

        return [$liveUid, $versionUid, $liveId];
    }

    /**
     * The hook calls of a publish command that core did not carry out.
     */
    private function publishWithoutCore(string $table, int $liveUid, int $versionUid): void
    {
        $dataHandler = GeneralUtility::makeInstance(DataHandler::class);
        $dataHandler->start([], []);
        $value = ['action' => 'swap', 'swapWith' => $versionUid];
        $hook  = $this->get($table === self::FLEX_TABLE ? FlexFormVaultHook::class : DataHandlerHook::class);
        $hook->processCmdmap_preProcess('version', $table, $liveUid, $value, $dataHandler, false);
        $hook->processCmdmap_postProcess('version', $table, $liveUid, $value, $dataHandler, false);
    }

    /**
     * @param array<string, mixed> $values
     */
    private function createRecord(ActionService $actionService, string $table, array $values, string $titleField = 'title'): int
    {
        $created     = $actionService->createNewRecord($table, 1, [$titleField => 'Live record'] + $values);
        $createdUids = $created[$table] ?? null;
        self::assertIsArray($createdUids);
        $uid = $createdUids[0] ?? null;
        self::assertIsInt($uid);

        return $uid;
    }

    /**
     * Leaves the backend user in the workspace.
     */
    private function createVersion(ActionService $actionService, string $table, int $liveUid): int
    {
        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $actionService->modifyRecord($table, $liveUid, ['title' => 'Workspace record']);

        $queryBuilder = $this->getConnectionPool()->getQueryBuilderForTable($table);
        $queryBuilder->getRestrictions()->removeAll();
        $uid = $queryBuilder->select('uid')->from($table)->where(
            $queryBuilder->expr()->eq('t3ver_oid', $queryBuilder->createNamedParameter($liveUid, Connection::PARAM_INT)),
        )->executeQuery()->fetchOne();
        self::assertIsNumeric($uid);

        return (int) $uid;
    }

    /**
     * @param array<string, int> $restriction
     */
    private function restrict(string $table, int $uid, array $restriction): void
    {
        $this->getConnectionPool()->getConnectionForTable($table)->update($table, $restriction, ['uid' => $uid]);
    }

    /**
     * @return array<string, mixed>
     */
    private function flex(string $value): array
    {
        return ['data' => ['sDEF' => ['lDEF' => ['apiKey' => ['vDEF' => ['value' => $value, '_vault_identifier' => '']]]]]];
    }

    private function flexIdentifierIn(string $xml): string
    {
        self::assertSame(1, preg_match('#<value index="vDEF">([^<]+)</value>#', $xml, $matches), 'The FlexForm must hold an identifier: ' . $xml);

        return $matches[1];
    }

    private function recordedFor(int $liveUid): ?string
    {
        return $this->get(WorkspaceSecretDrafts::class)->recorded(self::TABLE, $liveUid, 'api_key', self::WORKSPACE);
    }

    private function fieldOf(int $uid): string
    {
        return $this->columnOf(self::TABLE, $uid, 'api_key');
    }

    private function columnOf(string $table, int $uid, string $column): string
    {
        $value = $this->rowOf($table, $uid)[$column] ?? null;
        self::assertIsScalar($value);

        return (string) $value;
    }

    /**
     * @return array<string, mixed>
     */
    private function rowOf(string $table, int $uid): array
    {
        $queryBuilder = $this->getConnectionPool()->getQueryBuilderForTable($table);
        $queryBuilder->getRestrictions()->removeAll();
        $row = $queryBuilder->select('*')->from($table)->where(
            $queryBuilder->expr()->eq('uid', $queryBuilder->createNamedParameter($uid, Connection::PARAM_INT)),
        )->executeQuery()->fetchAssociative();
        self::assertIsArray($row);

        return $row;
    }

    /**
     * `tt_content.pi_flexform` holds a vault secret for this content type and
     * a plain input for every other one.
     */
    private function registerDataStructureOfType(string $type): void
    {
        $vault = sprintf(self::DATA_STRUCTURE, '<renderType>vaultSecret</renderType>');
        $plain = sprintf(self::DATA_STRUCTURE, '');

        $config = ['type' => 'flex'];
        if ((new Typo3Version())->getMajorVersion() >= 14) {
            $config['ds'] = $plain;
            $override     = ['types' => [$type => [
                'showitem'         => 'CType, header, pi_flexform',
                'columnsOverrides' => ['pi_flexform' => ['config' => ['ds' => $vault]]],
            ]]];
        } else {
            $config['ds']              = ['default' => $plain, $type => $vault];
            $config['ds_pointerField'] = 'CType';
            $override                  = [];
        }

        $tca = $GLOBALS['TCA'];
        self::assertIsArray($tca);
        self::assertIsArray($tca['tt_content']);
        self::assertIsArray($tca['tt_content']['columns']);
        self::assertIsArray($tca['tt_content']['columns']['pi_flexform']);
        $tca['tt_content']['columns']['pi_flexform']['config'] = $config;
        $tca['tt_content']                                     = array_replace_recursive($tca['tt_content'], $override);
        $GLOBALS['TCA']                                        = $tca;

        /** @phpstan-ignore method.internal */
        $this->get(TcaSchemaFactory::class)->rebuild($tca);
    }
}
