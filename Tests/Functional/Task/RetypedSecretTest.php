<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Functional\Task;

use Netresearch\NrVault\Audit\AuditLogServiceInterface;
use Netresearch\NrVault\Hook\DataHandlerHook;
use Netresearch\NrVault\Hook\FlexFormVaultHook;
use Netresearch\NrVault\Hook\PendingSecretExtractor;
use Netresearch\NrVault\Hook\ReplacedSecretCleanup;
use Netresearch\NrVault\Service\VaultServiceInterface;
use Netresearch\NrVault\Tests\Functional\AbstractVaultFunctionalTestCase;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use TYPO3\CMS\Core\Database\Connection;
use TYPO3\CMS\Core\Utility\GeneralUtility;
use TYPO3\TestingFramework\Core\Functional\Framework\DataHandling\ActionService;

/**
 * A retype: the editor clears a vault field and types a new value before
 * saving. The form then submits the identifier the field held, a blank
 * checksum and the new value (#673).
 */
#[CoversClass(DataHandlerHook::class)]
#[CoversClass(FlexFormVaultHook::class)]
#[CoversClass(PendingSecretExtractor::class)]
#[CoversClass(ReplacedSecretCleanup::class)]
final class RetypedSecretTest extends AbstractVaultFunctionalTestCase
{
    private const TABLE = 'tx_nrvaulttest_versioned';

    /** The `api_token` of a translation is shared with the default record. */
    private const TRANSLATED_TABLE = 'tx_nrvaulttest_versionedl10n';

    private const FLEX_TABLE = 'tx_nrvaulttest_versionedflex';

    private const WORKSPACE = 1;

    /** @var list<string> */
    protected array $testExtensionsToLoad = [
        'netresearch/nr-vault',
        __DIR__ . '/../Fixtures/Extensions/nr_vault_test',
    ];

    /** @var list<string> */
    protected array $coreExtensionsToLoad = ['backend', 'frontend', 'scheduler', 'workspaces'];

    protected ?string $backendUserFixture = __DIR__ . '/../Hook/Fixtures/be_users.csv';

    private ActionService $actionService;

    protected function setUp(): void
    {
        parent::setUp();

        $this->importCSVDataSet(__DIR__ . '/../Hook/Fixtures/pages.csv');
        $this->importCSVDataSet(__DIR__ . '/Fixtures/sys_workspace.csv');
        $this->writeSiteConfiguration();
        $this->actionService = new ActionService();
    }

    protected function tearDown(): void
    {
        try {
            self::assertTrue($this->get(AuditLogServiceInterface::class)->verifyHashChain()->isValid(), 'The audit chain must verify after the scenario');
        } finally {
            parent::tearDown();
        }
    }

    #[Test]
    public function aRetypeDeletesTheSecretItReplaces(): void
    {
        $uid   = $this->createRecord(self::TABLE, ['api_key' => 'old-value']);
        $oldId = $this->columnOf(self::TABLE, $uid, 'api_key');

        $this->actionService->modifyRecord(self::TABLE, $uid, ['api_key' => $this->retyped('new-value', $oldId)]);

        $newId = $this->columnOf(self::TABLE, $uid, 'api_key');
        self::assertNotSame($oldId, $newId);
        self::assertSame('new-value', $this->secret($newId));
        self::assertNull($this->secret($oldId), 'The replaced secret is deleted');
        self::assertSame(0, $this->errorLogEntries());
    }

    /**
     * The identifier comes from the browser. One the record does not store
     * selects nothing, neither the other record's secret nor its own.
     */
    #[Test]
    public function aRetypeSubmittingAnotherRecordsIdentifierDeletesNothing(): void
    {
        $foreignId = $this->columnOf(self::TABLE, $this->createRecord(self::TABLE, ['api_key' => 'foreign-value']), 'api_key');
        $uid       = $this->createRecord(self::TABLE, ['api_key' => 'own-value']);
        $ownId     = $this->columnOf(self::TABLE, $uid, 'api_key');

        $this->actionService->modifyRecord(self::TABLE, $uid, ['api_key' => $this->retyped('new-value', $foreignId)]);

        self::assertSame('foreign-value', $this->secret($foreignId));
        self::assertSame('own-value', $this->secret($ownId));
        self::assertSame('new-value', $this->secret($this->columnOf(self::TABLE, $uid, 'api_key')));
    }

    /**
     * An identifier that no row holds, such as one used outside a record, is
     * protected by the ownership check alone: the holder check finds nobody.
     */
    #[Test]
    public function aRetypeSubmittingAnIdentifierNoRowHoldsDeletesNothing(): void
    {
        $this->get(VaultServiceInterface::class)->store('unattached_secret', 'unattached-value');
        $uid = $this->createRecord(self::TABLE, ['api_key' => 'own-value']);

        $this->actionService->modifyRecord(self::TABLE, $uid, ['api_key' => $this->retyped('new-value', 'unattached_secret')]);
        $this->createRecord(self::TABLE, ['api_key' => $this->retyped('created-value', 'unattached_secret')]);

        self::assertSame('unattached-value', $this->secret('unattached_secret'));
    }

    #[Test]
    public function aRetypeKeepsASecretAWorkspaceVersionStillHolds(): void
    {
        $uid   = $this->createRecord(self::TABLE, ['api_key' => 'old-value']);
        $oldId = $this->columnOf(self::TABLE, $uid, 'api_key');
        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $this->actionService->modifyRecord(self::TABLE, $uid, ['title' => 'Workspace record']);
        $versionUid = $this->versionOf(self::TABLE, $uid);
        $GLOBALS['BE_USER']->setWorkspace(0);

        $this->actionService->modifyRecord(self::TABLE, $uid, ['api_key' => $this->retyped('new-value', $oldId)]);

        self::assertSame($oldId, $this->columnOf(self::TABLE, $versionUid, 'api_key'));
        self::assertSame('old-value', $this->secret($oldId), 'The version still resolves');
        self::assertSame('new-value', $this->secret($this->columnOf(self::TABLE, $uid, 'api_key')));
    }

    /**
     * Core writes the default record first and its translation afterwards, so
     * the holders can only be judged when both are written.
     */
    #[Test]
    public function aRetypeOnTheDefaultRecordDeletesTheSecretItsTranslationShared(): void
    {
        [$uid, $translationUid, $oldId] = $this->createTranslatedRecord();

        $this->actionService->modifyRecord(self::TRANSLATED_TABLE, $uid, ['api_token' => $this->retyped('new-value', $oldId)]);

        $newId = $this->columnOf(self::TRANSLATED_TABLE, $uid, 'api_token');
        self::assertSame($newId, $this->columnOf(self::TRANSLATED_TABLE, $translationUid, 'api_token'), 'The translation follows');
        self::assertSame('new-value', $this->secret($newId));
        self::assertNull($this->secret($oldId), 'The replaced secret is deleted');
    }

    /**
     * An undelete brings the row back with the identifier it holds.
     */
    #[Test]
    public function aRetypeKeepsASecretASoftDeletedTranslationHolds(): void
    {
        [$uid, $translationUid, $oldId] = $this->createTranslatedRecord();
        $this->actionService->deleteRecord(self::TRANSLATED_TABLE, $translationUid);

        $this->actionService->modifyRecord(self::TRANSLATED_TABLE, $uid, ['api_token' => $this->retyped('new-value', $oldId)]);

        self::assertSame($oldId, $this->columnOf(self::TRANSLATED_TABLE, $translationUid, 'api_token'));
        self::assertSame('old-value', $this->secret($oldId));
    }

    /**
     * A secret entered on a version whose live record has none belongs to the
     * version, so a retype there replaces it.
     */
    #[Test]
    public function aRetypeOnAVersionDeletesTheSecretOnlyTheVersionHeld(): void
    {
        $uid = $this->createRecord(self::TABLE, []);
        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $this->actionService->modifyRecord(self::TABLE, $uid, ['api_key' => 'old-value']);
        $versionUid = $this->versionOf(self::TABLE, $uid);
        $oldId      = $this->columnOf(self::TABLE, $versionUid, 'api_key');

        $this->actionService->modifyRecord(self::TABLE, $versionUid, ['api_key' => $this->retyped('new-value', $oldId)]);

        self::assertSame('new-value', $this->secret($this->columnOf(self::TABLE, $versionUid, 'api_key')));
        self::assertNull($this->secret($oldId));
    }

    /**
     * In a workspace a retype over the live secret is staged as a draft. The
     * live secret stays until the version is published.
     */
    #[Test]
    public function aRetypeInAWorkspaceKeepsTheLiveSecret(): void
    {
        $uid    = $this->createRecord(self::TABLE, ['api_key' => 'live-value']);
        $liveId = $this->columnOf(self::TABLE, $uid, 'api_key');
        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);

        $this->actionService->modifyRecord(self::TABLE, $uid, ['api_key' => $this->retyped('new-value', $liveId)]);

        self::assertSame('live-value', $this->secret($liveId));
        self::assertSame($liveId, $this->columnOf(self::TABLE, $uid, 'api_key'));
    }

    #[Test]
    public function aFlexFormRetypeDeletesTheSecretItReplaces(): void
    {
        $uid   = $this->createRecord(self::FLEX_TABLE, ['settings' => $this->flex('old-value')]);
        $oldId = $this->flexIdentifierOf($uid);

        $this->actionService->modifyRecord(self::FLEX_TABLE, $uid, ['settings' => $this->flex('new-value', $oldId)]);

        $newId = $this->flexIdentifierOf($uid);
        self::assertNotSame($oldId, $newId);
        self::assertSame('new-value', $this->secret($newId));
        self::assertNull($this->secret($oldId), 'The replaced secret is deleted');
        self::assertSame(0, $this->errorLogEntries());
    }

    #[Test]
    public function aFlexFormRetypeSubmittingAnIdentifierTheRecordDoesNotStoreDeletesNothing(): void
    {
        $this->get(VaultServiceInterface::class)->store('unattached_secret', 'unattached-value');
        $uid   = $this->createRecord(self::FLEX_TABLE, ['settings' => $this->flex('own-value')]);
        $ownId = $this->flexIdentifierOf($uid);

        $this->actionService->modifyRecord(self::FLEX_TABLE, $uid, ['settings' => $this->flex('new-value', 'unattached_secret')]);

        self::assertSame('unattached-value', $this->secret('unattached_secret'));
        self::assertSame('own-value', $this->secret($ownId));
        self::assertSame('new-value', $this->secret($this->flexIdentifierOf($uid)));
    }

    #[Test]
    public function aFlexFormRetypeKeepsASecretAWorkspaceVersionStillHolds(): void
    {
        $uid   = $this->createRecord(self::FLEX_TABLE, ['settings' => $this->flex('old-value')]);
        $oldId = $this->flexIdentifierOf($uid);
        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $this->actionService->modifyRecord(self::FLEX_TABLE, $uid, ['title' => 'Workspace record']);
        $versionUid = $this->versionOf(self::FLEX_TABLE, $uid);
        $GLOBALS['BE_USER']->setWorkspace(0);

        $this->actionService->modifyRecord(self::FLEX_TABLE, $uid, ['settings' => $this->flex('new-value', $oldId)]);

        self::assertSame($oldId, $this->flexIdentifierOf($versionUid));
        self::assertSame('old-value', $this->secret($oldId));
    }

    /**
     * @return array{value: string, _vault_identifier: string, _vault_checksum: string}
     */
    private function retyped(string $value, string $identifier): array
    {
        return ['value' => $value, '_vault_identifier' => $identifier, '_vault_checksum' => ''];
    }

    /**
     * @return array<string, mixed>
     */
    private function flex(string $value, string $identifier = ''): array
    {
        return ['data' => ['sDEF' => ['lDEF' => ['apiKey' => ['vDEF' => $this->retyped($value, $identifier)]]]]];
    }

    /**
     * @param array<string, mixed> $values
     */
    private function createRecord(string $table, array $values): int
    {
        $created = $this->actionService->createNewRecord($table, 1, ['title' => 'Live record'] + $values);
        $uids    = $created[$table] ?? null;
        self::assertIsArray($uids);
        $uid = $uids[0] ?? null;
        self::assertIsInt($uid);

        return $uid;
    }

    /**
     * @return array{int, int, string} default uid, translation uid, the shared identifier
     */
    private function createTranslatedRecord(): array
    {
        $uid       = $this->createRecord(self::TRANSLATED_TABLE, ['api_token' => 'old-value']);
        $localized = $this->actionService->localizeRecord(self::TRANSLATED_TABLE, $uid, 1);
        $uids      = $localized[self::TRANSLATED_TABLE] ?? null;
        self::assertIsArray($uids);
        $translationUid = $uids[$uid] ?? null;
        self::assertIsInt($translationUid);
        $identifier = $this->columnOf(self::TRANSLATED_TABLE, $uid, 'api_token');
        self::assertSame($identifier, $this->columnOf(self::TRANSLATED_TABLE, $translationUid, 'api_token'), 'The translation shares the secret');

        return [$uid, $translationUid, $identifier];
    }

    private function secret(string $identifier): ?string
    {
        return $this->get(VaultServiceInterface::class)->retrieve($identifier);
    }

    private function versionOf(string $table, int $liveUid): int
    {
        $queryBuilder = $this->getConnectionPool()->getQueryBuilderForTable($table);
        $queryBuilder->getRestrictions()->removeAll();
        $uid = $queryBuilder->select('uid')->from($table)->where(
            $queryBuilder->expr()->eq('t3ver_oid', $queryBuilder->createNamedParameter($liveUid, Connection::PARAM_INT)),
        )->executeQuery()->fetchOne();
        self::assertIsNumeric($uid);

        return (int) $uid;
    }

    private function flexIdentifierOf(int $uid): string
    {
        $xml = $this->columnOf(self::FLEX_TABLE, $uid, 'settings');
        self::assertSame(1, preg_match('#<value index="vDEF">([^<]+)</value>#', $xml, $matches), 'The FlexForm must hold an identifier: ' . $xml);

        return $matches[1];
    }

    private function columnOf(string $table, int $uid, string $column): string
    {
        $queryBuilder = $this->getConnectionPool()->getQueryBuilderForTable($table);
        $queryBuilder->getRestrictions()->removeAll();
        $value = $queryBuilder->select($column)->from($table)->where(
            $queryBuilder->expr()->eq('uid', $queryBuilder->createNamedParameter($uid, Connection::PARAM_INT)),
        )->executeQuery()->fetchOne();
        self::assertIsString($value);

        return $value;
    }

    private function errorLogEntries(): int
    {
        $queryBuilder = $this->getConnectionPool()->getQueryBuilderForTable('sys_log');
        $count        = $queryBuilder->count('uid')->from('sys_log')->where($queryBuilder->expr()->gt('error', 0))->executeQuery()->fetchOne();
        self::assertIsNumeric($count);

        return (int) $count;
    }

    private function writeSiteConfiguration(): void
    {
        $path = $this->instancePath . '/typo3conf/sites/testsite';
        GeneralUtility::mkdir_deep($path);
        file_put_contents($path . '/config.yaml', <<<'YAML'
            rootPageId: 1
            base: /
            languages:
              - title: English
                enabled: true
                languageId: 0
                base: /
                locale: en_US.UTF-8
              - title: German
                enabled: true
                languageId: 1
                base: /de/
                locale: de_DE.UTF-8
            YAML);
    }
}
