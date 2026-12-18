<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Functional\Hook;

use Netresearch\NrVault\Hook\DataHandlerHook;
use Netresearch\NrVault\Hook\FlexFormVaultHook;
use Netresearch\NrVault\Tests\Functional\AbstractVaultFunctionalTestCase;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use TYPO3\CMS\Core\DataHandling\DataHandler;
use TYPO3\CMS\Core\Localization\LanguageServiceFactory;
use TYPO3\CMS\Core\Utility\GeneralUtility;

/**
 * A record delete that core refuses after the vault hooks ran (#596).
 *
 * The backend user may modify the test tables and delete vault secrets, so
 * neither the vault nor core's table check stops the command. Page 2 belongs
 * to another user and grants nobody else content-edit permission, so the page
 * check in core's deleteRecord() refuses the delete there, after both vault
 * hooks ran; page 1 is the user's own, where the same delete goes through.
 */
#[CoversClass(DataHandlerHook::class)]
#[CoversClass(FlexFormVaultHook::class)]
final class RecordDeleteRefusedByCoreTest extends AbstractVaultFunctionalTestCase
{
    private const FOREIGN_PAGE = 2;

    private const OWN_PAGE = 1;

    /** @var list<string> */
    protected array $testExtensionsToLoad = ['netresearch/nr-vault', __DIR__ . '/../Fixtures/Extensions/nr_vault_test'];

    protected ?string $backendUserFixture = __DIR__ . '/Fixtures/be_users_delete_refused.csv';

    /** @var array<string, mixed> */
    protected array $extensionConfiguration = [
        'securityProfile'   => 'hardened',
        'masterKeyProvider' => 'file',
    ];

    #[Test]
    public function aSoftDeleteCoreRefusesKeepsThePlainSecret(): void
    {
        $secret = $this->seedSecret();
        $uid    = $this->seedRow('tx_nrvaulttest_record', self::FOREIGN_PAGE, ['api_key' => $secret]);

        $this->runCoreDelete('tx_nrvaulttest_record', $uid);

        self::assertSame(
            ['record deleted' => 0, 'secret deleted' => 0],
            ['record deleted' => $this->recordDeletedFlag($uid), 'secret deleted' => $this->secretDeletedFlag($secret)],
            'Core kept the record, so its secret must stay.',
        );
    }

    #[Test]
    public function aHardDeleteCoreRefusesKeepsThePlainAndTheFlexFormSecret(): void
    {
        $plain = $this->seedSecret();
        $flex  = $this->seedSecret();
        $uid   = $this->seedRow('tx_nrvaulttest_mixed', self::FOREIGN_PAGE, ['api_key' => $plain, 'settings' => $this->flexValue($flex)]);

        $this->runCoreDelete('tx_nrvaulttest_mixed', $uid);

        self::assertSame(
            ['record' => 1, 'plain deleted' => 0, 'flex deleted' => 0],
            [
                'record'        => $this->rowCount('tx_nrvaulttest_mixed', $uid),
                'plain deleted' => $this->secretDeletedFlag($plain),
                'flex deleted'  => $this->secretDeletedFlag($flex),
            ],
            'Core kept the record, so neither of its secrets may go.',
        );
    }

    #[Test]
    public function aFlexFormOnlyDeleteCoreRefusesKeepsTheSecret(): void
    {
        $flex = $this->seedSecret();
        $uid  = $this->seedRow('tx_nrvaulttest_flex', self::FOREIGN_PAGE, ['settings' => $this->flexValue($flex)]);

        $this->runCoreDelete('tx_nrvaulttest_flex', $uid);

        self::assertSame(
            ['record' => 1, 'flex deleted' => 0],
            ['record' => $this->rowCount('tx_nrvaulttest_flex', $uid), 'flex deleted' => $this->secretDeletedFlag($flex)],
        );
    }

    /**
     * A record already in the recycler: the delete command finds the row,
     * core refuses it on page 2, and the row is soft-deleted before and after.
     * Its secret stays, because this command deleted nothing.
     */
    #[Test]
    public function aRefusedDeleteOfARecordAlreadyInTheRecyclerKeepsTheSecret(): void
    {
        $secret = $this->seedSecret();
        $uid    = $this->seedRow('tx_nrvaulttest_record', self::FOREIGN_PAGE, ['api_key' => $secret, 'deleted' => '1']);

        $this->runCoreDelete('tx_nrvaulttest_record', $uid);

        self::assertSame(
            ['record deleted' => 1, 'secret deleted' => 0],
            ['record deleted' => $this->recordDeletedFlag($uid), 'secret deleted' => $this->secretDeletedFlag($secret)],
        );
    }

    /**
     * A deleteAction() call outside a DataHandler command map, as core's
     * cleanup:versions command makes, is followed by no
     * processCmdmap_postProcess(). The FlexForm secret of the row core removes
     * must still go.
     */
    #[Test]
    public function aDirectDeleteActionOutsideACommandMapRemovesTheFlexFormSecret(): void
    {
        $flex = $this->seedSecret();
        $uid  = $this->seedRow('tx_nrvaulttest_flex', self::OWN_PAGE, ['settings' => $this->flexValue($flex)]);

        $GLOBALS['LANG'] = $this
            ->get(LanguageServiceFactory::class)
            ->createFromUserPreferences(null);
        $handler = GeneralUtility::makeInstance(DataHandler::class);
        $handler->start([], []);
        /** @phpstan-ignore method.internal (core's cleanup:versions makes this call) */
        $handler->deleteAction('tx_nrvaulttest_flex', $uid);

        self::assertSame(
            ['record' => 0, 'flex deleted' => 1],
            ['record' => $this->rowCount('tx_nrvaulttest_flex', $uid), 'flex deleted' => $this->secretDeletedFlag($flex)],
        );
    }

    /**
     * A DataHandler that already ran a command map and then gets a direct
     * deleteAction() call: the ended command map must not make the call
     * collect a secret no processCmdmap_postProcess() settles.
     */
    #[Test]
    public function aDirectDeleteActionAfterACommandMapOfTheSameDataHandlerRemovesTheFlexFormSecret(): void
    {
        $plain    = $this->seedSecret();
        $plainUid = $this->seedRow('tx_nrvaulttest_record', self::OWN_PAGE, ['api_key' => $plain]);
        $flex     = $this->seedSecret();
        $flexUid  = $this->seedRow('tx_nrvaulttest_flex', self::OWN_PAGE, ['settings' => $this->flexValue($flex)]);

        $GLOBALS['LANG'] = $this
            ->get(LanguageServiceFactory::class)
            ->createFromUserPreferences(null);
        $handler = GeneralUtility::makeInstance(DataHandler::class);
        $handler->start([], ['tx_nrvaulttest_record' => [$plainUid => ['delete' => 1]]]);
        $handler->process_cmdmap();
        /** @phpstan-ignore method.internal (core's cleanup:versions makes this call) */
        $handler->deleteAction('tx_nrvaulttest_flex', $flexUid);

        self::assertSame(
            ['plain deleted' => 1, 'record' => 0, 'flex deleted' => 1],
            [
                'plain deleted' => $this->secretDeletedFlag($plain),
                'record'        => $this->rowCount('tx_nrvaulttest_flex', $flexUid),
                'flex deleted'  => $this->secretDeletedFlag($flex),
            ],
        );
    }

    /**
     * The same user on their own page: core deletes, and the secrets go with
     * the record. This shows that page 2 is refused by core's page check,
     * not by the vault or the table permission.
     */
    #[Test]
    public function aDeleteCorePerformsRemovesTheSecrets(): void
    {
        $softSecret = $this->seedSecret();
        $softUid    = $this->seedRow('tx_nrvaulttest_record', self::OWN_PAGE, ['api_key' => $softSecret]);
        $plain      = $this->seedSecret();
        $flex       = $this->seedSecret();
        $hardUid    = $this->seedRow('tx_nrvaulttest_mixed', self::OWN_PAGE, ['api_key' => $plain, 'settings' => $this->flexValue($flex)]);
        $flexOnly   = $this->seedSecret();
        $flexUid    = $this->seedRow('tx_nrvaulttest_flex', self::OWN_PAGE, ['settings' => $this->flexValue($flexOnly)]);

        $this->runCoreDelete('tx_nrvaulttest_record', $softUid);
        $this->runCoreDelete('tx_nrvaulttest_mixed', $hardUid);
        $this->runCoreDelete('tx_nrvaulttest_flex', $flexUid);

        self::assertSame(
            [
                'soft record deleted'      => 1,
                'soft secret deleted'      => 1,
                'hard record'              => 0,
                'plain deleted'            => 1,
                'flex deleted'             => 1,
                'flex-only record'         => 0,
                'flex-only secret deleted' => 1,
            ],
            [
                'soft record deleted'      => $this->recordDeletedFlag($softUid),
                'soft secret deleted'      => $this->secretDeletedFlag($softSecret),
                'hard record'              => $this->rowCount('tx_nrvaulttest_mixed', $hardUid),
                'plain deleted'            => $this->secretDeletedFlag($plain),
                'flex deleted'             => $this->secretDeletedFlag($flex),
                'flex-only record'         => $this->rowCount('tx_nrvaulttest_flex', $flexUid),
                'flex-only secret deleted' => $this->secretDeletedFlag($flexOnly),
            ],
        );
    }

    private function flexValue(string $identifier): string
    {
        return '<T3FlexForms><data><sheet index="sDEF"><language index="lDEF"><field index="apiKey"><value index="vDEF">'
            . $identifier
            . '</value></field></language></sheet></data></T3FlexForms>';
    }

    /**
     * @param array<string, string> $values
     */
    private function seedRow(string $table, int $pid, array $values): int
    {
        $connection = $this->getConnectionPool()->getConnectionForTable($table);
        $connection->insert($table, ['pid' => $pid, 'title' => 'Synthetic record'] + $values);

        return (int) $connection->lastInsertId();
    }

    private function seedSecret(): string
    {
        $identifier = $this->generateUuidV7();
        $this
            ->getConnectionPool()
            ->getConnectionForTable('tx_nrvault_secret')
            ->insert(
                'tx_nrvault_secret',
                [
                    'pid'        => 0,
                    'identifier' => $identifier,
                    'owner_uid'  => 1,
                    'deleted'    => 0,
                ],
            );

        return $identifier;
    }

    private function runCoreDelete(string $table, int $uid): void
    {
        $GLOBALS['LANG'] = $this
            ->get(LanguageServiceFactory::class)
            ->createFromUserPreferences(null);
        $handler = GeneralUtility::makeInstance(DataHandler::class);
        $handler->start([], [$table => [$uid => ['delete' => 1]]]);
        $handler->process_cmdmap();
    }

    private function rowCount(string $table, int $uid): int
    {
        return $this->getConnectionPool()->getConnectionForTable($table)->count('*', $table, ['uid' => $uid]);
    }

    private function recordDeletedFlag(int $uid): int
    {
        $value = $this
            ->getConnectionPool()
            ->getConnectionForTable('tx_nrvaulttest_record')
            ->fetchOne('SELECT deleted FROM tx_nrvaulttest_record WHERE uid = ?', [$uid]);
        self::assertIsNumeric($value, 'The record row must still exist.');

        return (int) $value;
    }

    private function secretDeletedFlag(string $identifier): int
    {
        $value = $this
            ->getConnectionPool()
            ->getConnectionForTable('tx_nrvault_secret')
            ->fetchOne('SELECT deleted FROM tx_nrvault_secret WHERE identifier = ?', [$identifier]);
        self::assertIsNumeric($value, 'Native row state must be observed without enable-field restrictions.');

        return (int) $value;
    }
}
