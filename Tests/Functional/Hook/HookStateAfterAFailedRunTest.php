<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Functional\Hook;

use LogicException;
use Netresearch\NrVault\Audit\AuditLogServiceInterface;
use Netresearch\NrVault\Hook\DataHandlerHook;
use Netresearch\NrVault\Hook\FlexFormVaultHook;
use Netresearch\NrVault\Hook\SecretTcaHook;
use Netresearch\NrVault\Hook\WorkspaceDiscardCleanup;
use Netresearch\NrVault\Service\VaultServiceInterface;
use Netresearch\NrVault\Tests\Functional\AbstractVaultFunctionalTestCase;
use Netresearch\NrVault\Tests\Functional\Hook\Fixtures\RefusingHook;
use Netresearch\NrVault\Tests\Functional\Hook\Fixtures\RestartingHook;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use TYPO3\CMS\Core\DataHandling\DataHandler;
use TYPO3\CMS\Core\Localization\LanguageServiceFactory;
use TYPO3\CMS\Core\Utility\GeneralUtility;

/**
 * Core runs the registered hooks: a run it refused, or that threw, leaves
 * nothing a later DataHandler of the same process acts on (#666).
 */
#[CoversClass(DataHandlerHook::class)]
#[CoversClass(FlexFormVaultHook::class)]
#[CoversClass(SecretTcaHook::class)]
#[CoversClass(WorkspaceDiscardCleanup::class)]
final class HookStateAfterAFailedRunTest extends AbstractVaultFunctionalTestCase
{
    private const TABLE = 'tx_nrvaulttest_mixed';

    /** @var list<string> */
    protected array $testExtensionsToLoad = ['netresearch/nr-vault', __DIR__ . '/../Fixtures/Extensions/nr_vault_test'];

    protected ?string $backendUserFixture = __DIR__ . '/Fixtures/be_users.csv';

    protected function setUp(): void
    {
        parent::setUp();

        $GLOBALS['LANG'] = $this->get(LanguageServiceFactory::class)->createFromUserPreferences(null);
    }

    #[Test]
    public function aSecretOfARefusedUpdateIsNotStoredByALaterUpdateOfTheRecord(): void
    {
        $vault      = $this->get(VaultServiceInterface::class);
        $identifier = $this->generateUuidV7();
        $vault->store($identifier, 'stored-value');
        $uid = $this->insertRecord(['api_key' => $identifier]);

        $this->withRefusingHook('processDatamapClass', fn (): DataHandler => $this->save([self::TABLE => [$uid => [
            'title'   => 'refused title',
            'api_key' => ['value' => 'refused-value', '_vault_identifier' => $identifier, '_vault_checksum' => 'checksum'],
        ]]]));
        self::assertSame('Synthetic record', $this->readRow($uid)['title'], 'Core refused the first update');

        $this->save([self::TABLE => [$uid => ['title' => 'later title']]]);

        self::assertSame('later title', $this->readRow($uid)['title'], 'Core performed the second update');
        self::assertSame('stored-value', $vault->retrieve($identifier));
        $this->assertAuditChainIsValid();
    }

    /**
     * The same for the form of the secret record itself.
     */
    #[Test]
    public function aValueOfARefusedSecretEditIsNotStoredByALaterEditOfTheSecret(): void
    {
        $vault      = $this->get(VaultServiceInterface::class);
        $identifier = $this->generateUuidV7();
        $vault->store($identifier, 'stored-value');
        $connection = $this->getConnectionPool()->getConnectionForTable('tx_nrvault_secret');
        $uid        = $connection->select(['uid'], 'tx_nrvault_secret', ['identifier' => $identifier])->fetchOne();
        self::assertIsNumeric($uid);
        $uid         = (int) $uid;
        $description = static fn (): mixed => $connection->select(['description'], 'tx_nrvault_secret', ['uid' => $uid])->fetchOne();

        $this->withRefusingHook('processDatamapClass', fn (): DataHandler => $this->save(['tx_nrvault_secret' => [$uid => [
            'description'  => 'refused',
            'secret_input' => 'refused-value',
        ]]]));
        self::assertNotSame('refused', $description(), 'Core refused the first edit');

        $this->save(['tx_nrvault_secret' => [$uid => ['description' => 'later']]]);

        self::assertSame('later', $description(), 'Core performed the second edit');
        self::assertSame('stored-value', $vault->retrieve($identifier));
        $this->assertAuditChainIsValid();
    }

    /**
     * Another hook runs the same command on the same DataHandler between its
     * refusal and its cancellation. Core must carry out neither.
     */
    #[Test]
    public function aRefusedCommandStaysRefusedWhenAnotherHookRunsItAgain(): void
    {
        $identifier = $this->generateUuidV7();
        $this->get(VaultServiceInterface::class)->store($identifier, 'stored-value');
        $connection = $this->getConnectionPool()->getConnectionForTable('tx_nrvault_secret');
        $connection->update('tx_nrvault_secret', ['deleted' => 1], ['identifier' => $identifier]);
        $uid = $connection->fetchOne('SELECT uid FROM tx_nrvault_secret WHERE identifier = ?', [$identifier]);
        self::assertIsNumeric($uid);

        $this->withRefusingHook('processCmdmapClass', static function () use ($uid): void {
            $handler = GeneralUtility::makeInstance(DataHandler::class);
            $handler->start([], ['tx_nrvault_secret' => [(int) $uid => ['undelete' => 1]]]);
            $handler->process_cmdmap();
        }, RestartingHook::class);

        self::assertEquals(1, $connection->fetchOne('SELECT deleted FROM tx_nrvault_secret WHERE uid = ?', [(int) $uid]));
        $this->assertAuditChainIsValid();
    }

    /**
     * The DataHandler writes without transformations, as an import does and as
     * core's own copy instance does. PHP may still hold the one whose copy
     * threw: it refers to itself once it has run a data map.
     */
    #[Test]
    #[DataProvider('runsBeforeTheCopy')]
    public function aCopyThatThrewDoesNotMakeALaterNewRecordLoseItsSecrets(bool $afterADataMap): void
    {
        $uid = $this->insertRecord([]);

        try {
            $this->withRefusingHook('processCmdmapClass', static function () use ($uid, $afterADataMap): void {
                $handler = GeneralUtility::makeInstance(DataHandler::class);
                if ($afterADataMap) {
                    $handler->start([self::TABLE => [$uid => ['title' => 'Changed']]], []);
                    $handler->process_datamap();
                }

                $handler->start([], [self::TABLE => [$uid => ['copy' => 0]]]);
                $handler->process_cmdmap();
            });
            self::fail('The copy must throw');
        } catch (LogicException $e) {
            self::assertSame(RefusingHook::THROWN_CODE, $e->getCode());
        }

        $handler = $this->save([self::TABLE => ['NEW1' => [
            'pid'      => 0,
            'title'    => 'New record',
            'api_key'  => 'plain-value',
            'settings' => ['data' => ['sDEF' => ['lDEF' => ['apiKey' => ['vDEF' => 'flex-value']]]]],
        ]]], withoutTransformations: true);

        $row = $this->readRow((int) $handler->substNEWwithIDs['NEW1']);
        self::assertMatchesRegularExpression('/^[0-9a-f-]{36}$/', $row['api_key']);
        self::assertSame(1, preg_match('/[0-9a-f]{8}-[0-9a-f-]{27}/', $row['settings'], $match), 'The FlexForm holds an identifier');
        $vault = $this->get(VaultServiceInterface::class);
        self::assertSame(['plain-value', 'flex-value'], [$vault->retrieve($row['api_key']), $vault->retrieve($match[0])]);
        $this->assertAuditChainIsValid();
    }

    /**
     * @return iterable<string, array{bool}>
     */
    public static function runsBeforeTheCopy(): iterable
    {
        yield 'a copy only' => [false];
        yield 'a data map, then the copy' => [true];
    }

    private function assertAuditChainIsValid(): void
    {
        self::assertTrue($this->get(AuditLogServiceInterface::class)->verifyHashChain()->isValid());
    }

    /**
     * @param array<string, array<int|string, array<string, mixed>>> $data
     */
    private function save(array $data, bool $withoutTransformations = false): DataHandler
    {
        $handler                             = GeneralUtility::makeInstance(DataHandler::class);
        $handler->dontProcessTransformations = $withoutTransformations;
        $handler->start($data, []);
        $handler->process_datamap();

        return $handler;
    }

    /**
     * @param 'processCmdmapClass'|'processDatamapClass' $type
     * @param callable(): mixed                          $run
     * @param class-string                               $hook
     */
    private function withRefusingHook(string $type, callable $run, string $hook = RefusingHook::class): void
    {
        $before = $GLOBALS['TYPO3_CONF_VARS'];
        /** @var array{SC_OPTIONS: array<string, array<string, array<string, class-string>>>} $configuration */
        $configuration                                                                   = $before;
        $configuration['SC_OPTIONS']['t3lib/class.t3lib_tcemain.php'][$type]['refusing'] = $hook;
        $GLOBALS['TYPO3_CONF_VARS']                                                      = $configuration;

        try {
            $run();
        } finally {
            $GLOBALS['TYPO3_CONF_VARS'] = $before;
        }
    }

    /**
     * @param array<string, string> $values
     */
    private function insertRecord(array $values): int
    {
        $connection = $this->getConnectionPool()->getConnectionForTable(self::TABLE);
        $connection->insert(self::TABLE, ['pid' => 0, 'title' => 'Synthetic record'] + $values);

        return (int) $connection->lastInsertId();
    }

    /**
     * @return array{title: string, api_key: string, settings: string}
     */
    private function readRow(int $uid): array
    {
        $row = $this->getConnectionPool()->getConnectionForTable(self::TABLE)
            ->select(['title', 'api_key', 'settings'], self::TABLE, ['uid' => $uid])
            ->fetchAssociative();
        self::assertIsArray($row);
        $strings = [];
        foreach (['title', 'api_key', 'settings'] as $column) {
            $value = $row[$column] ?? '';
            self::assertIsString($value);
            $strings[$column] = $value;
        }

        return $strings;
    }
}
