<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Functional\Hook;

use Netresearch\NrVault\Audit\AuditLogServiceInterface;
use Netresearch\NrVault\Hook\PageSecretsHook;
use Netresearch\NrVault\Service\VaultServiceInterface;
use Netresearch\NrVault\Tests\Functional\AbstractVaultFunctionalTestCase;
use Netresearch\NrVault\Tests\Functional\Fixtures\CallbackDataHandlerHook;
use Netresearch\NrVault\Tests\Functional\Fixtures\QueryRecorder\QueryRecordingMiddleware;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use Symfony\Component\Process\Process;
use TYPO3\CMS\Core\Database\Connection;
use TYPO3\CMS\Core\DataHandling\DataHandler;
use TYPO3\CMS\Core\Localization\LanguageServiceFactory;
use TYPO3\CMS\Core\Utility\ArrayUtility;
use TYPO3\CMS\Core\Utility\GeneralUtility;
use UnexpectedValueException;

use function dirname;
use function is_scalar;

/**
 * A secret may lie on a page. It is deleted with the page through the vault, or
 * the page is not deleted (#696).
 */
#[CoversClass(PageSecretsHook::class)]
final class SecretsOnPagesTest extends AbstractVaultFunctionalTestCase
{
    private const TABLE = 'tx_nrvault_secret';

    private const AUDIT_TABLE = 'tx_nrvault_audit_log';

    private const PAGE = 100;

    private const SUBPAGE = 101;

    private const OTHER_PAGE = 102;

    private const ADMIN = 1;

    private const EDITOR = 2;

    private const GROUP = 30;

    private const WORKSPACE = 1;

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
    ];

    protected ?string $backendUserFixture = null;

    protected ?int $backendUserUid = null;

    protected function setUp(): void
    {
        parent::setUp();

        // Registered last: it runs after the hooks of the vault.
        $configuration = $GLOBALS['TYPO3_CONF_VARS'];
        self::assertIsArray($configuration);
        $GLOBALS['TYPO3_CONF_VARS'] = ArrayUtility::setValueByPath($configuration, 'SC_OPTIONS|t3lib/class.t3lib_tcemain.php|processCmdmapClass|nr_vault_test_callback', CallbackDataHandlerHook::class, '|');
        $this->importCSVDataSet(__DIR__ . '/../Task/Fixtures/sys_workspace.csv');
        $this->connection('sys_workspace')->update('sys_workspace', ['adminusers' => 'be_users_' . self::EDITOR], ['uid' => self::WORKSPACE]);
        $page = ['doktype' => 254, 'perms_userid' => 1, 'perms_groupid' => self::GROUP, 'perms_user' => 31, 'perms_group' => 31, 'perms_everybody' => 0];
        foreach ([self::PAGE => 0, self::SUBPAGE => self::PAGE, self::OTHER_PAGE => 0] as $uid => $pid) {
            $this->insert('pages', ['uid' => $uid, 'pid' => $pid, 'title' => 'Page ' . $uid] + $page);
        }

        $this->insert('be_groups', ['uid' => self::GROUP, 'pid' => 0, 'title' => 'Editors', 'tables_select' => 'pages,' . self::TABLE, 'tables_modify' => 'pages,' . self::TABLE, 'pagetypes_select' => '1,254', 'non_exclude_fields' => self::TABLE . ':owner_uid', 'workspace_perms' => 1, 'custom_options' => 'tx_nrvault:secret.create,tx_nrvault:secret.delete']);
        $this->insert('be_users', ['uid' => self::ADMIN, 'pid' => 0, 'username' => 'admin', 'admin' => 1, 'workspace_perms' => 1]);
        $this->insert('be_users', ['uid' => self::EDITOR, 'pid' => 0, 'username' => 'editor', 'admin' => 0, 'usergroup' => (string) self::GROUP, 'db_mountpoints' => self::PAGE . ',' . self::OTHER_PAGE, 'workspace_perms' => 1]);
        $this->setUpBackendUser(self::ADMIN);
        $GLOBALS['LANG'] = $this->get(LanguageServiceFactory::class)->create('en');
    }

    protected function tearDown(): void
    {
        CallbackDataHandlerHook::$onDelete        = null;
        CallbackDataHandlerHook::$afterCommand    = null;
        CallbackDataHandlerHook::$beforeCommand   = null;
        QueryRecordingMiddleware::$refusedPattern = null;

        try {
            self::assertTrue($this->get(AuditLogServiceInterface::class)->verifyHashChain()->isValid(), 'The audit chain must verify after the scenario');
        } finally {
            parent::tearDown();
        }
    }

    /**
     * Core copies what lies on the page as well. A copied secret would have no
     * value and claim the identifier of the original.
     */
    #[Test]
    public function aCopiedPageGetsNoSecret(): void
    {
        $this->secretOn(self::PAGE, 'original');

        $this->process([], ['pages' => [self::PAGE => ['copy' => self::OTHER_PAGE]]]);

        self::assertSame(1, $this->countRows(self::TABLE, ['identifier' => 'original']));
        self::assertSame('value of original', $this->vault()->retrieve('original'));
    }

    /**
     * An editor without administrator rights, who may write on the page only.
     */
    #[Test]
    public function anEditorCreatesASecretOnAPage(): void
    {
        $this->setUpBackendUser(self::EDITOR);

        $dataHandler = $this->process([self::TABLE => ['NEWsecret' => ['pid' => self::PAGE, 'identifier' => 'by_editor', 'secret_input' => 'value']]], []);

        self::assertSame('', $this->errorsOf($dataHandler));
        self::assertSame(self::PAGE, $this->rowOf('by_editor')['pid'] ?? null);
        self::assertSame(1, $this->audited('by_editor', 'create', 1));

        $dataHandler = $this->process([], ['pages' => [self::PAGE => ['delete' => 1]]]);

        self::assertSame('', $this->errorsOf($dataHandler));
        self::assertSame(1, $this->audited('by_editor', 'delete', 1));
    }

    #[Test]
    public function aSecretOnAPageStaysUsable(): void
    {
        $uid = $this->secretOn(self::PAGE, 'on_page');

        $dataHandler = $this->process([self::TABLE => [$uid => ['description' => 'Changed', 'secret_input' => 'new value']]], []);

        self::assertSame('', $this->errorsOf($dataHandler));
        self::assertSame('Changed', $this->rowOf('on_page')['description'] ?? null);
        self::assertSame('new value', $this->vault()->retrieve('on_page'));
    }

    #[Test]
    #[DataProvider('pagesAboveTheSecret')]
    public function deletingAPageDeletesItsSecretsThroughTheVault(int $deletedPage): void
    {
        $this->secretOn(self::SUBPAGE, 'on_subpage');
        $this->secretOn(self::OTHER_PAGE, 'elsewhere');
        // The identifier was used before by a secret that is deleted.
        $this->vault()->delete('on_subpage');
        $uid = $this->secretOn(self::SUBPAGE, 'on_subpage');

        $dataHandler = $this->process([], ['pages' => [$deletedPage => ['delete' => 1]]]);

        self::assertSame('', $this->errorsOf($dataHandler));
        self::assertSame(1, $this->countRows('pages', ['uid' => $deletedPage, 'deleted' => 1]));
        self::assertFalse($this->vault()->exists('on_subpage'));
        self::assertSame(2, $this->audited('on_subpage', 'delete', 1));
        self::assertSame(1, $this->countRows(self::TABLE, ['uid' => $uid, 'pid' => self::SUBPAGE, 'deleted' => 1]), 'The deleted row names its page, so a restore of the page finds it');
        self::assertTrue($this->vault()->exists('elsewhere'));
        self::assertSame(self::OTHER_PAGE, $this->rowOf('elsewhere')['pid'] ?? null);
    }

    /**
     * @return iterable<string, array{int}>
     */
    public static function pagesAboveTheSecret(): iterable
    {
        yield 'the page itself' => [self::SUBPAGE];
        yield 'the page above' => [self::PAGE];
    }

    #[Test]
    public function aPageWithASecretTheEditorMayNotDeleteStays(): void
    {
        $this->secretOn(self::SUBPAGE, 'foreign');
        $this->setUpBackendUser(self::EDITOR);

        $dataHandler = $this->process([], ['pages' => [self::PAGE => ['delete' => 1]]]);

        self::assertStringContainsString('The page was not deleted: a vault secret lies on it', $this->errorsOf($dataHandler));
        self::assertStringNotContainsString('foreign', $this->errorsOf($dataHandler), 'The message does not name the secret');
        self::assertSame(0, $this->countRows('pages', ['deleted' => 1]));
        self::assertSame(self::SUBPAGE, $this->rowOf('foreign')['pid'] ?? null);
        self::assertSame(1, $this->audited('foreign', 'access_denied', 0));
        self::assertSame(0, $this->audited('foreign', 'delete', 1));
    }

    #[Test]
    public function anEditorDeletesAPageWithASecretOfHisOwn(): void
    {
        $uid = $this->secretOn(self::PAGE, 'own');
        $this->connection(self::TABLE)->update(self::TABLE, ['owner_uid' => self::EDITOR], ['uid' => $uid]);
        $this->setUpBackendUser(self::EDITOR);

        $dataHandler = $this->process([], ['pages' => [self::PAGE => ['delete' => 1]]]);

        self::assertSame('', $this->errorsOf($dataHandler));
        self::assertNull($this->rowOf('own'));
        self::assertSame(1, $this->audited('own', 'delete', 1));
    }

    /**
     * Core refuses the delete after the vault allowed it: a page the editor has
     * no delete permission on lies below.
     */
    #[Test]
    public function aPageCoreKeepsGetsItsSecretsBack(): void
    {
        $uid = $this->secretOn(self::PAGE, 'own');
        $this->connection(self::TABLE)->update(self::TABLE, ['owner_uid' => self::EDITOR], ['uid' => $uid]);
        $this->connection('pages')->update('pages', ['perms_group' => 1], ['uid' => self::SUBPAGE]);
        $this->setUpBackendUser(self::EDITOR);

        $dataHandler = $this->process([], ['pages' => [self::PAGE => ['delete' => 1]]]);

        self::assertNotSame('', $this->errorsOf($dataHandler));
        self::assertSame(0, $this->countRows('pages', ['deleted' => 1]));
        self::assertSame(self::PAGE, $this->rowOf('own')['pid'] ?? null);
        self::assertTrue($this->vault()->exists('own'));
        self::assertSame(0, $this->audited('own', 'delete', 1));
    }

    /**
     * The editor may delete the secret, but not change the table.
     */
    #[Test]
    public function aPageStaysWithoutTheRightToChangeTheTable(): void
    {
        $uid = $this->secretOn(self::PAGE, 'own');
        $this->connection(self::TABLE)->update(self::TABLE, ['owner_uid' => self::EDITOR], ['uid' => $uid]);
        $this->connection('be_groups')->update('be_groups', ['tables_modify' => 'pages'], ['uid' => self::GROUP]);
        $this->setUpBackendUser(self::EDITOR);

        $dataHandler = $this->process([], ['pages' => [self::PAGE => ['delete' => 1]]]);

        self::assertStringContainsString('you may not change vault secrets', $this->errorsOf($dataHandler));
        self::assertSame(0, $this->countRows('pages', ['deleted' => 1]));
        self::assertSame(self::PAGE, $this->rowOf('own')['pid'] ?? null);
    }

    /**
     * Called outside a command map, no hook could tell how the delete ended.
     */
    #[Test]
    public function aDeleteOutsideACommandMapIsRefused(): void
    {
        $this->secretOn(self::PAGE, 'on_page');
        $dataHandler = GeneralUtility::makeInstance(DataHandler::class);
        $dataHandler->start([], []);

        /** @phpstan-ignore method.internal */
        $dataHandler->deleteAction('pages', self::PAGE);

        self::assertStringContainsString('can only be deleted with a command map', $this->errorsOf($dataHandler));
        self::assertSame(0, $this->countRows('pages', ['deleted' => 1]));
        self::assertTrue($this->vault()->exists('on_page'));
    }

    /**
     * Staging the delete in a workspace changes nothing; publishing it deletes
     * the live page, with the rights of the user who publishes.
     */
    #[Test]
    #[DataProvider('publishers')]
    public function publishingADeletedPageAsksTheVault(int $publisher, bool $deleted): void
    {
        $this->secretOn(self::OTHER_PAGE, 'on_page');
        $this->setUpBackendUser($publisher);
        $GLOBALS['BE_USER']->setWorkspace(self::WORKSPACE);
        $this->process([], ['pages' => [self::OTHER_PAGE => ['delete' => 1]]]);
        self::assertSame(self::OTHER_PAGE, $this->rowOf('on_page')['pid'] ?? null);
        $version = $this->connection('pages')->select(['uid'], 'pages', ['t3ver_oid' => self::OTHER_PAGE, 't3ver_wsid' => self::WORKSPACE])->fetchOne();
        self::assertIsNumeric($version);

        $dataHandler = $this->process([], ['pages' => [self::OTHER_PAGE => ['version' => ['action' => 'publish', 'swapWith' => (int) $version]]]]);

        self::assertSame($deleted ? 1 : 0, $this->countRows('pages', ['uid' => self::OTHER_PAGE, 'deleted' => 1]), $this->errorsOf($dataHandler));
        self::assertSame(!$deleted, $this->vault()->exists('on_page'));
        self::assertSame($deleted ? 1 : 0, $this->audited('on_page', 'delete', 1));
        self::assertSame(!$deleted, str_contains($this->errorsOf($dataHandler), 'The page was not deleted'));
        self::assertSame(0, $this->countRows('pages', ['t3ver_wsid' => self::WORKSPACE]), 'Nothing is staged any more');
        if (!$deleted) {
            self::assertSame(self::OTHER_PAGE, $this->rowOf('on_page')['pid'] ?? null);
        }
    }

    /**
     * @return iterable<string, array{int, bool}>
     */
    public static function publishers(): iterable
    {
        yield 'with the right to delete the secret' => [self::ADMIN, true];
        yield 'without it' => [self::EDITOR, false];
    }

    /**
     * Another hook throws while the secret lies at the root level. It gets its
     * page back at the next command map: of the same DataHandler, or of any
     * other one once PHP has freed the first.
     */
    #[Test]
    #[DataProvider('laterDataHandlers')]
    public function aDeleteThatThrowsGivesTheSecretItsPageBack(bool $same): void
    {
        $this->secretOn(self::PAGE, 'on_page');
        CallbackDataHandlerHook::$onDelete = static function (): never {
            throw new UnexpectedValueException('The delete failed', 1798052511);
        };
        $dataHandler = GeneralUtility::makeInstance(DataHandler::class);
        $dataHandler->start([], ['pages' => [self::PAGE => ['delete' => 1]]]);
        $failure = 0;

        try {
            $dataHandler->process_cmdmap();
        } catch (UnexpectedValueException $e) {
            $failure = $e->getCode();
            unset($e);
        }

        self::assertSame(1798052511, $failure);
        self::assertSame(0, $this->rowOf('on_page')['pid'] ?? null, 'The failed command left it at the root level');
        self::assertSame('value of on_page', $this->vault()->retrieve('on_page'));
        if (!$same) {
            $this->process([], []);
            self::assertSame(0, $this->rowOf('on_page')['pid'] ?? null, 'The command of a DataHandler that is still there may still run');
            $dataHandler = GeneralUtility::makeInstance(DataHandler::class);
            gc_collect_cycles();
        }

        $dataHandler->start([], []);
        $dataHandler->process_cmdmap();

        self::assertSame(self::PAGE, $this->rowOf('on_page')['pid'] ?? null);
        self::assertSame(0, $this->audited('on_page', 'delete', 1));
    }

    /**
     * @return iterable<string, array{bool}>
     */
    public static function laterDataHandlers(): iterable
    {
        yield 'the same' => [true];
        yield 'another one' => [false];
    }

    /**
     * While the secrets lie at the root level, somebody without the right to
     * the secret deletes the subpage; then the delete of the page throws. Only
     * the page of that command may take secrets along.
     */
    #[Test]
    public function aSubpageDeletedByAnotherRequestTakesNoSecretAlong(): void
    {
        $this->secretOn(self::SUBPAGE, 'on_subpage');
        CallbackDataHandlerHook::$onDelete = function (): never {
            $this->connection('pages')->update('pages', ['deleted' => 1], ['uid' => self::SUBPAGE]);

            throw new UnexpectedValueException('The delete failed', 1798052511);
        };
        $dataHandler = GeneralUtility::makeInstance(DataHandler::class);
        $dataHandler->start([], ['pages' => [self::PAGE => ['delete' => 1]]]);
        $failure = 0;

        try {
            $dataHandler->process_cmdmap();
        } catch (UnexpectedValueException $e) {
            $failure = $e->getCode();
        }

        self::assertSame(1798052511, $failure);
        $dataHandler->start([], []);
        $dataHandler->process_cmdmap();

        self::assertTrue($this->vault()->exists('on_subpage'));
        self::assertSame(self::SUBPAGE, $this->rowOf('on_subpage')['pid'] ?? null);
        self::assertSame(0, $this->audited('on_subpage', 'delete', 1));
    }

    /**
     * The owner deletes the secret while the page is being deleted.
     */
    #[Test]
    public function aSecretDeletedInTheMeantimeIsNoFailure(): void
    {
        $uid                               = $this->secretOn(self::PAGE, 'on_page');
        CallbackDataHandlerHook::$onDelete = function (): void {
            $this->vault()->delete('on_page');
        };

        $dataHandler = $this->process([], ['pages' => [self::PAGE => ['delete' => 1]]]);

        self::assertSame('', $this->errorsOf($dataHandler));
        self::assertSame(1, $this->countRows('pages', ['uid' => self::PAGE, 'deleted' => 1]));
        self::assertSame(1, $this->audited('on_page', 'delete', 1));
        self::assertSame(1, $this->countRows(self::TABLE, ['uid' => $uid, 'pid' => self::PAGE, 'deleted' => 1]));
    }

    /**
     * Its owner deletes the secret meanwhile and creates another one with the
     * same identifier, which does not lie on the page.
     */
    #[Test]
    public function aSecretCreatedAgainInTheMeantimeIsKept(): void
    {
        $this->secretOn(self::PAGE, 'on_page');
        CallbackDataHandlerHook::$onDelete = function (): void {
            $this->vault()->delete('on_page');
            $this->vault()->create('on_page', 'new value');
        };

        $dataHandler = $this->process([], ['pages' => [self::PAGE => ['delete' => 1]]]);

        self::assertSame('', $this->errorsOf($dataHandler));
        self::assertSame('new value', $this->vault()->retrieve('on_page'));
        self::assertSame(1, $this->audited('on_page', 'delete', 1));
    }

    /**
     * Somebody moves the secret to another page meanwhile.
     */
    #[Test]
    public function aSecretMovedInTheMeantimeIsKept(): void
    {
        $uid                               = $this->secretOn(self::PAGE, 'on_page');
        CallbackDataHandlerHook::$onDelete = function () use ($uid): void {
            $this->connection(self::TABLE)->update(self::TABLE, ['pid' => self::OTHER_PAGE], ['uid' => $uid]);
        };

        $dataHandler = $this->process([], ['pages' => [self::PAGE => ['delete' => 1]]]);

        self::assertSame('', $this->errorsOf($dataHandler));
        self::assertSame('value of on_page', $this->vault()->retrieve('on_page'));
        self::assertSame(self::OTHER_PAGE, $this->rowOf('on_page')['pid'] ?? null);
    }

    /**
     * The secret cannot be put back when the command ends. The next command map
     * of the DataHandler tries again, and the page takes it along then.
     */
    #[Test]
    public function aSecretThatCouldNotBePutBackIsSettledLater(): void
    {
        $this->secretOn(self::PAGE, 'on_page');
        $rename = fn (string $from, string $to): int|string => $this->connection(self::TABLE)->executeStatement('ALTER TABLE ' . $from . ' RENAME TO ' . $to);

        // Before the hooks of the vault, so that they find no table.
        $this->callBackFirst();
        CallbackDataHandlerHook::$afterCommand = static function () use ($rename): void {
            $rename(self::TABLE, 'secret_away');
        };

        try {
            $dataHandler = $this->process([], ['pages' => [self::PAGE => ['delete' => 1]]]);
        } finally {
            $rename('secret_away', self::TABLE);
        }

        self::assertStringContainsString('could not be put back', $this->errorsOf($dataHandler));
        self::assertSame(0, $this->rowOf('on_page')['pid'] ?? null);

        $dataHandler->start([], []);
        $dataHandler->process_cmdmap();

        self::assertFalse($this->vault()->exists('on_page'));
        self::assertSame(1, $this->audited('on_page', 'delete', 1));
    }

    /**
     * The vault cannot delete the secret when the command ends. The next command
     * map of the DataHandler tries again.
     */
    #[Test]
    public function aSecretThatCouldNotBeDeletedWithItsPageIsDeletedLater(): void
    {
        $this->secretOn(self::PAGE, 'on_page');

        $dataHandler = $this->deletePageWhileTheVaultFails(self::PAGE);

        self::assertSame(1, $this->countRows('pages', ['uid' => self::PAGE, 'deleted' => 1]));
        self::assertTrue($this->vault()->exists('on_page'), 'The first delete failed');
        self::assertStringContainsString('The vault secret "on_page" could not be deleted with its page', $this->errorsOf($dataHandler));
        self::assertStringContainsString('delete it by hand', $this->errorsOf($dataHandler));

        $dataHandler->start([], []);
        $dataHandler->process_cmdmap();

        self::assertFalse($this->vault()->exists('on_page'));
        self::assertSame(1, $this->audited('on_page', 'delete', 1));
    }

    /**
     * The command that took the secret has ended, so any later command map
     * tries again, also while its DataHandler is still there.
     */
    #[Test]
    public function aCommandMapOfAnotherDataHandlerDeletesTheSecretToo(): void
    {
        $this->secretOn(self::PAGE, 'on_page');
        $failed = $this->deletePageWhileTheVaultFails(self::PAGE);
        self::assertTrue($this->vault()->exists('on_page'), 'The first delete failed');

        $this->process([], []);

        self::assertNotSame([], $failed->cmdmap, 'The first DataHandler is still referenced');
        self::assertFalse($this->vault()->exists('on_page'));
        self::assertSame(1, $this->audited('on_page', 'delete', 1));
    }

    /**
     * Core kept the page of the first command, and what became of the pages
     * could not be read then. The secret stays due while the subpage it lies on
     * is deleted by a command of its own.
     */
    #[Test]
    public function aSecretDueFromAnEarlierCommandGoesWithThePageDeletedNow(): void
    {
        $this->secretOn(self::SUBPAGE, 'on_subpage');
        $this->connection(self::TABLE)->update(self::TABLE, ['owner_uid' => self::EDITOR], ['identifier' => 'on_subpage']);
        $this->insert('pages', ['uid' => 103, 'pid' => self::PAGE, 'title' => 'Locked', 'doktype' => 254, 'perms_userid' => 1, 'perms_groupid' => self::GROUP, 'perms_user' => 31, 'perms_group' => 1, 'perms_everybody' => 0]);
        $this->setUpBackendUser(self::EDITOR);
        $this->callBackFirst();
        CallbackDataHandlerHook::$afterCommand = static function (): void {
            QueryRecordingMiddleware::refuse('/^SELECT\W+uid\W+pid\W+deleted\W+FROM\W+pages\W/i');
        };
        $failed = $this->process([], ['pages' => [self::PAGE => ['delete' => 1]]]);
        self::assertStringContainsString('could not be deleted with its page', $this->errorsOf($failed));
        self::assertSame(0, $this->countRows('pages', ['deleted' => 1]), 'Core kept the pages');
        CallbackDataHandlerHook::$beforeCommand = static function (): void {
            QueryRecordingMiddleware::$refusedPattern = null;
        };

        $this->process([], ['pages' => [self::SUBPAGE => ['delete' => 1]]]);

        self::assertNull(CallbackDataHandlerHook::$beforeCommand, 'The try before the command failed too');
        self::assertSame(1, $this->countRows('pages', ['uid' => self::SUBPAGE, 'deleted' => 1]));
        self::assertSame(0, $this->countRows('pages', ['uid' => self::PAGE, 'deleted' => 1]));
        self::assertFalse($this->vault()->exists('on_subpage'));
        self::assertSame(1, $this->audited('on_subpage', 'delete', 1));
    }

    /**
     * The other way round: the page of the first command is gone, and the
     * delete of the page above throws.
     */
    #[Test]
    public function aSecretDueFromAnEarlierCommandGoesAlthoughThePageAboveIsKept(): void
    {
        $this->secretOn(self::SUBPAGE, 'on_subpage');
        $callbacksLast = $GLOBALS['TYPO3_CONF_VARS'];
        $this->deletePageWhileTheVaultFails(self::SUBPAGE);
        $GLOBALS['TYPO3_CONF_VARS'] = $callbacksLast;
        $this->renameAuditTable(self::AUDIT_TABLE, 'audit_away');
        CallbackDataHandlerHook::$beforeCommand = function (): void {
            $this->renameAuditTable('audit_away', self::AUDIT_TABLE);
        };
        CallbackDataHandlerHook::$onDelete = static function (): never {
            throw new UnexpectedValueException('The delete failed', 1798052511);
        };
        $dataHandler = GeneralUtility::makeInstance(DataHandler::class);
        $dataHandler->start([], ['pages' => [self::PAGE => ['delete' => 1]]]);
        $failure = 0;

        try {
            $dataHandler->process_cmdmap();
        } catch (UnexpectedValueException $e) {
            $failure = $e->getCode();
        }

        self::assertSame(1798052511, $failure);
        self::assertSame(0, $this->rowOf('on_subpage')['pid'] ?? null, 'The try before the command failed too, and the second command took the secret');
        $dataHandler->start([], []);
        $dataHandler->process_cmdmap();

        self::assertSame(0, $this->countRows('pages', ['uid' => self::PAGE, 'deleted' => 1]));
        self::assertFalse($this->vault()->exists('on_subpage'));
        self::assertSame(1, $this->audited('on_subpage', 'delete', 1));
    }

    /**
     * The secret lies on its page again before the command ends. The page takes
     * it along, also when it is disabled.
     */
    #[Test]
    #[DataProvider('enabledStates')]
    public function aSecretThatIsBackOnThePageIsDeletedWithIt(bool $isEnabled): void
    {
        $uid = $this->secretOn(self::PAGE, 'on_page');
        $this->vault()->setEnabled('on_page', $isEnabled);
        $this->callBackFirst();
        CallbackDataHandlerHook::$afterCommand = function () use ($uid): void {
            $this->connection(self::TABLE)->update(self::TABLE, ['pid' => self::PAGE], ['uid' => $uid]);
        };

        $dataHandler = $this->process([], ['pages' => [self::PAGE => ['delete' => 1]]]);

        self::assertSame('', $this->errorsOf($dataHandler));
        self::assertSame(1, $this->countRows(self::TABLE, ['uid' => $uid, 'deleted' => 1]));
        self::assertSame(1, $this->audited('on_page', 'delete', 1));
    }

    /**
     * @return iterable<string, array{bool}>
     */
    public static function enabledStates(): iterable
    {
        yield 'enabled' => [true];
        yield 'disabled' => [false];
    }

    /**
     * No command follows in the request. A page that core has deleted by then
     * takes its secret along.
     */
    #[Test]
    #[DataProvider('pagesAtTheEndOfARequest')]
    public function theEndOfTheRequestSettlesTheSecret(bool $pageIsDeleted, string $state): void
    {
        $this->secretOn(self::PAGE, 'on_page');

        $process = new Process([PHP_BINARY, __DIR__ . '/Fixtures/failed-page-delete-worker.php', dirname(__DIR__, 3) . '/.Build/vendor/autoload.php', $this->instancePath, (string) self::PAGE, $state], env: getenv());
        $process->run();

        $output = $process->getOutput() . $process->getErrorOutput();
        self::assertStringContainsString('at the root level', $output);
        self::assertStringContainsString('The delete failed', $output);
        self::assertSame(!$pageIsDeleted, $this->vault()->exists('on_page'), $output);
        self::assertSame($pageIsDeleted ? 1 : 0, $this->audited('on_page', 'delete', 1));
        self::assertSame(1, $this->countRows(self::TABLE, ['identifier' => 'on_page', 'pid' => self::PAGE]));
    }

    /**
     * @return iterable<string, array{bool, string}>
     */
    public static function pagesAtTheEndOfARequest(): iterable
    {
        yield 'a page that is still there' => [false, 'kept'];
        yield 'a deleted page' => [true, 'deleted'];
        yield 'a deleted page whose secret could not be deleted' => [true, 'failed'];
    }

    /**
     * No change of the vault can be audited when the command ends, so the vault
     * refuses it.
     */
    private function deletePageWhileTheVaultFails(int $page): DataHandler
    {
        $this->callBackFirst();
        CallbackDataHandlerHook::$afterCommand = function (): void {
            $this->renameAuditTable(self::AUDIT_TABLE, 'audit_away');
        };

        try {
            return $this->process([], ['pages' => [$page => ['delete' => 1]]]);
        } finally {
            $this->renameAuditTable('audit_away', self::AUDIT_TABLE);
        }
    }

    private function renameAuditTable(string $from, string $to): void
    {
        $this->connection(self::AUDIT_TABLE)->executeStatement('ALTER TABLE ' . $from . ' RENAME TO ' . $to);
    }

    /**
     * Run the callbacks before the hooks of the vault instead of after them.
     */
    private function callBackFirst(): void
    {
        $configuration = $GLOBALS['TYPO3_CONF_VARS'];
        self::assertIsArray($configuration);
        $hooks = ArrayUtility::getValueByPath($configuration, 'SC_OPTIONS|t3lib/class.t3lib_tcemain.php|processCmdmapClass', '|');
        self::assertIsArray($hooks);
        $GLOBALS['TYPO3_CONF_VARS'] = ArrayUtility::setValueByPath($configuration, 'SC_OPTIONS|t3lib/class.t3lib_tcemain.php|processCmdmapClass', ['nr_vault_test_callback' => CallbackDataHandlerHook::class] + $hooks, '|');
    }

    private function vault(): VaultServiceInterface
    {
        return $this->get(VaultServiceInterface::class);
    }

    /**
     * A secret that lies on the page; 0 is the root level.
     */
    private function secretOn(int $page, string $identifier): int
    {
        $this->vault()->create($identifier, 'value of ' . $identifier);
        $uid = $this->rowOf($identifier)['uid'] ?? null;
        self::assertIsInt($uid);
        $this->connection(self::TABLE)->update(self::TABLE, ['pid' => $page], ['uid' => $uid]);

        return $uid;
    }

    /**
     * @param array<string, array<int|string, array<string, mixed>>> $dataMap
     * @param array<string, array<int, array<string, mixed>>>        $commandMap
     */
    private function process(array $dataMap, array $commandMap): DataHandler
    {
        $dataHandler = GeneralUtility::makeInstance(DataHandler::class);
        $dataHandler->start($dataMap, $commandMap);
        $dataHandler->process_datamap();
        $dataHandler->process_cmdmap();

        return $dataHandler;
    }

    private function errorsOf(DataHandler $dataHandler): string
    {
        $lines = [];
        /** @phpstan-ignore property.internal */
        foreach ($dataHandler->errorLog as $line) {
            if (is_scalar($line)) {
                $lines[] = (string) $line;
            }
        }

        return implode("\n", $lines);
    }

    /**
     * The secret that is not deleted.
     *
     * @return array<string, mixed>|null
     */
    private function rowOf(string $identifier): ?array
    {
        $row = $this->connection(self::TABLE)->select(['uid', 'pid', 'scope_pid', 'description'], self::TABLE, ['identifier' => $identifier, 'deleted' => 0])->fetchAssociative();

        return $row === false ? null : $row;
    }

    private function audited(string $identifier, string $action, int $success): int
    {
        return $this->countRows(self::AUDIT_TABLE, ['secret_identifier' => $identifier, 'action' => $action, 'success' => $success]);
    }

    /**
     * @param array<string, int|string> $conditions
     */
    private function countRows(string $table, array $conditions): int
    {
        $queryBuilder = $this->connection($table)->createQueryBuilder();
        $queryBuilder->getRestrictions()->removeAll();
        $queryBuilder->count('uid')->from($table);
        foreach ($conditions as $column => $value) {
            $queryBuilder->andWhere($queryBuilder->expr()->eq($column, $queryBuilder->createNamedParameter($value, is_int($value) ? Connection::PARAM_INT : Connection::PARAM_STR)));
        }

        $count = $queryBuilder->executeQuery()->fetchOne();

        return is_numeric($count) ? (int) $count : 0;
    }

    /**
     * @param array<string, int|string> $row
     */
    private function insert(string $table, array $row): void
    {
        $this->connection($table)->insert($table, $row);
    }

    private function connection(string $table): Connection
    {
        return $this->getConnectionPool()->getConnectionForTable($table);
    }
}
