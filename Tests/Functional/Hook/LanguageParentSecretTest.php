<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Functional\Hook;

use Netresearch\NrVault\Hook\LanguageParentHook;
use Netresearch\NrVault\Tests\Functional\AbstractVaultFunctionalTestCase;
use Netresearch\NrVault\Tests\Functional\Fixtures\CallbackDataHandlerHook;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use TYPO3\CMS\Core\DataHandling\DataHandler;
use TYPO3\CMS\Core\Information\Typo3Version;
use TYPO3\CMS\Core\Schema\TcaSchemaFactory;
use TYPO3\CMS\Core\Utility\ArrayUtility;
use TYPO3\CMS\Core\Utility\GeneralUtility;

use function is_scalar;
use function sprintf;

/**
 * A translation takes the shared vault columns of a new language parent, so the
 * editor needs the right to edit that parent (#674).
 */
#[CoversClass(LanguageParentHook::class)]
final class LanguageParentSecretTest extends AbstractVaultFunctionalTestCase
{
    /** TCA vault field, `l10n_mode = exclude`. */
    private const EXCLUDED = 'tx_nrvaulttest_versionedl10n';

    /** TCA vault field, `allowLanguageSynchronization`. */
    private const SYNCHRONISED = 'tx_nrvaulttest_synced';

    /** FlexForm, `l10n_mode = exclude`. */
    private const FLEX = 'tx_nrvaulttest_flex';

    private const REFUSAL = 'you may not edit that one';

    private const EDITOR_PAGE = 100;

    private const FOREIGN_PAGE = 101;

    private const LOCKED_PAGE = 102;

    /** The editor sees it and may not edit it. */
    private const VISIBLE_PAGE = 103;

    private const SECOND_EDITOR_PAGE = 104;

    private const ADMIN = 1;

    private const EDITOR = 2;

    private const GROUP = 30;

    /** @var list<string> */
    protected array $testExtensionsToLoad = [
        'netresearch/nr-vault',
        __DIR__ . '/../Fixtures/Extensions/nr_vault_test',
    ];

    /** @var list<string> */
    protected array $coreExtensionsToLoad = ['backend', 'frontend', 'scheduler', 'workspaces'];

    protected ?string $backendUserFixture = null;

    protected bool $verifiesAuditChain = true;

    protected ?int $backendUserUid = null;

    protected function setUp(): void
    {
        parent::setUp();

        $tables = implode(',', ['pages', self::EXCLUDED, self::SYNCHRONISED, self::FLEX]);
        $this->insert('be_groups', ['uid' => self::GROUP, 'pid' => 0, 'title' => 'Editors', 'tables_select' => $tables, 'tables_modify' => $tables, 'pagetypes_select' => '254', 'custom_options' => 'tx_nrvault:secret.create,tx_nrvault:secret.reveal,tx_nrvault:secret.use', 'non_exclude_fields' => self::EXCLUDED . ':api_token,' . self::SYNCHRONISED . ':api_token,' . self::FLEX . ':settings']);
        $this->insert('be_users', ['uid' => self::ADMIN, 'pid' => 0, 'username' => 'admin', 'admin' => 1]);
        $this->insert('be_users', ['uid' => self::EDITOR, 'pid' => 0, 'username' => 'editor', 'workspace_perms' => 1, 'usergroup' => (string) self::GROUP, 'db_mountpoints' => implode(',', [self::EDITOR_PAGE, self::LOCKED_PAGE, self::VISIBLE_PAGE, self::SECOND_EDITOR_PAGE])]);
        $page = ['pid' => 0, 'title' => 'Page', 'doktype' => 254, 'perms_userid' => self::ADMIN, 'perms_user' => 31, 'perms_everybody' => 0];
        $this->insert('pages', ['uid' => self::EDITOR_PAGE, 'perms_groupid' => self::GROUP, 'perms_group' => 31] + $page);
        $this->insert('pages', ['uid' => self::FOREIGN_PAGE, 'perms_groupid' => 0, 'perms_group' => 0] + $page);
        $this->insert('pages', ['uid' => self::LOCKED_PAGE, 'perms_groupid' => self::GROUP, 'perms_group' => 31, 'editlock' => 1] + $page);
        $this->insert('pages', ['uid' => self::VISIBLE_PAGE, 'perms_groupid' => self::GROUP, 'perms_group' => 1] + $page);
        $this->insert('pages', ['uid' => self::SECOND_EDITOR_PAGE, 'perms_groupid' => self::GROUP, 'perms_group' => 31] + $page);
        $this->insert('pages', ['uid' => 110, 'sys_language_uid' => 1, 'l10n_parent' => self::EDITOR_PAGE, 'perms_groupid' => self::GROUP, 'perms_group' => 31] + $page);
        $path = $this->instancePath . '/typo3conf/sites/testsite';
        GeneralUtility::mkdir_deep($path);
        file_put_contents($path . '/config.yaml', 'rootPageId: ' . self::EDITOR_PAGE . <<<'YAML'

            base: /
            languages:
              - title: English
                enabled: true
                languageId: 0
                base: /
                locale: en_US.UTF-8
                flag: us
              - title: German
                enabled: true
                languageId: 1
                base: /de/
                locale: de_DE.UTF-8
                flag: de
            YAML);
        $this->setUpBackendUser(self::ADMIN);
    }

    /**
     * @param string $form how the pointer is submitted; %d is the uid of the new parent
     */
    #[Test]
    #[DataProvider('refusedChanges')]
    public function aParentTheEditorMayNotEditIsRefused(string $table, int $page, string $form): void
    {
        $ownParent   = $this->record($table, self::EDITOR_PAGE, 'own-value');
        $newParent   = $this->record($table, $page, 'foreign-value');
        $translation = $this->translationOf($table, $ownParent);
        $before      = $this->valueOf($table, $translation);
        $this->setUpBackendUser(self::EDITOR);

        $errors = $this->save($table, $translation, ['l10n_parent' => sprintf($form, $newParent), 'title' => 'Changed']);

        self::assertStringContainsString(self::REFUSAL, $errors);
        self::assertStringContainsString('The field "l10n_parent" was not saved', $errors);
        self::assertSame($ownParent, $this->intOf($table, $translation, 'l10n_parent'), 'The translation keeps its parent');
        self::assertSame($before, $this->valueOf($table, $translation), 'and its secret');
        self::assertSame('Changed', $this->columnOf($table, $translation, 'title'), 'The other change is saved');
    }

    /**
     * @return iterable<string, array{string, int, string}>
     */
    public static function refusedChanges(): iterable
    {
        yield 'TCA field' => [self::EXCLUDED, self::FOREIGN_PAGE, '%d'];
        yield 'synchronised TCA field' => [self::SYNCHRONISED, self::FOREIGN_PAGE, '%d'];
        yield 'FlexForm' => [self::FLEX, self::FOREIGN_PAGE, '%d'];
        yield 'with the name of the table' => [self::EXCLUDED, self::FOREIGN_PAGE, self::EXCLUDED . '_%d'];
        yield 'with the name of another table' => [self::EXCLUDED, self::FOREIGN_PAGE, 'pages_%d'];
        yield 'as a list' => [self::EXCLUDED, self::FOREIGN_PAGE, '%d,'];
        yield 'with a space' => [self::EXCLUDED, self::FOREIGN_PAGE, ' %d'];
        yield 'on a locked page' => [self::EXCLUDED, self::LOCKED_PAGE, '%d'];
        yield 'at the root level' => [self::EXCLUDED, 0, '%d'];
    }

    /**
     * In a workspace the editor changes his own version of the translation; the
     * version of the new parent holds the secret, its live row none.
     */
    #[Test]
    public function aParentWhoseVersionHoldsTheSecretIsRefusedInTheWorkspace(): void
    {
        $this->createWorkspaces();
        $ownParent   = $this->record(self::EXCLUDED, self::EDITOR_PAGE, 'own-value');
        $newParent   = $this->record(self::EXCLUDED, self::FOREIGN_PAGE, null);
        $translation = $this->translationOf(self::EXCLUDED, $ownParent);
        $before      = $this->valueOf(self::EXCLUDED, $translation);
        $GLOBALS['BE_USER']->setWorkspace(1);
        self::assertSame('', $this->save(self::EXCLUDED, $newParent, ['api_token' => 'staged-value']));
        $this->setUpBackendUser(self::EDITOR);
        $GLOBALS['BE_USER']->setWorkspace(1);

        $errors = $this->save(self::EXCLUDED, $translation, ['l10n_parent' => $newParent, 'title' => 'Changed']);

        self::assertStringContainsString(self::REFUSAL, $errors);
        $version = $this->getConnectionPool()->getConnectionForTable(self::EXCLUDED)->select(['l10n_parent', 'api_token', 'title'], self::EXCLUDED, ['t3ver_oid' => $translation, 't3ver_wsid' => 1])->fetchAssociative();
        self::assertSame(['l10n_parent' => $ownParent, 'api_token' => $before, 'title' => 'Changed'], $version);
    }

    /**
     * A pointer that core reads in another way than the check would.
     *
     * @param callable(int): mixed $form
     */
    #[Test]
    #[DataProvider('unreadablePointers')]
    public function aPointerThatIsNoReferenceToOneRecordIsLeftOut(callable $form): void
    {
        $ownParent   = $this->record(self::EXCLUDED, self::EDITOR_PAGE, 'own-value');
        $newParent   = $this->record(self::EXCLUDED, self::FOREIGN_PAGE, 'foreign-value');
        $translation = $this->translationOf(self::EXCLUDED, $ownParent);
        $before      = $this->valueOf(self::EXCLUDED, $translation);
        $this->setUpBackendUser(self::EDITOR);

        $errors = $this->save(self::EXCLUDED, $translation, ['l10n_parent' => $form($newParent)]);

        self::assertStringContainsString('The field "l10n_parent" was not saved: it does not name one record.', $errors);
        self::assertSame($ownParent, $this->intOf(self::EXCLUDED, $translation, 'l10n_parent'));
        self::assertSame($before, $this->valueOf(self::EXCLUDED, $translation));

        $synchronised = $this->saveAsAdministrator(fn (): int => $this->translationOf(self::SYNCHRONISED, $this->record(self::SYNCHRONISED, self::EDITOR_PAGE, 'own-value')));
        $source       = $this->intOf(self::SYNCHRONISED, $synchronised, 'l10n_source');
        $errors       = $this->save(self::SYNCHRONISED, $synchronised, ['l10n_source' => $form($newParent)]);
        self::assertStringContainsString('The field "l10n_source" was not saved: it does not name one record.', $errors);
        self::assertSame($source, $this->intOf(self::SYNCHRONISED, $synchronised, 'l10n_source'));
    }

    /**
     * @return iterable<string, array{callable(int): mixed}>
     */
    public static function unreadablePointers(): iterable
    {
        yield 'a list in a list' => [static fn (int $uid): array => [[$uid]]];
        yield 'a list in an item' => [static fn (int $uid): array => ['0,' . $uid]];
        yield 'encoded' => [static fn (int $uid): string => '%3' . $uid];
        yield 'with a separator' => [static fn (int $uid): string => $uid . '|0'];
        yield 'with a table and a separator' => [static fn (int $uid): string => self::EXCLUDED . '_' . $uid . '|x'];
        yield 'negative' => [static fn (int $uid): int => -$uid];
        yield 'with an unknown table' => [static fn (int $uid): string => 'tx_unknown_' . $uid];
        yield 'as a decimal' => [static fn (int $uid): string => $uid . '.0'];
        yield 'with something behind' => [static fn (int $uid): string => $uid . '_x'];
        yield 'with an underscore behind' => [static fn (int $uid): string => $uid . '_'];
        yield 'with zero behind' => [static fn (int $uid): string => $uid . '_0'];
        yield 'with a new record behind' => [static fn (int $uid): string => $uid . '_NEWz'];
        yield 'an unknown new record' => [static fn (): string => 'NEWx'];
        yield 'behind an unknown new record' => [static fn (int $uid): string => 'NEWx_' . $uid];
        yield 'two records' => [static fn (int $uid): string => $uid . ',' . ($uid + 1)];
    }

    /**
     * Core stores what was checked, not what was submitted.
     */
    #[Test]
    public function anAcceptedPointerIsSavedInItsPlainForm(): void
    {
        $newParent   = $this->record(self::EXCLUDED, self::EDITOR_PAGE, 'other-value');
        $translation = $this->translationOf(self::EXCLUDED, $this->record(self::EXCLUDED, self::EDITOR_PAGE, 'own-value'));
        $this->setUpBackendUser(self::EDITOR);

        self::assertSame('', $this->save(self::EXCLUDED, $translation, ['l10n_parent' => [' pages_' . $newParent, '0', '']]));
        self::assertSame($newParent, $this->intOf(self::EXCLUDED, $translation, 'l10n_parent'));
    }

    /**
     * A parent that is created in the same run belongs to the user.
     */
    #[Test]
    #[DataProvider('idsOfAParentOfTheSameRun')]
    public function aParentOfTheSameRunIsAccepted(string $id): void
    {
        $this->setUpBackendUser(self::EDITOR);
        $dataHandler = GeneralUtility::makeInstance(DataHandler::class);
        $dataHandler->start([self::EXCLUDED => [$id => ['pid' => self::EDITOR_PAGE, 'title' => 'Parent', 'api_token' => 'a value'], 'NEW1' => ['pid' => self::EDITOR_PAGE, 'title' => 'New', 'sys_language_uid' => 1, 'l10n_parent' => $id]]], []);
        $dataHandler->process_datamap();

        self::assertSame('', $this->errorsOf($dataHandler));
        /** @phpstan-ignore property.internal */
        self::assertSame($dataHandler->substNEWwithIDs[$id] ?? null, $this->intOf(self::EXCLUDED, $this->newUidOf($dataHandler), 'l10n_parent'));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function idsOfAParentOfTheSameRun(): iterable
    {
        yield 'letters and digits' => ['NEW2'];
        yield 'with a hyphen' => ['NEW-2'];
        yield 'with a dot' => ['NEW65f.2'];
    }

    /**
     * Core replaces a "NEW…" id without looking at the table. The uid of a
     * record of another table would name any record of this one.
     */
    #[Test]
    #[DataProvider('newRecordsOfAnotherTable')]
    public function aNewRecordOfAnotherTableIsNoParent(bool $alsoInThisTable): void
    {
        $this->setUpBackendUser(self::EDITOR);

        $page = ['pages' => ['NEW2' => ['pid' => self::EDITOR_PAGE, 'title' => 'New page', 'doktype' => 254]]];
        $own  = $alsoInThisTable ? ['NEW2' => ['pid' => self::EDITOR_PAGE, 'title' => 'Parent']] : [];
        $new  = ['NEW1' => ['pid' => self::EDITOR_PAGE, 'title' => 'New', 'sys_language_uid' => 1, 'l10n_parent' => 'NEW2', 'l10n_source' => 'NEW2']];

        $dataHandler = GeneralUtility::makeInstance(DataHandler::class);
        $dataHandler->start($page + [self::EXCLUDED => $own + $new], []);
        $dataHandler->process_datamap();

        // A new page is hidden, so the default restrictions would leave it out.
        $pages = $this->getConnectionPool()->getQueryBuilderForTable('pages');
        $pages->getRestrictions()->removeAll();
        self::assertSame(1, $pages->count('uid')->from('pages')->where($pages->expr()->eq('title', $pages->createNamedParameter('New page')))->executeQuery()->fetchOne());
        self::assertStringContainsString('The field "l10n_parent" was not saved: it does not name one record.', $this->errorsOf($dataHandler));
        self::assertSame(0, $this->intOf(self::EXCLUDED, $this->newUidOf($dataHandler), 'l10n_parent'));
    }

    /**
     * @return iterable<string, array{bool}>
     */
    public static function newRecordsOfAnotherTable(): iterable
    {
        yield 'only there' => [false];
        yield 'there and in this table' => [true];
    }

    /**
     * Core takes an id that is no plain integer for a new record.
     */
    #[Test]
    #[DataProvider('idsOfNewRecords')]
    public function anIdThatCoreTakesForANewRecordIsChecked(string $id): void
    {
        $parent = $this->record(self::EXCLUDED, self::FOREIGN_PAGE, 'foreign-value');
        $own    = $this->translationOf(self::EXCLUDED, $parent);
        $this->setUpBackendUser(self::EDITOR);

        $dataHandler = GeneralUtility::makeInstance(DataHandler::class);
        $dataHandler->start([self::EXCLUDED => [sprintf($id, $own) => ['pid' => self::EDITOR_PAGE, 'title' => 'New', 'sys_language_uid' => 1, 'l10n_parent' => $parent]]], []);
        $dataHandler->process_datamap();

        self::assertStringContainsString(self::REFUSAL, $this->errorsOf($dataHandler));
        $connection = $this->getConnectionPool()->getConnectionForTable(self::EXCLUDED);
        self::assertSame(0, $connection->count('*', self::EXCLUDED, ['title' => 'New', 'l10n_parent' => $parent]));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function idsOfNewRecords(): iterable
    {
        yield 'a decimal' => ['%d.0'];
        yield 'an exponent' => ['%de0'];
        yield 'a leading zero' => ['0%d'];
        yield 'a space before' => [' %d'];
        yield 'a space behind' => ['%d '];
        yield 'a sign' => ['+%d'];
    }

    /**
     * The user may see the page of the original, but not edit it.
     */
    #[Test]
    #[DataProvider('tables')]
    public function aCopyToAnotherPageSharesNoSecretOfAPageTheUserMayNotEdit(string $table): void
    {
        $original    = $this->record($table, self::VISIBLE_PAGE, 'foreign-value');
        $translation = $this->translationOf($table, $original, self::VISIBLE_PAGE);
        $this->loginAsTranslator();

        $dataHandler = $this->copy($table, $translation, self::EDITOR_PAGE);

        $copy = $this->copyOf($dataHandler, $table, $translation);
        self::assertSame(self::EDITOR_PAGE, $this->intOf($table, $copy, 'pid'));
        self::assertSame('', $this->identifierIn($table, $copy), 'It holds no secret');
        self::assertSame(0, $this->intOf($table, $copy, 'l10n_parent'));
        self::assertStringContainsString('The field "l10n_parent" was not saved', $this->errorsOf($dataHandler));
    }

    /**
     * The same with an original on a page he may edit, in a language he may
     * not edit.
     */
    #[Test]
    #[DataProvider('tables')]
    public function aTranslatorCopiesATranslationToAnotherPageHeMayEdit(string $table): void
    {
        $original    = $this->record($table, self::EDITOR_PAGE, 'own-value');
        $translation = $this->translationOf($table, $original);
        $this->getConnectionPool()->getConnectionForTable('tx_nrvault_secret')->update('tx_nrvault_secret', ['owner_uid' => self::EDITOR], ['deleted' => 0]);
        $this->loginAsTranslator();

        $dataHandler = $this->copy($table, $translation, self::SECOND_EDITOR_PAGE);

        self::assertSame('', $this->errorsOf($dataHandler));
        self::assertSame($original, $this->intOf($table, $this->copyOf($dataHandler, $table, $translation), 'l10n_parent'));
    }

    /**
     * Core lets a user translate a record that is locked against changes.
     */
    #[Test]
    public function aLockedOriginalCanBeTranslated(): void
    {
        $original = $this->record(self::EXCLUDED, self::EDITOR_PAGE, 'own-value');
        /** @var array<string, array{ctrl: array<string, mixed>, columns: array<string, array<string, mixed>>}> $tca */
        $tca                                      = $GLOBALS['TCA'];
        $tca[self::EXCLUDED]['ctrl']['editlock']  = 'crdate';
        $tca[self::EXCLUDED]['columns']['crdate'] = ['config' => ['type' => 'passthrough']];
        $GLOBALS['TCA']                           = $tca;
        /** @phpstan-ignore method.internal */
        $this->get(TcaSchemaFactory::class)->rebuild($tca);
        $this->loginAsTranslator();

        $dataHandler = GeneralUtility::makeInstance(DataHandler::class);
        $dataHandler->start([], [self::EXCLUDED => [$original => ['localize' => 1]]]);
        $dataHandler->process_cmdmap();

        self::assertSame('', $this->errorsOf($dataHandler));
        self::assertSame($original, $this->intOf(self::EXCLUDED, $this->copyOf($dataHandler, self::EXCLUDED, $original), 'l10n_parent'));
    }

    /**
     * An original is copied with its translations: the new ones belong to the
     * new original.
     */
    #[Test]
    #[DataProvider('tables')]
    public function aCopiedOriginalTakesItsTranslationsAlong(string $table): void
    {
        $original    = $this->record($table, self::VISIBLE_PAGE, 'foreign-value');
        $translation = $this->translationOf($table, $original, self::VISIBLE_PAGE);
        $this->getConnectionPool()->getConnectionForTable('tx_nrvault_secret')->update('tx_nrvault_secret', ['owner_uid' => self::EDITOR], ['deleted' => 0]);
        $this->setUpBackendUser(self::EDITOR);

        $dataHandler = $this->copy($table, $original, self::EDITOR_PAGE);

        self::assertSame('', $this->errorsOf($dataHandler));
        self::assertSame($this->copyOf($dataHandler, $table, $original), $this->intOf($table, $this->copyOf($dataHandler, $table, $translation), 'l10n_parent'));
        self::assertNotSame($this->identifierIn($table, $original), $this->identifierIn($table, $this->copyOf($dataHandler, $table, $translation)));
    }

    /**
     * The version another workspace has of the own parent holds a value that is
     * not published yet. Core stores the live record and its value.
     *
     * @param int $workspace the workspace the editor works in
     */
    #[Test]
    #[DataProvider('workspaces')]
    public function aVersionOfTheParentStandsForTheLiveRecord(int $workspace): void
    {
        $this->createWorkspaces();
        $parent      = $this->record(self::EXCLUDED, self::EDITOR_PAGE, null);
        $translation = $this->translationOf(self::EXCLUDED, $parent);
        $GLOBALS['BE_USER']->setWorkspace(1);
        self::assertSame('', $this->save(self::EXCLUDED, $parent, ['api_token' => 'staged-value']));
        $version = $this->getConnectionPool()->getConnectionForTable(self::EXCLUDED)->select(['uid', 'api_token'], self::EXCLUDED, ['t3ver_oid' => $parent, 't3ver_wsid' => 1])->fetchAssociative();
        self::assertIsArray($version);
        self::assertIsNumeric($version['uid']);
        $this->setUpBackendUser(self::EDITOR);
        $GLOBALS['BE_USER']->setWorkspace($workspace);

        self::assertSame('', $this->save(self::EXCLUDED, $translation, ['l10n_parent' => $version['uid'], 'title' => 'Changed']));

        self::assertSame($parent, $this->intOf(self::EXCLUDED, $translation, 'l10n_parent'));
        self::assertSame('', $this->valueOf(self::EXCLUDED, $translation), 'The live translation has no staged secret');
        if ($workspace === 1) {
            $row = $this->getConnectionPool()->getConnectionForTable(self::EXCLUDED)->select(['l10n_parent', 'api_token'], self::EXCLUDED, ['t3ver_oid' => $translation, 't3ver_wsid' => 1])->fetchAssociative();
            self::assertSame(['l10n_parent' => $parent, 'api_token' => $version['api_token']], $row, 'Its version shares the staged one');
        }
    }

    /**
     * @return iterable<string, array{int}>
     */
    public static function workspaces(): iterable
    {
        yield 'live' => [0];
        yield 'the workspace of the version' => [1];
        yield 'another workspace' => [2];
    }

    /**
     * @param int $workspace the workspace the editor works in
     */
    #[Test]
    #[DataProvider('workspaces')]
    public function aParentThatExistsOnlyInAWorkspaceIsAcceptedThereOnly(int $workspace): void
    {
        $this->createWorkspaces();
        $translation = $this->translationOf(self::EXCLUDED, $this->record(self::EXCLUDED, self::EDITOR_PAGE, null));
        $GLOBALS['BE_USER']->setWorkspace(1);
        $parent = $this->record(self::EXCLUDED, self::EDITOR_PAGE, 'staged-value');
        $this->setUpBackendUser(self::EDITOR);
        $GLOBALS['BE_USER']->setWorkspace($workspace);

        $errors = $this->save(self::EXCLUDED, $translation, ['l10n_parent' => $parent, 'title' => 'Changed']);

        self::assertSame($workspace !== 1, str_contains($errors, self::REFUSAL), $errors);
        self::assertSame('', $this->valueOf(self::EXCLUDED, $translation));
    }

    /**
     * A record of the default language that becomes a translation.
     */
    #[Test]
    public function aRecordThatBecomesATranslationIsRefusedTheParentToo(): void
    {
        $record    = $this->record(self::EXCLUDED, self::EDITOR_PAGE, null);
        $newParent = $this->record(self::EXCLUDED, self::FOREIGN_PAGE, 'foreign-value');
        $this->setUpBackendUser(self::EDITOR);

        $errors = $this->save(self::EXCLUDED, $record, ['sys_language_uid' => 1, 'l10n_parent' => $newParent]);

        self::assertStringContainsString(self::REFUSAL, $errors);
        self::assertSame(0, $this->intOf(self::EXCLUDED, $record, 'l10n_parent'));
        self::assertSame('', $this->valueOf(self::EXCLUDED, $record));
    }

    /**
     * A synchronised column can follow the source of the translation.
     */
    #[Test]
    public function aTranslationSourceTheEditorMayNotEditIsRefused(): void
    {
        $ownParent   = $this->record(self::SYNCHRONISED, self::EDITOR_PAGE, 'own-value');
        $source      = $this->record(self::SYNCHRONISED, self::FOREIGN_PAGE, 'foreign-value');
        $translation = $this->translationOf(self::SYNCHRONISED, $ownParent);
        $before      = $this->valueOf(self::SYNCHRONISED, $translation);
        $this->setUpBackendUser(self::EDITOR);

        $errors = $this->save(self::SYNCHRONISED, $translation, ['l10n_source' => $source]);

        self::assertStringContainsString(self::REFUSAL, $errors);
        self::assertStringContainsString('The field "l10n_source" was not saved', $errors);
        self::assertSame($ownParent, $this->intOf(self::SYNCHRONISED, $translation, 'l10n_source'));
        self::assertSame($before, $this->valueOf(self::SYNCHRONISED, $translation));
    }

    #[Test]
    #[DataProvider('tables')]
    public function aParentTheEditorMayEditIsAccepted(string $table): void
    {
        $newParent   = $this->record($table, self::EDITOR_PAGE, 'other-value');
        $translation = $this->translationOf($table, $this->record($table, self::EDITOR_PAGE, 'own-value'));
        $this->setUpBackendUser(self::EDITOR);

        $before = $this->valueOf($table, $translation);
        $errors = $this->save($table, $translation, ['l10n_parent' => $newParent]);

        self::assertSame('', $errors);
        self::assertSame($newParent, $this->intOf($table, $translation, 'l10n_parent'));
        // Core copies a synchronised column only when the parent is saved.
        self::assertSame($table === self::SYNCHRONISED ? $before : $this->valueOf($table, $newParent), $this->valueOf($table, $translation));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function tables(): iterable
    {
        yield 'TCA field' => [self::EXCLUDED];
        yield 'synchronised TCA field' => [self::SYNCHRONISED];
        yield 'FlexForm' => [self::FLEX];
    }

    /**
     * The form submits the pointer with every save.
     */
    #[Test]
    public function anUnchangedParentIsNoChange(): void
    {
        $parent      = $this->record(self::EXCLUDED, self::FOREIGN_PAGE, 'foreign-value');
        $translation = $this->translationOf(self::EXCLUDED, $parent, self::EDITOR_PAGE);
        $this->setUpBackendUser(self::EDITOR);

        $errors = $this->save(self::EXCLUDED, $translation, ['l10n_parent' => self::EXCLUDED . '_' . $parent, 'title' => 'Changed']);

        self::assertSame('', $errors);
        self::assertSame($parent, $this->intOf(self::EXCLUDED, $translation, 'l10n_parent'));
        self::assertSame('Changed', $this->columnOf(self::EXCLUDED, $translation, 'title'));
    }

    #[Test]
    #[DataProvider('emptyPointers')]
    public function anEmptyParentIsAccepted(mixed $empty): void
    {
        $translation = $this->translationOf(self::EXCLUDED, $this->record(self::EXCLUDED, self::EDITOR_PAGE, 'own-value'));
        $this->setUpBackendUser(self::EDITOR);

        $errors = $this->save(self::EXCLUDED, $translation, ['l10n_parent' => $empty]);

        self::assertSame('', $errors);
        self::assertSame(0, $this->intOf(self::EXCLUDED, $translation, 'l10n_parent'));
    }

    /**
     * @return iterable<string, array{int|string}>
     */
    public static function emptyPointers(): iterable
    {
        yield 'zero' => [0];
        yield 'an empty string' => [''];
    }

    /**
     * A secret entered later would be shared too.
     */
    #[Test]
    #[DataProvider('tables')]
    public function aParentThatGetsASecretLaterIsRefusedNow(string $table): void
    {
        $newParent   = $this->record($table, self::FOREIGN_PAGE, null);
        $translation = $this->translationOf($table, $this->record($table, self::EDITOR_PAGE, null));
        $this->setUpBackendUser(self::EDITOR);

        $errors = $this->save($table, $translation, ['l10n_parent' => $newParent]);

        self::assertStringContainsString(self::REFUSAL, $errors);
        $this->setUpBackendUser(self::ADMIN);
        self::assertSame('', $this->save($table, $newParent, $this->secretValues($table, 'entered later')));
        self::assertNotSame('', $this->valueOf($table, $newParent));
        self::assertStringNotContainsString('-', $this->identifierIn($table, $translation), 'The translation does not share it');
    }

    /**
     * A new record in another language, with a parent as the user submits it.
     */
    #[Test]
    #[DataProvider('tables')]
    public function aNewTranslationIsRefusedAParentTheEditorMayNotEdit(string $table): void
    {
        $parent = $this->record($table, self::FOREIGN_PAGE, 'foreign-value');
        $this->setUpBackendUser(self::EDITOR);

        $dataHandler = $this->create($table, ['l10n_parent' => $table . '_' . $parent, 'l10n_source' => $parent]);

        self::assertStringContainsString(self::REFUSAL, $this->errorsOf($dataHandler));
        self::assertStringContainsString('The new record is saved without it.', $this->errorsOf($dataHandler));
        $uid = $this->newUidOf($dataHandler);
        self::assertSame('New', $this->columnOf($table, $uid, 'title'));
        self::assertSame(0, $this->intOf($table, $uid, 'l10n_parent'));
        self::assertSame('', $this->identifierIn($table, $uid));
    }

    #[Test]
    #[DataProvider('tables')]
    public function aNewTranslationGetsAParentTheEditorMayEdit(string $table): void
    {
        $parent = $this->record($table, self::EDITOR_PAGE, 'own-value');
        $this->setUpBackendUser(self::EDITOR);

        $dataHandler = $this->create($table, ['l10n_parent' => $parent]);

        self::assertSame('', $this->errorsOf($dataHandler));
        self::assertSame($parent, $this->intOf($table, $this->newUidOf($dataHandler), 'l10n_parent'));
    }

    /**
     * A translator may see the records of the default language, but not edit
     * them. "Translate" and "copy" work for him as in core.
     */
    #[Test]
    #[DataProvider('commandsOfATranslator')]
    public function aTranslatorMayTranslateAndCopy(string $table, string $command): void
    {
        $original    = $this->record($table, self::EDITOR_PAGE, 'own-value');
        $translation = $command === 'copy' ? $this->translationOf($table, $original) : 0;
        // Core copies a synchronised field, so the vault clones its secret.
        $this->getConnectionPool()->getConnectionForTable('tx_nrvault_secret')->update('tx_nrvault_secret', ['owner_uid' => self::EDITOR], ['deleted' => 0]);
        $this->loginAsTranslator();

        $dataHandler = GeneralUtility::makeInstance(DataHandler::class);
        $dataHandler->start([], [$table => $command === 'copy' ? [$translation => ['copy' => self::EDITOR_PAGE]] : [$original => ['localize' => 1]]]);
        $dataHandler->process_cmdmap();

        self::assertSame('', $this->errorsOf($dataHandler));
        $new = $this->copyOf($dataHandler, $table, $command === 'copy' ? $translation : $original);
        self::assertSame($original, $this->intOf($table, $new, 'l10n_parent'));

        // Afterwards, and in a data map of the same request, the pointer is his.
        $other = $this->saveAsAdministrator(fn (): int => $this->record($table, self::EDITOR_PAGE, 'other-value'));
        $dataHandler->start([$table => [$new => ['l10n_parent' => $other], 'NEW1' => ['pid' => self::EDITOR_PAGE, 'title' => 'New', 'sys_language_uid' => 1, 'l10n_parent' => $other]]], []);
        $dataHandler->process_datamap();
        self::assertSame(2, substr_count($this->errorsOf($dataHandler), self::REFUSAL), $this->errorsOf($dataHandler));
        self::assertSame($original, $this->intOf($table, $new, 'l10n_parent'));
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function commandsOfATranslator(): iterable
    {
        foreach (self::tables() as $name => [$table]) {
            yield 'translate, ' . $name => [$table, 'localize'];
            yield 'copy, ' . $name => [$table, 'copy'];
        }
    }

    /**
     * The values a copy command brings along come from the user.
     */
    #[Test]
    public function aParentSubmittedWithACopyIsRefused(): void
    {
        $record = $this->record(self::EXCLUDED, self::EDITOR_PAGE, null);
        $parent = $this->record(self::EXCLUDED, self::FOREIGN_PAGE, 'foreign-value');
        $this->setUpBackendUser(self::EDITOR);

        $dataHandler = GeneralUtility::makeInstance(DataHandler::class);
        $dataHandler->start([], [self::EXCLUDED => [$record => ['copy' => ['action' => 'paste', 'target' => self::EDITOR_PAGE, 'update' => ['sys_language_uid' => 1, 'l10n_parent' => $parent]]]]]);
        $dataHandler->process_cmdmap();

        $copy = $this->copyOf($dataHandler, self::EXCLUDED, $record);
        self::assertSame(0, $this->intOf(self::EXCLUDED, $copy, 'l10n_parent'));
        self::assertSame('', $this->valueOf(self::EXCLUDED, $copy));
    }

    /**
     * Only a running copy or translation counts, not one that has ended, and
     * not another command.
     */
    #[Test]
    public function aRecordCreatedDuringADeleteAfterACopyIsChecked(): void
    {
        $copied  = $this->record(self::EXCLUDED, self::EDITOR_PAGE, null);
        $deleted = $this->record(self::EXCLUDED, self::EDITOR_PAGE, null);
        $parent  = $this->record(self::EXCLUDED, self::FOREIGN_PAGE, 'foreign-value');
        $this->setUpBackendUser(self::EDITOR);
        /** @var array<string, mixed> $configuration */
        $configuration                     = $GLOBALS['TYPO3_CONF_VARS'];
        $GLOBALS['TYPO3_CONF_VARS']        = ArrayUtility::setValueByPath($configuration, 'SC_OPTIONS|t3lib/class.t3lib_tcemain.php|processCmdmapClass|nr_vault_test_callback', CallbackDataHandlerHook::class, '|');
        $errors                            = '';
        CallbackDataHandlerHook::$onDelete = function () use ($parent, &$errors): void {
            $nested                             = GeneralUtility::makeInstance(DataHandler::class);
            $nested->dontProcessTransformations = true;
            $nested->start([self::EXCLUDED => ['NEW1' => ['pid' => self::EDITOR_PAGE, 'title' => 'New', 'sys_language_uid' => 1, 'l10n_parent' => $parent]]], []);
            $nested->process_datamap();
            $errors = $this->errorsOf($nested);
        };

        $dataHandler = GeneralUtility::makeInstance(DataHandler::class);
        $dataHandler->start([], [self::EXCLUDED => [$copied => ['copy' => self::EDITOR_PAGE], $deleted => ['delete' => 1]]]);
        $dataHandler->process_cmdmap();

        self::assertStringContainsString(self::REFUSAL, $errors);
    }

    /**
     * The type of the parent has no vault field now, but it can change.
     */
    #[Test]
    #[DataProvider('vaultStructures')]
    public function aFlexFormWithAVaultFieldInAnotherTypeNeedsTheRight(string $vault): void
    {
        $plain = '<T3DataStructure><sheets><sDEF><ROOT><type>array</type><el><note><label>Note</label><config><type>input</type></config></note></el></ROOT></sDEF></sheets></T3DataStructure>';
        /** @var array<string, array{ctrl: array<string, mixed>, columns: array<string, array{config: array<string, mixed>}>, types: array<array-key, array<string, mixed>>}> $tca */
        $tca = $GLOBALS['TCA'];
        foreach (['settings', 'settings_extra'] as $column) {
            $tca[self::FLEX]['columns'][$column]['config']['ds'] = (new Typo3Version())->getMajorVersion() >= 14 ? $plain : ['default' => $plain];
        }

        if ((new Typo3Version())->getMajorVersion() >= 14) {
            $tca[self::FLEX]['ctrl']['type']        = 'title';
            $tca[self::FLEX]['types']['with-vault'] = ['showitem' => 'title, settings', 'columnsOverrides' => ['settings' => ['config' => ['ds' => $vault]]]];
        } else {
            $tca[self::FLEX]['columns']['settings']['config']['ds_pointerField'] = 'title';
            $tca[self::FLEX]['columns']['settings']['config']['ds']              = ['default' => $plain, 'with-vault' => $vault];
        }

        $GLOBALS['TCA'] = $tca;
        /** @phpstan-ignore method.internal */
        $this->get(TcaSchemaFactory::class)->rebuild($tca);
        $newParent   = $this->record(self::FLEX, self::FOREIGN_PAGE, null);
        $translation = $this->translationOf(self::FLEX, $this->record(self::FLEX, self::EDITOR_PAGE, null));
        $this->setUpBackendUser(self::EDITOR);

        self::assertStringContainsString(self::REFUSAL, $this->save(self::FLEX, $translation, ['l10n_parent' => $newParent]));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function vaultStructures(): iterable
    {
        yield 'in the TCA' => ['<T3DataStructure><sheets><sDEF><ROOT><type>array</type><el><apiKey><label>Key</label><config><type>input</type><renderType>vaultSecret</renderType></config></apiKey></el></ROOT></sDEF></sheets></T3DataStructure>'];
        yield 'in a file' => ['FILE:EXT:nr_vault_test/Configuration/FlexForms/VaultField.xml'];
    }

    /**
     * What an unreadable data structure holds is not known.
     */
    #[Test]
    #[DataProvider('pagesOfAParent')]
    public function anUnreadableDataStructureNeedsTheRight(int $page, bool $accepted): void
    {
        $newParent   = $this->record(self::FLEX, $page, null);
        $ownParent   = $this->record(self::FLEX, self::EDITOR_PAGE, null);
        $translation = $this->translationOf(self::FLEX, $ownParent);
        /** @var array<string, array{columns: array<string, array{config: array<string, mixed>}>}> $tca */
        $tca = $GLOBALS['TCA'];
        foreach (['settings', 'settings_extra'] as $column) {
            if ((new Typo3Version())->getMajorVersion() >= 14) {
                $tca[self::FLEX]['columns'][$column]['config']['ds'] = 'FILE:EXT:nr_vault_test/Configuration/FlexForms/Missing.xml';
            } else {
                // There core reads every structure at the start; none is for the title of the record.
                $tca[self::FLEX]['columns'][$column]['config']['ds']              = ['other' => '<T3DataStructure><sheets><sDEF><ROOT><type>array</type><el><note><label>Note</label><config><type>input</type></config></note></el></ROOT></sDEF></sheets></T3DataStructure>'];
                $tca[self::FLEX]['columns'][$column]['config']['ds_pointerField'] = 'title';
            }
        }

        $GLOBALS['TCA'] = $tca;
        /** @phpstan-ignore method.internal */
        $this->get(TcaSchemaFactory::class)->rebuild($tca);
        $this->setUpBackendUser(self::EDITOR);

        $errors = $this->save(self::FLEX, $translation, ['l10n_parent' => $newParent]);

        self::assertSame(!$accepted, str_contains($errors, 'The field "l10n_parent" was not saved, because the vault could not check it.'), $errors);
        self::assertSame($accepted ? $newParent : $ownParent, $this->intOf(self::FLEX, $translation, 'l10n_parent'));
    }

    /**
     * @return iterable<string, array{int, bool}>
     */
    public static function pagesOfAParent(): iterable
    {
        yield 'a parent the editor may edit' => [self::EDITOR_PAGE, true];
        yield 'a parent he may not edit' => [self::FOREIGN_PAGE, false];
    }

    /**
     * A FlexForm column without a vault field is no concern of the vault.
     */
    #[Test]
    public function aFlexFormWithoutVaultFieldsNeedsNoRight(): void
    {
        $plain = '<T3DataStructure><sheets><sDEF><ROOT><type>array</type><el><note><label>Note</label><config><type>input</type></config></note></el></ROOT></sDEF></sheets></T3DataStructure>';
        /** @var array<string, array{columns: array<string, array{config: array<string, mixed>}>}> $tca */
        $tca = $GLOBALS['TCA'];
        foreach (['settings', 'settings_extra'] as $column) {
            $tca[self::FLEX]['columns'][$column]['config']['ds'] = (new Typo3Version())->getMajorVersion() >= 14 ? $plain : ['default' => $plain];
        }

        $GLOBALS['TCA'] = $tca;
        /** @phpstan-ignore method.internal */
        $this->get(TcaSchemaFactory::class)->rebuild($tca);
        $newParent   = $this->record(self::FLEX, self::FOREIGN_PAGE, null);
        $translation = $this->translationOf(self::FLEX, $this->record(self::FLEX, self::EDITOR_PAGE, null));
        $this->setUpBackendUser(self::EDITOR);

        self::assertSame('', $this->save(self::FLEX, $translation, ['l10n_parent' => $newParent]));
        self::assertSame($newParent, $this->intOf(self::FLEX, $translation, 'l10n_parent'));
    }

    /**
     * An import needs the same rights.
     */
    #[Test]
    #[DataProvider('importsOfAnyUser')]
    public function anImportRelinksWithTheRightToTheParent(string $table, int $user, int $page, bool $relinks): void
    {
        $parent      = $this->record($table, self::EDITOR_PAGE, 'own-value');
        $newParent   = $this->record($table, $page, 'foreign-value');
        $translation = $this->translationOf($table, $parent);
        $this->setUpBackendUser($user);

        $errors = $this->save($table, $translation, ['l10n_parent' => $newParent], importing: true);

        self::assertSame($relinks, $errors === '', $errors);
        self::assertSame($relinks ? $newParent : $parent, $this->intOf($table, $translation, 'l10n_parent'));
        self::assertSame($relinks, $this->identifierIn($table, $translation) === $this->identifierIn($table, $newParent));
    }

    /**
     * @return iterable<string, array{string, int, int, bool}>
     */
    public static function importsOfAnyUser(): iterable
    {
        foreach ([self::EXCLUDED, self::FLEX] as $table) {
            yield $table . ', an administrator' => [$table, self::ADMIN, self::FOREIGN_PAGE, true];
            yield $table . ', an editor with the right' => [$table, self::EDITOR, self::EDITOR_PAGE, true];
            yield $table . ', an editor without it' => [$table, self::EDITOR, self::FOREIGN_PAGE, false];
        }
    }

    private function record(string $table, int $page, ?string $secret): int
    {
        $values = ['pid' => $page, 'title' => 'Record'];
        if ($secret !== null) {
            $values += $this->secretValues($table, $secret);
        }

        $dataHandler = GeneralUtility::makeInstance(DataHandler::class);
        $dataHandler->start([$table => ['NEW1' => $values]], []);
        $dataHandler->process_datamap();
        self::assertSame('', $this->errorsOf($dataHandler));
        /** @phpstan-ignore property.internal */
        $uid = $dataHandler->substNEWwithIDs['NEW1'] ?? null;
        self::assertIsNumeric($uid);
        self::assertSame($secret !== null, preg_match('/[0-9a-f]{8}-/', $this->valueOf($table, (int) $uid)) === 1);

        return (int) $uid;
    }

    /**
     * @return array<string, mixed>
     */
    private function secretValues(string $table, string $secret): array
    {
        return $table === self::FLEX
            ? ['settings' => ['data' => ['sDEF' => ['lDEF' => ['apiKey' => ['vDEF' => ['value' => $secret]]]]]]]
            : ['api_token' => $secret];
    }

    /**
     * A new record in language 1.
     *
     * @param array<string, mixed> $values
     */
    private function create(string $table, array $values): DataHandler
    {
        $dataHandler = GeneralUtility::makeInstance(DataHandler::class);
        $dataHandler->start([$table => ['NEW1' => ['pid' => self::EDITOR_PAGE, 'title' => 'New', 'sys_language_uid' => 1] + $values]], []);
        $dataHandler->process_datamap();

        return $dataHandler;
    }

    private function newUidOf(DataHandler $dataHandler): int
    {
        /** @phpstan-ignore property.internal */
        $uid = $dataHandler->substNEWwithIDs['NEW1'] ?? null;
        self::assertIsNumeric($uid);

        return (int) $uid;
    }

    private function createWorkspaces(): void
    {
        foreach ([1, 2] as $uid) {
            $this->insert('sys_workspace', ['uid' => $uid, 'pid' => 0, 'title' => 'Workspace', 'members' => 'be_users_' . self::EDITOR]);
        }
    }

    private function copy(string $table, int $uid, int $page): DataHandler
    {
        $dataHandler = GeneralUtility::makeInstance(DataHandler::class);
        $dataHandler->start([], [$table => [$uid => ['copy' => $page]]]);
        $dataHandler->process_cmdmap();

        return $dataHandler;
    }

    private function copyOf(DataHandler $dataHandler, string $table, int $uid): int
    {
        /** @phpstan-ignore property.internal */
        $copies = $dataHandler->copyMappingArray_merged[$table] ?? [];
        self::assertIsArray($copies);
        $copy = $copies[$uid] ?? null;
        self::assertIsNumeric($copy);

        return (int) $copy;
    }

    /**
     * The editor, limited to the records of language 1.
     */
    private function loginAsTranslator(): void
    {
        $this->getConnectionPool()->getConnectionForTable('be_groups')->update('be_groups', ['allowed_languages' => '1'], ['uid' => self::GROUP]);
        $this->setUpBackendUser(self::EDITOR);
    }

    /**
     * @param callable(): int $create
     */
    private function saveAsAdministrator(callable $create): int
    {
        $editor = $GLOBALS['BE_USER'];
        $this->setUpBackendUser(self::ADMIN);

        try {
            return $create();
        } finally {
            $GLOBALS['BE_USER'] = $editor;
        }
    }

    /**
     * The identifier the vault column holds, '' without one.
     */
    private function identifierIn(string $table, int $uid): string
    {
        return preg_match('/[0-9a-f]{8}-[0-9a-f-]{27}/', $this->valueOf($table, $uid), $match) === 1 ? $match[0] : '';
    }

    /**
     * The row as core writes it when it localises the record.
     */
    private function translationOf(string $table, int $parent, int $page = self::EDITOR_PAGE): int
    {
        $connection = $this->getConnectionPool()->getConnectionForTable($table);
        $connection->insert($table, [
            'pid'                                            => $page,
            'title'                                          => 'Translation',
            'sys_language_uid'                               => 1,
            'l10n_parent'                                    => $parent,
            'l10n_source'                                    => $parent,
            $table === self::FLEX ? 'settings' : 'api_token' => $this->valueOf($table, $parent),
        ] + ($table === self::SYNCHRONISED ? ['l10n_state' => '{"api_token":"parent"}'] : []));

        return (int) $connection->lastInsertId();
    }

    /**
     * @param array<string, mixed> $values
     */
    private function save(string $table, int $uid, array $values, bool $importing = false): string
    {
        $dataHandler = GeneralUtility::makeInstance(DataHandler::class);
        /** @phpstan-ignore property.internal */
        $dataHandler->isImporting = $importing;
        $dataHandler->start([$table => [$uid => $values]], []);
        $dataHandler->process_datamap();

        return $this->errorsOf($dataHandler);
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
     * What the vault column holds.
     */
    private function valueOf(string $table, int $uid): string
    {
        return $this->columnOf($table, $uid, $table === self::FLEX ? 'settings' : 'api_token');
    }

    private function intOf(string $table, int $uid, string $column): int
    {
        return (int) $this->columnOf($table, $uid, $column);
    }

    private function columnOf(string $table, int $uid, string $column): string
    {
        $value = $this->getConnectionPool()->getConnectionForTable($table)->select([$column], $table, ['uid' => $uid])->fetchOne();

        return is_scalar($value) ? (string) $value : '';
    }

    /**
     * @param array<string, int|string> $row
     */
    private function insert(string $table, array $row): void
    {
        $this->getConnectionPool()->getConnectionForTable($table)->insert($table, $row);
    }
}
