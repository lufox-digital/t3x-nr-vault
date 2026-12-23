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

    protected ?int $backendUserUid = null;

    protected function setUp(): void
    {
        parent::setUp();

        $tables = implode(',', ['pages', self::EXCLUDED, self::SYNCHRONISED, self::FLEX]);
        $this->insert('be_groups', ['uid' => self::GROUP, 'pid' => 0, 'title' => 'Editors', 'tables_select' => $tables, 'tables_modify' => $tables, 'pagetypes_select' => '254', 'custom_options' => 'tx_nrvault:secret.create,tx_nrvault:secret.reveal,tx_nrvault:secret.use', 'non_exclude_fields' => self::EXCLUDED . ':api_token,' . self::SYNCHRONISED . ':api_token,' . self::FLEX . ':settings']);
        $this->insert('be_users', ['uid' => self::ADMIN, 'pid' => 0, 'username' => 'admin', 'admin' => 1]);
        $this->insert('be_users', ['uid' => self::EDITOR, 'pid' => 0, 'username' => 'editor', 'workspace_perms' => 1, 'usergroup' => (string) self::GROUP, 'db_mountpoints' => self::EDITOR_PAGE . ',' . self::LOCKED_PAGE]);
        $page = ['pid' => 0, 'title' => 'Page', 'doktype' => 254, 'perms_userid' => self::ADMIN, 'perms_user' => 31, 'perms_everybody' => 0];
        $this->insert('pages', ['uid' => self::EDITOR_PAGE, 'perms_groupid' => self::GROUP, 'perms_group' => 31] + $page);
        $this->insert('pages', ['uid' => self::FOREIGN_PAGE, 'perms_groupid' => 0, 'perms_group' => 0] + $page);
        $this->insert('pages', ['uid' => self::LOCKED_PAGE, 'perms_groupid' => self::GROUP, 'perms_group' => 31, 'editlock' => 1] + $page);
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
        $this->insert('sys_workspace', ['uid' => 1, 'pid' => 0, 'title' => 'Workspace', 'members' => 'be_users_' . self::EDITOR]);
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

    #[Test]
    public function theImportToolMayRelink(): void
    {
        $newParent   = $this->record(self::EXCLUDED, self::FOREIGN_PAGE, 'foreign-value');
        $translation = $this->translationOf(self::EXCLUDED, $this->record(self::EXCLUDED, self::EDITOR_PAGE, 'own-value'));
        $this->setUpBackendUser(self::EDITOR);

        $this->save(self::EXCLUDED, $translation, ['l10n_parent' => $newParent], importing: true);

        self::assertSame($newParent, $this->intOf(self::EXCLUDED, $translation, 'l10n_parent'));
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
