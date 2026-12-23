<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Functional\Hook;

use Netresearch\NrVault\Hook\LanguageParentHook;
use Netresearch\NrVault\Tests\Functional\AbstractVaultFunctionalTestCase;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use TYPO3\CMS\Core\DataHandling\DataHandler;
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

    private const REFUSAL = 'you may not edit that record';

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
        $this->insert('be_groups', ['uid' => self::GROUP, 'pid' => 0, 'title' => 'Editors', 'tables_select' => $tables, 'tables_modify' => $tables, 'pagetypes_select' => '254', 'non_exclude_fields' => self::EXCLUDED . ':api_token,' . self::SYNCHRONISED . ':api_token,' . self::FLEX . ':settings']);
        $this->insert('be_users', ['uid' => self::ADMIN, 'pid' => 0, 'username' => 'admin', 'admin' => 1]);
        $this->insert('be_users', ['uid' => self::EDITOR, 'pid' => 0, 'username' => 'editor', 'workspace_perms' => 1, 'usergroup' => (string) self::GROUP, 'db_mountpoints' => self::EDITOR_PAGE . ',' . self::LOCKED_PAGE]);
        $page = ['pid' => 0, 'title' => 'Page', 'doktype' => 254, 'perms_userid' => self::ADMIN, 'perms_user' => 31, 'perms_everybody' => 0];
        $this->insert('pages', ['uid' => self::EDITOR_PAGE, 'perms_groupid' => self::GROUP, 'perms_group' => 31] + $page);
        $this->insert('pages', ['uid' => self::FOREIGN_PAGE, 'perms_groupid' => 0, 'perms_group' => 0] + $page);
        $this->insert('pages', ['uid' => self::LOCKED_PAGE, 'perms_groupid' => self::GROUP, 'perms_group' => 31, 'editlock' => 1] + $page);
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
     * A foreign parent brings nothing when it holds no secret.
     */
    #[Test]
    #[DataProvider('tables')]
    public function aParentWithoutASecretIsAccepted(string $table): void
    {
        $newParent   = $this->record($table, self::FOREIGN_PAGE, null);
        $translation = $this->translationOf($table, $this->record($table, self::EDITOR_PAGE, null));
        $this->setUpBackendUser(self::EDITOR);

        self::assertSame('', $this->save($table, $translation, ['l10n_parent' => $newParent]));
        self::assertSame($newParent, $this->intOf($table, $translation, 'l10n_parent'));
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
            $values += $table === self::FLEX
                ? ['settings' => ['data' => ['sDEF' => ['lDEF' => ['apiKey' => ['vDEF' => ['value' => $secret]]]]]]]
                : ['api_token' => $secret];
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
