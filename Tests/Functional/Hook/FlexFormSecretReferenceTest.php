<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Functional\Hook;

use Netresearch\NrVault\Hook\FlexFormSecretReferenceHook;
use Netresearch\NrVault\Service\VaultServiceInterface;
use Netresearch\NrVault\Tests\Functional\AbstractVaultFunctionalTestCase;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use TYPO3\CMS\Core\DataHandling\DataHandler;
use TYPO3\CMS\Core\Schema\TcaSchemaFactory;
use TYPO3\CMS\Core\Utility\GeneralUtility;

use function is_scalar;
use function is_string;
use function sprintf;

/**
 * A FlexForm column with vault fields names only secrets of its own record, or
 * of the one it follows as a translation.
 */
#[CoversClass(FlexFormSecretReferenceHook::class)]
final class FlexFormSecretReferenceTest extends AbstractVaultFunctionalTestCase
{
    /** The column is not translatable. */
    private const EXCLUDED = 'tx_nrvaulttest_flex';

    /** Translations can follow, and the kind of the record selects the data structure. */
    private const SYNCHRONISED = 'tx_nrvaulttest_syncedflex';

    private const EDITOR = 4;

    private const GROUP = 31;

    private const REFUSED = 'The field "settings" was not saved';

    private const VALUE = 'the value';

    private const NO_FLEXFORM = 'no xml';

    /** @var list<string> */
    protected array $testExtensionsToLoad = [
        'netresearch/nr-vault',
        __DIR__ . '/../Fixtures/Extensions/nr_vault_test',
    ];

    /** @var list<string> */
    protected array $coreExtensionsToLoad = ['backend', 'frontend', 'scheduler', 'workspaces'];

    protected ?string $backendUserFixture = __DIR__ . '/Fixtures/be_users_create_permission.csv';

    protected bool $verifiesAuditChain = true;

    protected ?int $backendUserUid = null;

    protected function setUp(): void
    {
        parent::setUp();

        $this->getConnectionPool()->getConnectionForTable('be_groups')->update('be_groups', [
            'tables_modify'      => self::EXCLUDED . ',' . self::SYNCHRONISED,
            'non_exclude_fields' => self::EXCLUDED . ':settings,' . self::SYNCHRONISED . ':settings',
        ], ['uid' => self::GROUP]);
        $this->getConnectionPool()->getConnectionForTable('be_users')->update('be_users', ['workspace_perms' => 1], ['uid' => self::EDITOR]);
        $this->getConnectionPool()->getConnectionForTable('sys_workspace')->insert('sys_workspace', ['uid' => 1, 'pid' => 0, 'title' => 'Workspace', 'members' => 'be_users_' . self::EDITOR]);
        $this->getConnectionPool()->getConnectionForTable('pages')->insert('pages', ['uid' => 11, 'pid' => 0, 'title' => 'Page', 'doktype' => 254, 'sys_language_uid' => 1, 'l10n_parent' => 1, 'perms_userid' => 1, 'perms_groupid' => 30, 'perms_user' => 31, 'perms_everybody' => 31]);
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
                flag: us
              - title: German
                enabled: true
                languageId: 1
                base: /de/
                locale: de_DE.UTF-8
                flag: de
            YAML);
        $this->setUpBackendUser(1);
    }

    #[Test]
    #[DataProvider('refusedWrites')]
    public function aSecretOfAnotherRecordIsRefused(string $table, bool $isNew, string $form, int $user, int $workspace = 0): void
    {
        [$foreign, $identifier] = $this->recordWithSecret($table, 0);
        $before                 = $this->allSecrets();
        $this->setUpBackendUser($user);
        $GLOBALS['BE_USER']->setWorkspace($workspace);
        $id = $isNew ? 'NEW1' : (string) $this->save($table, 'NEW1', ['pid' => 1, 'title' => 'Own']);

        $errors = '';
        $this->save($table, $id, ['title' => 'Saved', 'settings' => $this->submitted($form, $identifier, $this->valueOf($table, $foreign))] + ($isNew ? ['pid' => 1] : []), $errors);

        self::assertStringContainsString(self::REFUSED, $errors);
        $this->assertNamesNot($table, 'Saved', $identifier);
        self::assertSame($before, $this->allSecrets(), 'No secret is stored, changed or deleted');
        if ($form !== 'evaluated') {
            self::assertStringNotContainsString($identifier, $this->historyAfter($table, $foreign), 'The history shows no change that was not saved');
        }
    }

    /**
     * @return iterable<string, array{0: string, 1: bool, 2: string, 3: int, 4?: int}>
     */
    public static function refusedWrites(): iterable
    {
        foreach ([self::EXCLUDED, self::SYNCHRONISED] as $table) {
            foreach (['new' => true, 'existing' => false] as $state => $isNew) {
                foreach (['stored', 'element', 'spaces', 'with a new value'] as $form) {
                    yield $table . ', ' . $state . ', ' . $form => [$table, $isNew, $form, self::EDITOR];
                }
            }
        }

        yield 'an administrator' => [self::EXCLUDED, true, 'stored', 1];
        yield 'in two spellings' => [self::EXCLUDED, true, 'two spellings', self::EDITOR];
        yield 'in two spellings, the other order' => [self::EXCLUDED, true, 'two spellings, reversed', self::EDITOR];
        yield 'a value core evaluates' => [self::SYNCHRONISED, false, 'evaluated', self::EDITOR];
        yield 'new, in a workspace' => [self::SYNCHRONISED, true, 'stored', self::EDITOR, 1];
        yield 'existing, in a workspace' => [self::SYNCHRONISED, false, 'stored', self::EDITOR, 1];
    }

    #[Test]
    public function aSecretIsRefusedForEveryKindOfRecord(): void
    {
        [, $identifier] = $this->recordWithSecret(self::SYNCHRONISED, 0);
        $this->setUpBackendUser(self::EDITOR);

        $errors = '';
        $uid    = $this->save(self::SYNCHRONISED, 'NEW1', ['pid' => 1, 'title' => 'Saved', 'kind' => 'plain', 'settings' => $this->flex(['apiKey' => $identifier])], $errors);
        self::assertStringContainsString(self::REFUSED, $errors);

        $this->save(self::SYNCHRONISED, (string) $uid, ['kind' => 'vault']);
        $this->assertNamesNot(self::SYNCHRONISED, 'Saved', $identifier);
    }

    #[Test]
    public function aSecretIsRefusedInAnInlineChild(): void
    {
        [$foreign, $identifier] = $this->recordWithSecret(self::SYNCHRONISED, 0);
        $stored                 = $this->valueOf(self::SYNCHRONISED, $foreign);
        $this->setUpBackendUser(self::EDITOR);

        $errors = $this->process([self::SYNCHRONISED => [
            'NEW1' => ['pid' => 1, 'title' => 'Parent', 'sys_language_uid' => 0, 'children' => 'NEW2'],
            'NEW2' => ['pid' => 1, 'title' => 'Child', 'kind' => 'vault', 'sys_language_uid' => 0, 'settings' => $stored],
        ]]);

        self::assertStringContainsString(self::REFUSED, $errors);
        $this->assertNamesNot(self::SYNCHRONISED, 'Child', $identifier);
    }

    /**
     * The values a paste changes in the copy.
     */
    #[Test]
    public function aSecretIsRefusedInTheChangesOfACopy(): void
    {
        [$foreign, $identifier] = $this->recordWithSecret(self::SYNCHRONISED, 0);
        $stored                 = $this->valueOf(self::SYNCHRONISED, $foreign);
        $this->setUpBackendUser(self::EDITOR);
        $own = $this->save(self::SYNCHRONISED, 'NEW1', ['pid' => 1, 'title' => 'Own']);

        $errors = $this->process([], [self::SYNCHRONISED => [$own => ['copy' => ['action' => 'paste', 'target' => 1, 'update' => ['title' => 'Copy', 'settings' => $stored]]]]]);

        self::assertStringContainsString(self::REFUSED, $errors);
        $this->assertNamesNot(self::SYNCHRONISED, 'Copy', $identifier);
    }

    #[Test]
    public function aCopySharesNoSecretWhateverKindItGets(): void
    {
        [$original, $identifier] = $this->recordWithSecret(self::SYNCHRONISED, 1);
        $this->save(self::SYNCHRONISED, (string) $original, ['kind' => 'plain']);
        $this->save(self::SYNCHRONISED, (string) $original, ['settings' => $this->flex(['note' => 'Kept'])]);
        $this->setUpBackendUser(self::EDITOR);

        self::assertSame('', $this->process([], [self::SYNCHRONISED => [$original => ['copy' => ['action' => 'paste', 'target' => 1, 'update' => ['title' => 'Copy']]]]]));
        self::assertStringContainsString('Kept', $this->settingsOf(self::SYNCHRONISED, 'Copy'));
        $this->assertNamesNot(self::SYNCHRONISED, 'Copy', $identifier);
        self::assertStringContainsString($identifier, $this->valueOf(self::SYNCHRONISED, $original));
    }

    #[Test]
    public function aCopyInAWorkspaceSharesNoSecretOfTheVersion(): void
    {
        $this->allowReading();
        $this->setUpBackendUser(self::EDITOR);
        $original = $this->save(self::SYNCHRONISED, 'NEW1', ['pid' => 1, 'title' => 'Original', 'settings' => $this->flex(['note' => 'Live'])]);
        $GLOBALS['BE_USER']->setWorkspace(1);
        $errors = '';
        $this->save(self::SYNCHRONISED, (string) $original, ['settings' => $this->flex(['apiKey' => self::VALUE])], $errors);
        self::assertSame('', $errors);
        $this->save(self::SYNCHRONISED, (string) $original, ['kind' => 'plain']);
        $identifier = array_key_first($this->allSecrets());
        self::assertIsString($identifier);

        $this->process([], [self::SYNCHRONISED => [$original => ['copy' => ['action' => 'paste', 'target' => 1, 'update' => ['title' => 'Copy']]]]]);

        $this->assertNamesNot(self::SYNCHRONISED, 'Copy', $identifier);
    }

    /**
     * A translation is a record of its own when the editor may not edit the
     * record it follows.
     */
    #[Test]
    #[DataProvider('translations')]
    public function aNewTranslationSharesNoSecretWithoutTheRightToTheParent(string $command, bool $shares, string $languages): void
    {
        $this->allowReading();
        [$original, $identifier] = $this->recordWithSecret(self::SYNCHRONISED, 1);
        $this->save(self::SYNCHRONISED, (string) $original, ['kind' => 'plain']);
        $this->getConnectionPool()->getConnectionForTable('be_groups')->update('be_groups', ['allowed_languages' => $languages], ['uid' => self::GROUP]);
        $this->setUpBackendUser(self::EDITOR);

        $errors = $this->process([], [self::SYNCHRONISED => [$original => [$command => 1]]]);

        $rows = $this->getConnectionPool()->getConnectionForTable(self::SYNCHRONISED)->select(['settings'], self::SYNCHRONISED, ['sys_language_uid' => 1])->fetchFirstColumn();
        self::assertCount(1, $rows, $errors);
        self::assertSame($shares, is_string($rows[0]) && str_contains($rows[0], $identifier));
    }

    /**
     * @return iterable<string, array{string, bool, string}>
     */
    public static function translations(): iterable
    {
        yield 'translated, with the right' => ['localize', true, ''];
        yield 'translated, without it' => ['localize', false, '1'];
        yield 'copied to the language, with the right' => ['copyToLanguage', true, ''];
        yield 'copied to the language, without it' => ['copyToLanguage', false, '1'];
    }

    /**
     * The copy is another translation of the same parent.
     */
    #[Test]
    public function aCopyOfATranslationSharesTheSecretOfTheParent(): void
    {
        /** @var array<string, array{columns: array<string, array{l10n_mode?: string, config: array<string, mixed>}>}> $tca */
        $tca = $GLOBALS['TCA'];
        unset($tca[self::SYNCHRONISED]['columns']['settings']['config']['behaviour']);
        $tca[self::SYNCHRONISED]['columns']['settings']['l10n_mode'] = 'exclude';
        $GLOBALS['TCA']                                              = $tca;
        /** @phpstan-ignore method.internal */
        $this->get(TcaSchemaFactory::class)->rebuild($tca);
        $this->allowReading();
        $this->setUpBackendUser(self::EDITOR);
        [$parent, $identifier] = $this->recordWithSecret(self::SYNCHRONISED, 1);
        $this->process([], [self::SYNCHRONISED => [$parent => ['localize' => 1]]]);
        $translation = $this->getConnectionPool()->getConnectionForTable(self::SYNCHRONISED)->select(['uid'], self::SYNCHRONISED, ['l10n_parent' => $parent])->fetchOne();
        self::assertIsNumeric($translation);

        self::assertSame('', $this->process([], [self::SYNCHRONISED => [(int) $translation => ['copy' => 1]]]));

        $values = $this->getConnectionPool()->getConnectionForTable(self::SYNCHRONISED)->select(['settings'], self::SYNCHRONISED, ['l10n_parent' => $parent])->fetchFirstColumn();
        self::assertCount(2, $values);
        foreach ($values as $value) {
            self::assertIsString($value);
            self::assertStringContainsString($identifier, $value);
        }
    }

    /**
     * What a record holds can be saved again, in every form.
     */
    #[Test]
    #[DataProvider('ownValues')]
    public function aRecordKeepsItsOwnSecret(string $table, string $form, int $workspace): void
    {
        $this->setUpBackendUser(self::EDITOR);
        [$uid, $identifier] = $this->recordWithSecret($table, 1);
        $before             = $this->allSecrets();
        $GLOBALS['BE_USER']->setWorkspace($workspace);

        $errors = '';
        $value  = $form === 'stored' ? str_replace('</T3FlexForms>', "</T3FlexForms>\n", $this->valueOf($table, $uid)) : $this->flex(['apiKey' => ['value' => '', '_vault_identifier' => $identifier, '_vault_checksum' => 'checksum'], 'note' => 'Changed']);
        $this->save($table, (string) $uid, ['title' => 'Saved', 'settings' => $value], $errors);

        self::assertSame('', $errors);
        $saved = $this->settingsOf($table, 'Saved');
        self::assertStringContainsString($identifier, $saved);
        self::assertSame($form !== 'stored', str_contains($saved, 'Changed'));
        self::assertSame($before, $this->allSecrets());
    }

    /**
     * @return iterable<string, array{string, string, int}>
     */
    public static function ownValues(): iterable
    {
        yield 'not translatable, as stored' => [self::EXCLUDED, 'stored', 0];
        yield 'not translatable, by the form' => [self::EXCLUDED, 'form', 0];
        yield 'synchronised, as stored' => [self::SYNCHRONISED, 'stored', 0];
        yield 'synchronised, by the form' => [self::SYNCHRONISED, 'form', 0];
        yield 'in a workspace, as stored' => [self::SYNCHRONISED, 'stored', 1];
        yield 'in a workspace, by the form' => [self::SYNCHRONISED, 'form', 1];
    }

    /**
     * An identifier no secret has is content.
     */
    #[Test]
    public function otherContentOfTheSameFormIsSaved(): void
    {
        $this->setUpBackendUser(self::EDITOR);
        $errors = '';

        $this->save(self::EXCLUDED, 'NEW1', ['pid' => 1, 'title' => 'Saved', 'settings' => $this->flex(['note' => '01900000-0000-7000-8000-000000000000'])], $errors);

        self::assertSame('', $errors);
        self::assertStringContainsString('01900000-0000-7000-8000-000000000000', $this->settingsOf(self::EXCLUDED, 'Saved'));
    }

    /**
     * A shared secret has a name, not the UUID of a vault field.
     */
    #[Test]
    public function anOrdinaryElementMayNameASharedSecret(): void
    {
        $this->get(VaultServiceInterface::class)->store('shared_api_key', self::VALUE);
        $this->setUpBackendUser(self::EDITOR);
        $errors = '';

        $this->save(self::EXCLUDED, 'NEW1', ['pid' => 1, 'title' => 'Saved', 'settings' => $this->flex(['apiKey' => 'own value', 'note' => 'shared_api_key'])], $errors);

        self::assertSame('', $errors);
        self::assertStringContainsString('shared_api_key', $this->settingsOf(self::EXCLUDED, 'Saved'));
    }

    #[Test]
    public function aConfiguredDefaultIsKept(): void
    {
        [$foreign, $identifier] = $this->recordWithSecret(self::EXCLUDED, 0);
        $this->setUpBackendUser(self::EDITOR);
        $dataHandler = GeneralUtility::makeInstance(DataHandler::class);
        /** @phpstan-ignore property.internal */
        $dataHandler->defaultValues = [self::EXCLUDED => ['settings' => $this->valueOf(self::EXCLUDED, $foreign)]];
        $dataHandler->start([self::EXCLUDED => ['NEW1' => ['pid' => 1, 'title' => 'Saved', 'sys_language_uid' => 0]]], []);
        $dataHandler->process_datamap();

        self::assertSame('', $this->errorsOf($dataHandler));
        self::assertStringContainsString($identifier, $this->settingsOf(self::EXCLUDED, 'Saved'));
    }

    /**
     * The live record got its secret after the version was created.
     */
    #[Test]
    public function aVersionMayNameTheSecretOfItsLiveRecord(): void
    {
        $this->setUpBackendUser(self::EDITOR);
        $uid = $this->save(self::SYNCHRONISED, 'NEW1', ['pid' => 1, 'title' => 'Live', 'settings' => $this->flex(['note' => 'Live'])]);
        $GLOBALS['BE_USER']->setWorkspace(1);
        $this->save(self::SYNCHRONISED, (string) $uid, ['title' => 'Version']);
        $GLOBALS['BE_USER']->setWorkspace(0);
        $this->save(self::SYNCHRONISED, (string) $uid, ['settings' => $this->flex(['apiKey' => self::VALUE])]);
        $GLOBALS['BE_USER']->setWorkspace(1);

        $errors = '';
        $this->save(self::SYNCHRONISED, (string) $uid, ['settings' => $this->valueOf(self::SYNCHRONISED, $uid)], $errors);

        self::assertSame('', $errors);
        self::assertStringContainsString((string) array_key_first($this->allSecrets()), $this->settingsOf(self::SYNCHRONISED, 'Version'));
    }

    /**
     * The value is no FlexForm, or a new record names no type.
     */
    #[Test]
    public function otherTablesAreSavedAsBefore(): void
    {
        [, $identifier] = $this->recordWithSecret(self::EXCLUDED, 0);

        foreach ([$this->flex(['note' => $identifier]), self::NO_FLEXFORM] as $number => $value) {
            $errors = $this->process(['tt_content' => ['NEW1' => ['pid' => 1, 'sys_language_uid' => 0, 'CType' => 'text', 'header' => 'Saved' . $number, 'pi_flexform' => $value]]]);
            self::assertStringNotContainsString('was not saved', $errors);
        }

        self::assertSame(2, $this->getConnectionPool()->getConnectionForTable('tt_content')->count('uid', 'tt_content', ['pid' => 1]));
        self::assertSame(self::NO_FLEXFORM, $this->getConnectionPool()->getConnectionForTable('tt_content')->select(['pi_flexform'], 'tt_content', ['header' => 'Saved1'])->fetchOne());
    }

    #[Test]
    public function aValueThatIsNoFlexFormIsRefused(): void
    {
        $this->setUpBackendUser(self::EDITOR);
        $errors = '';
        $this->save(self::SYNCHRONISED, 'NEW1', ['pid' => 1, 'title' => 'Saved', 'settings' => self::NO_FLEXFORM], $errors);

        self::assertStringContainsString('no valid FlexForm', $errors);
        self::assertSame('', $this->settingsOf(self::SYNCHRONISED, 'Saved'));
    }

    #[Test]
    public function anAdministratorImportsRecordsThatNameSecrets(): void
    {
        [$foreign, $identifier] = $this->recordWithSecret(self::EXCLUDED, 0);
        $dataHandler            = GeneralUtility::makeInstance(DataHandler::class);
        /** @phpstan-ignore property.internal */
        $dataHandler->isImporting = true;
        $dataHandler->start([self::EXCLUDED => ['NEW1' => ['pid' => 1, 'title' => 'Imported', 'settings' => $this->valueOf(self::EXCLUDED, $foreign)]]], []);
        $dataHandler->process_datamap();

        self::assertStringContainsString($identifier, $this->settingsOf(self::EXCLUDED, 'Imported'));
    }

    #[Test]
    #[DataProvider('parents')]
    public function aTranslationThatStartsToFollowNeedsTheRightToTheParent(int $pageOfTheParent, bool $shares): void
    {
        [$parent, $identifier] = $this->recordWithSecret(self::SYNCHRONISED, $pageOfTheParent);
        $connection            = $this->getConnectionPool()->getConnectionForTable(self::SYNCHRONISED);
        $connection->insert(self::SYNCHRONISED, ['pid' => 1, 'title' => 'Translation', 'sys_language_uid' => 1, 'l10n_parent' => $parent, 'l10n_state' => '{"settings":"custom"}']);
        $translation = $connection->lastInsertId();
        $this->setUpBackendUser(self::EDITOR);

        $errors = '';
        $this->save(self::SYNCHRONISED, $translation, ['title' => 'Saved', 'l10n_state' => ['settings' => 'parent']], $errors);

        self::assertSame($shares, $errors === '', $errors);
        self::assertSame($shares, str_contains($this->settingsOf(self::SYNCHRONISED, 'Saved'), $identifier));
    }

    /**
     * @return iterable<string, array{int, bool}>
     */
    public static function parents(): iterable
    {
        yield 'one the editor may edit' => [1, true];
        yield 'one the editor may not edit' => [0, false];
    }

    /**
     * Core copies the column to the translation in every save of the parent.
     */
    #[Test]
    #[DataProvider('tables')]
    public function aTranslationSharesTheSecretOfItsParent(string $table): void
    {
        // Core gives a new synchronised translation a copy of the secret first.
        $this->getConnectionPool()->getConnectionForTable('be_groups')->update('be_groups', ['custom_options' => 'tx_nrvault:secret.create,tx_nrvault:secret.reveal,tx_nrvault:secret.use'], ['uid' => self::GROUP]);
        $this->setUpBackendUser(self::EDITOR);
        [$parent, $identifier] = $this->recordWithSecret($table, 1);

        self::assertSame('', $this->process([], [$table => [$parent => ['localize' => 1]]]));
        $translation = $this->getConnectionPool()->getConnectionForTable($table)->select(['uid'], $table, ['l10n_parent' => $parent])->fetchOne();
        self::assertIsNumeric($translation);

        $errors = '';
        $this->save($table, (string) $parent, ['title' => 'Changed'], $errors);
        self::assertSame('', $errors);
        self::assertStringContainsString($identifier, $this->valueOf($table, (int) $translation));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function tables(): iterable
    {
        yield 'not translatable' => [self::EXCLUDED];
        yield 'synchronised' => [self::SYNCHRONISED];
    }

    private function allowReading(): void
    {
        $this->getConnectionPool()->getConnectionForTable('be_groups')->update('be_groups', ['custom_options' => 'tx_nrvault:secret.create,tx_nrvault:secret.reveal,tx_nrvault:secret.use'], ['uid' => self::GROUP]);
    }

    /**
     * @return array<string, mixed>|string
     */
    private function submitted(string $form, string $identifier, string $stored): array|string
    {
        return match ($form) {
            'stored'                  => $stored,
            'element'                 => $this->flex(['note' => $identifier]),
            'evaluated'               => $this->flex(['compact' => substr($identifier, 0, 20) . ' ' . substr($identifier, 20)]),
            'two spellings'           => $this->flex(['note' => $identifier, 'reference' => strtoupper($identifier)]),
            'two spellings, reversed' => $this->flex(['note' => strtoupper($identifier), 'reference' => $identifier]),
            'spaces'                  => $this->flex(['note' => ' ' . $identifier . ' ']),
            default                   => $this->flex(['apiKey' => 'a new value', 'note' => $identifier]),
        };
    }

    /**
     * @param array<string, mixed> $elements
     *
     * @return array<string, mixed>
     */
    private function flex(array $elements): array
    {
        return ['data' => ['sDEF' => ['lDEF' => array_map(static fn (mixed $value): array => ['vDEF' => $value], $elements)]]];
    }

    /**
     * @return array{int, string} the uid and the identifier of the secret
     */
    private function recordWithSecret(string $table, int $page): array
    {
        $errors = '';
        $uid    = $this->save($table, 'NEW1', ['pid' => $page, 'title' => 'With a secret', 'settings' => $this->flex(['apiKey' => self::VALUE])], $errors);
        self::assertSame('', $errors);
        self::assertSame(1, preg_match('/[0-9a-f]{8}-[0-9a-f-]{27}/', $this->valueOf($table, $uid), $match));

        return [$uid, $match[0]];
    }

    /**
     * @param array<string, mixed> $values
     */
    private function save(string $table, string $id, array $values, string &$errors = ''): int
    {
        $dataHandler = GeneralUtility::makeInstance(DataHandler::class);
        // TYPO3 13.4 asks for the language of a new record and, to find its
        // data structure, for the kind.
        $new = ['sys_language_uid' => 0] + ($table === self::SYNCHRONISED ? ['kind' => 'vault'] : []);
        $dataHandler->start([$table => [$id => $values + ($id === 'NEW1' ? $new : [])]], []);
        $dataHandler->process_datamap();
        $errors = $this->errorsOf($dataHandler);
        /** @phpstan-ignore property.internal */
        $uid = $dataHandler->substNEWwithIDs[$id] ?? $id;

        return is_numeric($uid) ? (int) $uid : 0;
    }

    /**
     * @param array<string, mixed> $dataMap
     * @param array<string, mixed> $commandMap
     */
    private function process(array $dataMap, array $commandMap = []): string
    {
        $dataHandler = GeneralUtility::makeInstance(DataHandler::class);
        $dataHandler->start($dataMap, $commandMap);
        $dataHandler->process_datamap();
        $dataHandler->process_cmdmap();

        return $this->errorsOf($dataHandler);
    }

    private function errorsOf(DataHandler $dataHandler): string
    {
        /** @phpstan-ignore property.internal */
        return implode("\n", array_map(strval(...), array_filter($dataHandler->errorLog, is_scalar(...))));
    }

    private function valueOf(string $table, int $uid): string
    {
        $value = $this->getConnectionPool()->getConnectionForTable($table)->select(['settings'], $table, ['uid' => $uid])->fetchOne();

        return is_string($value) ? $value : '';
    }

    /**
     * Of the one record that has the title.
     */
    private function settingsOf(string $table, string $title): string
    {
        $rows = $this->getConnectionPool()->getConnectionForTable($table)->select(['settings'], $table, ['title' => $title])->fetchAllAssociative();
        self::assertCount(1, $rows, sprintf('The other values of "%s" are saved', $title));

        return is_string($rows[0]['settings']) ? $rows[0]['settings'] : '';
    }

    /**
     * What the history of all other records of the table shows.
     */
    private function historyAfter(string $table, int $except): string
    {
        $history = '';
        foreach ($this->getConnectionPool()->getConnectionForTable('sys_history')->select(['recuid', 'history_data'], 'sys_history', ['tablename' => $table])->fetchAllAssociative() as $entry) {
            $history .= is_numeric($entry['recuid']) && (int) $entry['recuid'] !== $except && is_string($entry['history_data']) ? $entry['history_data'] : '';
        }

        return $history;
    }

    private function assertNamesNot(string $table, string $title, string $identifier): void
    {
        self::assertStringNotContainsString($identifier, $this->settingsOf($table, $title));
    }

    /**
     * @return array<string, string|null>
     */
    private function allSecrets(): array
    {
        $user = $GLOBALS['BE_USER'];
        $this->setUpBackendUser(1);
        $values = [];
        foreach ($this->getConnectionPool()->getConnectionForTable('tx_nrvault_secret')->select(['identifier'], 'tx_nrvault_secret', ['deleted' => 0])->fetchFirstColumn() as $identifier) {
            self::assertIsString($identifier);
            $values[$identifier] = $this->get(VaultServiceInterface::class)->retrieve($identifier);
        }

        $GLOBALS['BE_USER'] = $user;
        ksort($values);

        return $values;
    }
}
