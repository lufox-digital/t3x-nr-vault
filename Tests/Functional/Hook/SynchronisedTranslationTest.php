<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Functional\Hook;

use Netresearch\NrVault\Hook\DataHandlerHook;
use Netresearch\NrVault\Service\VaultServiceInterface;
use Netresearch\NrVault\Tests\Functional\AbstractVaultFunctionalTestCase;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use TYPO3\CMS\Core\Cache\CacheManager;
use TYPO3\CMS\Core\DataHandling\DataHandler;
use TYPO3\CMS\Core\Utility\GeneralUtility;

use function is_scalar;
use function is_string;

/**
 * Core copies the stored value of a parent into its translations: the
 * identifier of a secret, which is not a secret somebody typed (#705).
 */
#[CoversClass(DataHandlerHook::class)]
final class SynchronisedTranslationTest extends AbstractVaultFunctionalTestCase
{
    /** `allowLanguageSynchronization`, with workspaces. */
    private const SYNCHRONISED = 'tx_nrvaulttest_synced';

    /** The same without workspaces. */
    private const PLAIN = 'tx_nrvaulttest_syncedplain';

    /** `l10n_mode = exclude`. */
    private const EXCLUDED = 'tx_nrvaulttest_versionedl10n';

    /** @var list<string> */
    protected array $testExtensionsToLoad = [
        'netresearch/nr-vault',
        __DIR__ . '/../Fixtures/Extensions/nr_vault_test',
    ];

    /** @var list<string> */
    protected array $coreExtensionsToLoad = ['backend', 'frontend', 'scheduler', 'workspaces'];

    protected ?string $backendUserFixture = __DIR__ . '/Fixtures/be_users_create_permission.csv';

    protected bool $verifiesAuditChain = true;

    /**
     * The list module hides a record this way, for example.
     */
    #[Test]
    #[DataProvider('synchronisedTables')]
    public function aSaveOfTheParentWithoutTheVaultFieldKeepsTheSecretOfItsTranslation(string $table): void
    {
        [$parent, $identifier] = $this->parentWithSecret($table);
        $translation           = $this->translationOf($table, $parent, $identifier);

        $this->save($table, $parent, ['title' => 'Changed']);

        self::assertSame($identifier, $this->valueOf($table, $translation));
        self::assertSame(['the value'], $this->allValues());
    }

    /**
     * @param string $pointer %s stands for the table, %d for the uid
     */
    #[Test]
    #[DataProvider('newTranslations')]
    public function aNewTranslationSharesTheSecretOfItsParent(string $table, string $pointer): void
    {
        [$parent, $identifier] = $this->parentWithSecret($table);

        $translation = $this->save($table, 'NEW1', ['pid' => 0, 'title' => 'New', 'sys_language_uid' => 1, 'l10n_parent' => sprintf($pointer, $parent)]);

        self::assertSame($identifier, $this->valueOf($table, $translation));
        self::assertSame(['the value'], $this->allValues());
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function newTranslations(): iterable
    {
        foreach ([...self::synchronisedTables(), 'not translatable' => [self::EXCLUDED]] as $name => [$table]) {
            yield $name . ', a uid' => [$table, '%d'];
            yield $name . ', a table and a uid' => [$table, $table . '_%d'];
        }
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function synchronisedTables(): iterable
    {
        yield 'synchronised' => [self::SYNCHRONISED];
        yield 'synchronised, without workspaces' => [self::PLAIN];
    }

    /**
     * The secret of its own has no use any more.
     *
     * @param string $state "parent" or "source"
     */
    #[Test]
    #[DataProvider('followedRecords')]
    public function aTranslationThatFollowsAgainSharesTheSecret(string $state): void
    {
        [$parent, $parentIdentifier] = $this->parentWithSecret(self::SYNCHRONISED);
        $source                      = $this->translationOf(self::SYNCHRONISED, $parent, '', '{"api_token":"custom"}');
        $this->save(self::SYNCHRONISED, $source, ['api_token' => 'value of the source']);
        $sourceIdentifier = $this->valueOf(self::SYNCHRONISED, $source);
        $translation      = $this->translationOf(self::SYNCHRONISED, $parent, '', '{"api_token":"custom"}', $source);
        $this->save(self::SYNCHRONISED, $translation, ['api_token' => 'own value']);
        $own = $this->valueOf(self::SYNCHRONISED, $translation);

        $this->save(self::SYNCHRONISED, $translation, ['l10n_state' => ['api_token' => $state]]);

        self::assertSame($state === 'parent' ? $parentIdentifier : $sourceIdentifier, $this->valueOf(self::SYNCHRONISED, $translation));
        self::assertFalse($this->get(VaultServiceInterface::class)->exists($own), 'The secret nobody holds any more is deleted');
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function followedRecords(): iterable
    {
        yield 'the parent' => ['parent'];
        yield 'the source' => ['source'];
    }

    /**
     * The translation stops to follow and gets a value of its own. The parent
     * keeps its secret and its value.
     *
     * @param array<string, string> $submitted what the form submits beside the identifier
     */
    #[Test]
    #[DataProvider('ownValues')]
    public function aTranslationThatFollowsNoLongerLeavesTheSecretOfItsParentAlone(array $submitted, ?string $expected): void
    {
        [$parent, $identifier] = $this->parentWithSecret(self::SYNCHRONISED);
        $translation           = $this->translationOf(self::SYNCHRONISED, $parent, $identifier);

        $this->save(self::SYNCHRONISED, $translation, ['l10n_state' => ['api_token' => 'custom'], 'api_token' => $submitted + ['_vault_identifier' => $identifier]]);

        self::assertSame($identifier, $this->valueOf(self::SYNCHRONISED, $parent));
        self::assertSame('the value', $this->get(VaultServiceInterface::class)->retrieve($identifier));
        $own = $this->valueOf(self::SYNCHRONISED, $translation);
        self::assertNotSame($identifier, $own);
        self::assertSame($expected, $own === '' ? null : $this->get(VaultServiceInterface::class)->retrieve($own));

        // From now on the two are independent of each other.
        if ($own !== '') {
            $this->save(self::SYNCHRONISED, $translation, ['api_token' => ['value' => 'next', '_vault_identifier' => $own, '_vault_checksum' => 'checksum']]);
            self::assertSame($own, $this->valueOf(self::SYNCHRONISED, $translation));
            self::assertSame('next', $this->get(VaultServiceInterface::class)->retrieve($own));
        }

        self::assertSame('the value', $this->get(VaultServiceInterface::class)->retrieve($identifier));
    }

    /**
     * @return iterable<string, array{array<string, string>, string|null}>
     */
    public static function ownValues(): iterable
    {
        yield 'a new value' => [['value' => 'own', '_vault_checksum' => 'checksum'], 'own'];
        yield 'a clear and a new value' => [['value' => 'own', '_vault_checksum' => ''], 'own'];
        yield 'a clear' => [['value' => '', '_vault_checksum' => ''], null];
    }

    /**
     * Publishing would change the secret of the live translation, which is the
     * one of its parent.
     */
    #[Test]
    public function aValueOfItsOwnIsRefusedInAWorkspace(): void
    {
        $this->getConnectionPool()->getConnectionForTable('sys_workspace')->insert('sys_workspace', ['uid' => 1, 'pid' => 0, 'title' => 'Workspace']);
        [$parent, $identifier] = $this->parentWithSecret(self::SYNCHRONISED);
        $translation           = $this->translationOf(self::SYNCHRONISED, $parent, $identifier);
        $GLOBALS['BE_USER']->setWorkspace(1);

        $this->save(self::SYNCHRONISED, $translation, ['l10n_state' => ['api_token' => 'custom'], 'api_token' => ['value' => 'own', '_vault_identifier' => $identifier, '_vault_checksum' => 'checksum']], 'in the live workspace only');

        self::assertSame(['the value'], $this->allValues());
    }

    /**
     * Without the right to edit the parent, or to write the field, nothing is
     * shared, and the identifier does not become a value.
     *
     * @param array<string, mixed> $values
     */
    #[Test]
    #[DataProvider('waysToFollow')]
    public function nothingIsSharedWithoutTheRight(bool $mayEditParent, string $userTsConfig, string $own, array $values, bool $withParent = false): void
    {
        $this->allowEditor();
        [$parent, $identifier] = $this->parentWithSecret(self::SYNCHRONISED, $mayEditParent ? 1 : 0);
        $translation           = $this->translationOf(self::SYNCHRONISED, $parent, '', '{"api_token":"custom"}');
        if ($own !== '') {
            $this->save(self::SYNCHRONISED, $translation, ['api_token' => $own]);
        }

        $this->getConnectionPool()->getConnectionForTable(self::SYNCHRONISED)->update(self::SYNCHRONISED, ['pid' => 1, 'l10n_state' => $withParent ? '{"api_token":"parent"}' : '{"api_token":"custom"}'], ['uid' => $translation]);
        $held   = $this->valueOf(self::SYNCHRONISED, $translation);
        $before = $this->allValues();
        $this->getConnectionPool()->getConnectionForTable('be_users')->update('be_users', ['TSconfig' => $userTsConfig, 'workspace_perms' => 1], ['uid' => 4]);
        $this->setUpBackendUser(4);
        // The page TSconfig in it is the one of the administrator.
        $this->get(CacheManager::class)->getCache('runtime')->flush();

        $dataHandler = GeneralUtility::makeInstance(DataHandler::class);
        foreach ([$values, ['title' => 'Again']] as $number => $save) {
            $dataHandler->start([self::SYNCHRONISED => ($withParent ? [$parent => ['title' => 'Parent']] : []) + [$translation => $save]], []);
            $dataHandler->process_datamap();
            self::assertSame($held, $this->valueOf(self::SYNCHRONISED, $translation), 'The field keeps what it holds');
            if ($number === 0) {
                /** @phpstan-ignore property.internal */
                self::assertStringContainsString('Vault field "api_token" was left out', implode("\n", array_filter($dataHandler->errorLog, is_string(...))));
            }
        }

        $this->setUpBackendUser(1);
        self::assertSame($before, $this->allValues(), 'No secret is stored');
        self::assertNotSame($identifier, $held);
    }

    /**
     * @return iterable<string, array{0: bool, 1: string, 2: string, 3: array<string, mixed>, 4?: bool}>
     */
    public static function waysToFollow(): iterable
    {
        $follow   = ['l10n_state' => ['api_token' => 'parent']];
        $readOnly = 'page.vault.permissions.' . self::SYNCHRONISED . '.api_token.readOnly = 1';

        foreach (['an empty field' => '', 'a value of its own' => 'own value'] as $name => $own) {
            yield $name . ', a parent he may not edit' => [false, '', $own, $follow];
            yield $name . ', a parent he may not edit in the same data map' => [false, '', $own, ['title' => 'Changed'], true];
            yield $name . ', a field he may not write' => [true, $readOnly, $own, $follow];
            yield $name . ', the parent he may edit is saved, a field he may not write' => [true, $readOnly, $own, ['title' => 'Changed'], true];
        }
    }

    /**
     * A value of its own stays one when the parent is saved with it.
     */
    #[Test]
    public function aValueOfItsOwnBesideASaveOfTheParentLeavesTheSharedSecretAlone(): void
    {
        [$parent, $identifier] = $this->parentWithSecret(self::SYNCHRONISED);
        $translation           = $this->translationOf(self::SYNCHRONISED, $parent, $identifier);

        $dataHandler = GeneralUtility::makeInstance(DataHandler::class);
        $dataHandler->start([self::SYNCHRONISED => [
            $parent      => ['title' => 'Changed'],
            $translation => ['l10n_state' => ['api_token' => 'custom'], 'api_token' => ['value' => 'own', '_vault_identifier' => $identifier, '_vault_checksum' => 'checksum']],
        ]], []);
        $dataHandler->process_datamap();

        self::assertSame('the value', $this->get(VaultServiceInterface::class)->retrieve($identifier));
        self::assertSame('own', $this->get(VaultServiceInterface::class)->retrieve($this->valueOf(self::SYNCHRONISED, $translation)));
    }

    /**
     * The parent is cleared in the same save, and its secret is deleted.
     */
    #[Test]
    public function aValueOfItsOwnBesideAClearOfTheParentIsStored(): void
    {
        [$parent, $identifier] = $this->parentWithSecret(self::SYNCHRONISED);
        $translation           = $this->translationOf(self::SYNCHRONISED, $parent, $identifier);

        $dataHandler = GeneralUtility::makeInstance(DataHandler::class);
        $dataHandler->start([self::SYNCHRONISED => [
            $parent      => ['api_token' => ['value' => '', '_vault_identifier' => $identifier, '_vault_checksum' => '']],
            $translation => ['l10n_state' => ['api_token' => 'custom'], 'api_token' => ['value' => 'own', '_vault_identifier' => $identifier, '_vault_checksum' => 'checksum']],
        ]], []);
        $dataHandler->process_datamap();

        /** @phpstan-ignore property.internal */
        self::assertSame([], $dataHandler->errorLog);
        self::assertSame('', $this->valueOf(self::SYNCHRONISED, $parent));
        self::assertFalse($this->get(VaultServiceInterface::class)->exists($identifier));
        self::assertSame('own', $this->get(VaultServiceInterface::class)->retrieve($this->valueOf(self::SYNCHRONISED, $translation)));
    }

    /**
     * The editor submits the parent's field too. Core refuses his save of the
     * parent, so its value does not reach the translation either.
     */
    #[Test]
    public function aValueForAParentTheEditorMayNotEditReachesNoTranslation(): void
    {
        $this->allowEditor();
        [$parent, $identifier] = $this->parentWithSecret(self::SYNCHRONISED);
        $translation           = $this->translationOf(self::SYNCHRONISED, $parent, '', '{"api_token":"custom"}');
        $this->save(self::SYNCHRONISED, $translation, ['api_token' => 'own value']);
        $this->getConnectionPool()->getConnectionForTable(self::SYNCHRONISED)->update(self::SYNCHRONISED, ['pid' => 1, 'l10n_state' => '{"api_token":"parent"}'], ['uid' => $translation]);
        $held   = $this->valueOf(self::SYNCHRONISED, $translation);
        $before = $this->allValues();
        $this->setUpBackendUser(4);

        $dataHandler = GeneralUtility::makeInstance(DataHandler::class);
        $dataHandler->start([self::SYNCHRONISED => [
            $parent      => ['api_token' => ['value' => 'changed', '_vault_identifier' => $identifier, '_vault_checksum' => 'checksum']],
            $translation => ['title' => 'Changed'],
        ]], []);
        $dataHandler->process_datamap();

        self::assertSame($held, $this->valueOf(self::SYNCHRONISED, $translation));
        $this->setUpBackendUser(1);
        self::assertSame($before, $this->allValues());
    }

    /**
     * A new value of the parent in a workspace reaches both when both versions
     * are published.
     */
    #[Test]
    public function aNewValueOfTheParentIsPublishedForBoth(): void
    {
        $this->getConnectionPool()->getConnectionForTable('sys_workspace')->insert('sys_workspace', ['uid' => 1, 'pid' => 0, 'title' => 'Workspace']);
        [$parent, $identifier] = $this->parentWithSecret(self::SYNCHRONISED);
        $translation           = $this->translationOf(self::SYNCHRONISED, $parent, $identifier);
        $GLOBALS['BE_USER']->setWorkspace(1);
        $this->save(self::SYNCHRONISED, $parent, ['api_token' => ['value' => 'changed', '_vault_identifier' => $identifier, '_vault_checksum' => 'checksum']]);
        self::assertSame('the value', $this->get(VaultServiceInterface::class)->retrieve($identifier));

        $commands = [];
        foreach ([$parent, $translation] as $uid) {
            $version = $this->getConnectionPool()->getConnectionForTable(self::SYNCHRONISED)->select(['uid'], self::SYNCHRONISED, ['t3ver_oid' => $uid, 't3ver_wsid' => 1])->fetchOne();
            self::assertIsNumeric($version);
            $commands[self::SYNCHRONISED][$uid] = ['version' => ['action' => 'publish', 'swapWith' => (int) $version]];
        }

        $GLOBALS['BE_USER']->setWorkspace(0);
        $dataHandler = GeneralUtility::makeInstance(DataHandler::class);
        $dataHandler->start([], $commands);
        $dataHandler->process_cmdmap();

        self::assertSame('changed', $this->get(VaultServiceInterface::class)->retrieve($this->valueOf(self::SYNCHRONISED, $parent)));
        self::assertSame('changed', $this->get(VaultServiceInterface::class)->retrieve($this->valueOf(self::SYNCHRONISED, $translation)));
    }

    /**
     * A translation that shares the secret already is saved as before.
     */
    #[Test]
    public function aTranslationThatSharesTheSecretAlreadyNeedsNoRight(): void
    {
        $this->allowEditor();
        [$parent, $identifier] = $this->parentWithSecret(self::SYNCHRONISED);
        $translation           = $this->translationOf(self::SYNCHRONISED, $parent, $identifier, '');
        $this->getConnectionPool()->getConnectionForTable(self::SYNCHRONISED)->update(self::SYNCHRONISED, ['pid' => 1], ['uid' => $translation]);
        $this->setUpBackendUser(4);

        $this->save(self::SYNCHRONISED, $translation, ['title' => 'Changed']);

        self::assertSame($identifier, $this->valueOf(self::SYNCHRONISED, $translation));
    }

    /**
     * An editor with both rights shares it.
     */
    #[Test]
    public function anEditorWithBothRightsSharesTheSecret(): void
    {
        $this->allowEditor();
        [$parent, $identifier] = $this->parentWithSecret(self::SYNCHRONISED, 1);
        $translation           = $this->translationOf(self::SYNCHRONISED, $parent, '', '{"api_token":"custom"}');
        $this->getConnectionPool()->getConnectionForTable(self::SYNCHRONISED)->update(self::SYNCHRONISED, ['pid' => 1], ['uid' => $translation]);
        $this->setUpBackendUser(4);

        $this->save(self::SYNCHRONISED, $translation, ['l10n_state' => ['api_token' => 'parent']]);

        self::assertSame($identifier, $this->valueOf(self::SYNCHRONISED, $translation));
    }

    /**
     * A value of its own is a new secret, so it needs the right to create one.
     * Without it the translation goes on sharing.
     */
    #[Test]
    public function aValueOfItsOwnNeedsTheRightToCreateASecret(): void
    {
        $this->allowEditor('');
        [$parent, $identifier] = $this->parentWithSecret(self::SYNCHRONISED, 1);
        $translation           = $this->translationOf(self::SYNCHRONISED, $parent, $identifier);
        $this->getConnectionPool()->getConnectionForTable(self::SYNCHRONISED)->update(self::SYNCHRONISED, ['pid' => 1], ['uid' => $translation]);
        $this->setUpBackendUser(4);

        $this->save(self::SYNCHRONISED, $translation, ['l10n_state' => ['api_token' => 'custom'], 'api_token' => ['value' => 'own', '_vault_identifier' => $identifier, '_vault_checksum' => 'checksum']], 'Vault error for field "api_token"');

        self::assertSame($identifier, $this->valueOf(self::SYNCHRONISED, $translation));
        $this->setUpBackendUser(1);
        self::assertSame(['the value'], $this->allValues());
    }

    /**
     * A value typed into the parent reaches the translation in the same save.
     */
    #[Test]
    #[DataProvider('synchronisedTables')]
    public function aNewValueOfTheParentReachesItsTranslation(string $table): void
    {
        [$parent, $identifier] = $this->parentWithSecret($table);
        $translation           = $this->translationOf($table, $parent, $identifier);

        $this->save($table, $parent, ['api_token' => ['value' => 'changed', '_vault_identifier' => $identifier, '_vault_checksum' => 'checksum']]);

        self::assertSame($identifier, $this->valueOf($table, $translation), 'The two still share one secret');
        self::assertSame(['changed'], $this->allValues());
    }

    /**
     * In a workspace the translation shares what the version of its parent
     * holds; the live records stay as they are.
     */
    #[Test]
    public function aVersionSharesTheSecretOfTheVersionOfItsParent(): void
    {
        $this->getConnectionPool()->getConnectionForTable('sys_workspace')->insert('sys_workspace', ['uid' => 1, 'pid' => 0, 'title' => 'Workspace']);
        [$parent, $identifier] = $this->parentWithSecret(self::SYNCHRONISED);
        $translation           = $this->translationOf(self::SYNCHRONISED, $parent, $identifier);
        $GLOBALS['BE_USER']->setWorkspace(1);

        $this->save(self::SYNCHRONISED, $parent, ['title' => 'Changed']);
        $this->save(self::SYNCHRONISED, $translation, ['title' => 'Changed too']);

        $connection = $this->getConnectionPool()->getConnectionForTable(self::SYNCHRONISED);
        foreach ([$parent, $translation] as $live) {
            self::assertSame($identifier, $this->valueOf(self::SYNCHRONISED, $live));
            self::assertSame($identifier, $connection->select(['api_token'], self::SYNCHRONISED, ['t3ver_oid' => $live, 't3ver_wsid' => 1])->fetchOne());
        }

        self::assertSame(['the value'], $this->allValues());
    }

    /**
     * User 4 may change the synchronised table on page 1, not at the root.
     */
    private function allowEditor(string $permissions = 'tx_nrvault:secret.create'): void
    {
        $this->getConnectionPool()->getConnectionForTable('be_groups')->update('be_groups', ['tables_modify' => self::SYNCHRONISED, 'non_exclude_fields' => self::SYNCHRONISED . ':api_token', 'custom_options' => $permissions], ['uid' => 31]);
        $this->getConnectionPool()->getConnectionForTable('be_users')->update('be_users', ['workspace_perms' => 1], ['uid' => 4]);
    }

    /**
     * @return array{int, string} uid and stored identifier
     */
    private function parentWithSecret(string $table, int $page = 0): array
    {
        $uid        = $this->save($table, 'NEW1', ['pid' => $page, 'title' => 'Parent', 'api_token' => 'the value']);
        $identifier = $this->valueOf($table, $uid);
        self::assertSame('the value', $this->get(VaultServiceInterface::class)->retrieve($identifier));

        return [$uid, $identifier];
    }

    private function translationOf(string $table, int $parent, string $identifier, string $state = '{"api_token":"parent"}', int $source = 0): int
    {
        $connection = $this->getConnectionPool()->getConnectionForTable($table);
        $connection->insert($table, [
            'pid'              => 0,
            'title'            => 'Translation',
            'sys_language_uid' => $source === 0 ? 1 : 2,
            'l10n_parent'      => $parent,
            'l10n_source'      => $source === 0 ? $parent : $source,
            'l10n_state'       => $state,
            'api_token'        => $identifier,
        ]);

        return (int) $connection->lastInsertId();
    }

    /**
     * @param array<string, mixed> $values
     */
    private function save(string $table, int|string $id, array $values, string $error = ''): int
    {
        $dataHandler = GeneralUtility::makeInstance(DataHandler::class);
        $dataHandler->start([$table => [$id => $values]], []);
        $dataHandler->process_datamap();
        $errors = [];
        /** @phpstan-ignore property.internal */
        foreach ($dataHandler->errorLog as $line) {
            $errors[] = is_scalar($line) ? (string) $line : '';
        }

        self::assertSame($error !== '', $errors !== [], implode("\n", $errors));
        self::assertStringContainsString($error, implode("\n", $errors));
        /** @phpstan-ignore property.internal */
        $uid = is_int($id) ? $id : $dataHandler->substNEWwithIDs[$id] ?? null;
        self::assertIsNumeric($uid);

        return (int) $uid;
    }

    private function valueOf(string $table, int $uid): string
    {
        $value = $this->getConnectionPool()->getConnectionForTable($table)->select(['api_token'], $table, ['uid' => $uid])->fetchOne();

        return is_scalar($value) ? (string) $value : '';
    }

    /**
     * The values of all secrets.
     *
     * @return list<string|null>
     */
    private function allValues(): array
    {
        $identifiers = $this->getConnectionPool()->getConnectionForTable('tx_nrvault_secret')->select(['identifier'], 'tx_nrvault_secret', ['deleted' => 0])->fetchFirstColumn();

        return array_map(fn (mixed $identifier): ?string => $this->get(VaultServiceInterface::class)->retrieve(is_string($identifier) ? $identifier : ''), $identifiers);
    }
}
