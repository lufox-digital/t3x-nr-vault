<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Functional\Hook;

use Netresearch\NrVault\Hook\ClearedTranslationCleanup;
use Netresearch\NrVault\Hook\DataHandlerHook;
use Netresearch\NrVault\Hook\FlexFormVaultHook;
use Netresearch\NrVault\Hook\SharedSecretDecision;
use Netresearch\NrVault\Hook\WorkspaceVersionLookup;
use Netresearch\NrVault\Service\VaultServiceInterface;
use Netresearch\NrVault\Tests\Functional\AbstractVaultFunctionalTestCase;
use Netresearch\NrVault\Tests\Functional\Fixtures\QueryRecorder\QueryRecordingMiddleware;
use Netresearch\NrVault\Utility\TranslationSharedSecretResolver;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use TYPO3\CMS\Core\DataHandling\DataHandler;
use TYPO3\CMS\Core\Messaging\FlashMessageService;
use TYPO3\CMS\Core\Utility\ArrayUtility;
use TYPO3\CMS\Core\Utility\GeneralUtility;

use function implode;
use function is_scalar;
use function is_string;
use function preg_match;
use function str_replace;

/**
 * Several records of one translation group hold the same secret, and the state
 * of the column decides whom a change reaches.
 */
#[CoversClass(DataHandlerHook::class)]
#[CoversClass(FlexFormVaultHook::class)]
#[CoversClass(TranslationSharedSecretResolver::class)]
#[CoversClass(ClearedTranslationCleanup::class)]
#[CoversClass(SharedSecretDecision::class)]
#[CoversClass(WorkspaceVersionLookup::class)]
final class TranslationStateSecretTest extends AbstractVaultFunctionalTestCase
{
    private const TCA = 'tx_nrvaulttest_synced';

    private const FLEX = 'tx_nrvaulttest_syncedflex';

    /** The column is not translatable. */
    private const EXCLUDED_FLEX = 'tx_nrvaulttest_flex';

    /** @var list<string> */
    protected array $testExtensionsToLoad = [
        'netresearch/nr-vault',
        __DIR__ . '/../Fixtures/Extensions/nr_vault_test',
    ];

    /** @var list<string> */
    protected array $coreExtensionsToLoad = ['backend', 'frontend', 'scheduler', 'workspaces'];

    protected ?string $backendUserFixture = __DIR__ . '/Fixtures/be_users_create_permission.csv';

    protected bool $verifiesAuditChain = true;

    /** @var array<string, mixed> */
    protected array $configurationToUseInTestInstance = [
        'DB' => ['Connections' => ['Default' => ['driverMiddlewares' => ['nr-vault-test-query-recorder' => ['target' => QueryRecordingMiddleware::class]]]]],
    ];

    /**
     * Core hands the change of the source on to the translation that follows
     * it. The parent of both takes no part in it.
     */
    #[Test]
    #[DataProvider('changes')]
    public function aChangeOfTheSourceReachesItsFollowerButNotTheParent(string $table, string $value, string $checksum): void
    {
        [$parent, $shared] = $this->parentWithSecret($table);
        $source            = $this->translationOf($table, $parent, 'custom');
        $follower          = $this->translationOf($table, $parent, 'source', $source);

        self::assertSame('', $this->process([$table => [$source => $this->submitted($table, $shared, $value, $checksum)]]));

        self::assertSame('the value', $this->valueOf($table, $parent));
        self::assertSame($value, $this->valueOf($table, $source));
        self::assertSame($value, $this->valueOf($table, $follower));
        self::assertSame($this->identifierOf($table, $source), $this->identifierOf($table, $follower), 'The follower goes on sharing with its source');
    }

    /**
     * @return iterable<string, array{string, string, string}>
     */
    public static function changes(): iterable
    {
        foreach ([self::TCA, self::FLEX] as $table) {
            yield $table . ', a new value' => [$table, 'changed', 'checksum'];
            yield $table . ', a clear' => [$table, '', ''];
        }
    }

    /**
     * The follower is written before its source got the new secret. It gets one
     * of its own.
     */
    #[Test]
    #[DataProvider('tables')]
    public function aFollowerThatIsWrittenFirstGetsTheValueToo(string $table): void
    {
        [$parent, $shared] = $this->parentWithSecret($table);
        $source            = $this->translationOf($table, $parent, 'custom');
        $follower          = $this->translationOf($table, $parent, 'source', $source);

        self::assertSame('', $this->process([$table => [$follower => ['title' => 'Changed'], $source => $this->submitted($table, $shared, 'changed', 'checksum')]]));

        self::assertSame('the value', $this->valueOf($table, $parent));
        self::assertSame('changed', $this->valueOf($table, $source));
        self::assertSame('changed', $this->valueOf($table, $follower));
    }

    /**
     * The source has a state of its own, but the translation follows the parent.
     */
    #[Test]
    #[DataProvider('tables')]
    public function aNewValueOfTheParentLeavesItsFollowerWithTheSharedSecret(string $table): void
    {
        [$parent, $shared] = $this->parentWithSecret($table);
        $source            = $this->translationOf($table, $parent, 'custom');
        $follower          = $this->translationOf($table, $parent, 'parent', $source);

        self::assertSame('', $this->process([$table => [$parent => $this->submitted($table, $shared, 'changed', 'checksum')]]));

        self::assertSame($shared, $this->identifierOf($table, $parent));
        self::assertSame($shared, $this->identifierOf($table, $follower));
        self::assertSame('changed', $this->valueOf($table, $follower));
    }

    /**
     * The editor may rotate the secret and edit the translation, but not the
     * parent. The translation takes the value only with a state of its own.
     */
    #[Test]
    #[DataProvider('changesBesideARefusedParent')]
    public function aParentThatCoreRefusesKeepsItsValue(string $table, string $value, string $checksum, string $state, ?string $newState, bool $takesIt): void
    {
        [$parent, $shared] = $this->parentWithSecret($table);
        $translation       = $this->translationOf($table, $parent, $state, 0, 1);
        $this->allowEditor($table, $shared);

        $submitted = $this->submitted($table, $shared, $value, $checksum);
        $states    = $newState === null ? [] : ['l10n_state' => [$this->fieldOf($table) => $newState]];
        $errors    = $this->process([$table => [$parent => $submitted, $translation => $submitted + $states]]);

        self::assertNotSame('', $errors, 'Core refuses the parent');
        $this->setUpBackendUser(1);
        self::assertSame($shared, $this->identifierOf($table, $parent));
        self::assertSame('the value', $this->valueOf($table, $parent));
        self::assertSame($takesIt ? $value : 'the value', $this->valueOf($table, $translation));
    }

    /**
     * @return iterable<string, array{string, string, string, string, string|null, bool}>
     */
    public static function changesBesideARefusedParent(): iterable
    {
        foreach (self::changes() as $name => $change) {
            yield $name . ', a state of its own' => [...$change, 'custom', null, true];
            yield $name . ', starts to follow' => [...$change, 'custom', 'parent', false];
            yield $name . ', stops to follow' => [...$change, 'parent', 'custom', true];
        }
    }

    /**
     * The translation follows its parent, which the editor may not edit. The
     * change of the parent is refused, so nothing is handed on.
     */
    #[Test]
    #[DataProvider('changesOfAFollowedParent')]
    public function aFollowerKeepsTheSecretWithoutTheRightToEditItsParent(string $table, string $value, string $checksum, bool $withParent, bool $withTranslation): void
    {
        [$parent, $shared] = $this->parentWithSecret($table);
        $translation       = $this->translationOf($table, $parent, 'parent', 0, 1);
        $further           = $this->translationOf($table, $parent, 'source', $translation, 1);
        $this->allowEditor($table, $shared);
        $change = $this->submitted($table, $shared, $value, $checksum);

        $errors = $this->process([$table => ($withParent ? [$parent => $change] : []) + ($withTranslation ? [$translation => $change] : [])]);

        $this->setUpBackendUser(1);
        foreach ([$parent, $translation, $further] as $uid) {
            self::assertSame($shared, $this->identifierOf($table, $uid));
        }

        self::assertSame('the value', $this->valueOf($table, $parent));
        if ($withParent) {
            self::assertStringContainsString('you may not edit that record', $errors);
        }
    }

    /**
     * @return iterable<string, array{string, string, string, bool, bool}>
     */
    public static function changesOfAFollowedParent(): iterable
    {
        foreach ([self::TCA, self::FLEX, self::EXCLUDED_FLEX] as $table) {
            foreach (['a new value' => ['changed', 'checksum'], 'a clear' => ['', ''], 'a clear and a new value' => ['changed', '']] as $name => $change) {
                yield $table . ', ' . $name . ', the parent only' => [$table, ...$change, true, false];
                yield $table . ', ' . $name . ', the translation only' => [$table, ...$change, false, true];
                yield $table . ', ' . $name . ', both' => [$table, ...$change, true, true];
            }
        }
    }

    /**
     * With the right to edit both, the change reaches the secret they share.
     */
    #[Test]
    #[DataProvider('changesOfAnEditableParent')]
    public function aFollowerTakesTheChangeWithTheRightToEditItsParent(string $table, string $value, string $checksum, bool $withTranslation): void
    {
        [$parent, $shared] = $this->parentWithSecret($table);
        $this->getConnectionPool()->getConnectionForTable($table)->update($table, ['pid' => 1], ['uid' => $parent]);
        $translation = $this->translationOf($table, $parent, 'parent', 0, 1);
        $this->allowEditor($table, $shared);
        $change = $this->submitted($table, $shared, $value, $checksum);

        self::assertSame('', $this->process([$table => [$parent => $change] + ($withTranslation ? [$translation => $change] : [])]));

        $this->setUpBackendUser(1);
        foreach ([$parent, $translation] as $uid) {
            self::assertSame($value === '' ? '' : $shared, $this->identifierOf($table, $uid));
            self::assertSame($value, $this->valueOf($table, $uid));
        }

        self::assertSame($value !== '', $this->get(VaultServiceInterface::class)->exists($shared));
    }

    /**
     * @return iterable<string, array{string, string, string, bool}>
     */
    public static function changesOfAnEditableParent(): iterable
    {
        foreach ([self::TCA, self::FLEX, self::EXCLUDED_FLEX] as $table) {
            foreach (['a new value' => ['changed', 'checksum'], 'a clear' => ['', '']] as $name => $change) {
                yield $table . ', ' . $name . ', the parent only' => [$table, ...$change, false];
                yield $table . ', ' . $name . ', both' => [$table, ...$change, true];
            }
        }
    }

    /**
     * Two translations name each other as their source.
     */
    #[Test]
    #[DataProvider('tables')]
    public function translationsInACircleGetTheValue(string $table): void
    {
        [$parent, $shared] = $this->parentWithSecret($table);
        $one               = $this->translationOf($table, $parent, 'custom');
        $two               = $this->translationOf($table, $parent, 'custom', $one);
        $this->getConnectionPool()->getConnectionForTable($table)->update($table, ['l10n_source' => $two], ['uid' => $one]);
        $change = $this->submitted($table, $shared, 'changed', 'checksum');

        self::assertSame('', $this->process([$table => [$one => $change, $two => $change]]));

        self::assertSame('the value', $this->valueOf($table, $parent));
        self::assertSame('changed', $this->valueOf($table, $one));
        self::assertSame('changed', $this->valueOf($table, $two));
    }

    /**
     * The clear of the parent is no clear of a translation with a state of its
     * own.
     */
    #[Test]
    #[DataProvider('tables')]
    public function aClearOfTheParentLeavesATranslationWithItsOwnStateItsValue(string $table): void
    {
        [$parent, $shared] = $this->parentWithSecret($table);
        $translation       = $this->translationOf($table, $parent, 'custom');

        self::assertSame('', $this->process([$table => [$parent => $this->submitted($table, $shared, '', '')]]));

        self::assertSame('', $this->identifierOf($table, $parent));
        self::assertSame('the value', $this->valueOf($table, $translation));
    }

    /**
     * The parent is written first, when the stored state of the translation
     * still says that it follows the parent.
     */
    #[Test]
    #[DataProvider('tables')]
    public function aTranslationThatStopsToFollowInTheSaveOfAClearKeepsItsValue(string $table): void
    {
        [$parent, $shared] = $this->parentWithSecret($table);
        $translation       = $this->translationOf($table, $parent, 'parent');

        self::assertSame('', $this->process([$table => [
            $parent      => $this->submitted($table, $shared, '', ''),
            $translation => ['l10n_state' => [$this->fieldOf($table) => 'custom']],
        ]]));

        self::assertSame('', $this->identifierOf($table, $parent));
        self::assertSame('the value', $this->valueOf($table, $translation));
    }

    /**
     * Core refuses the submitted state, so the translation goes on holding the
     * secret with a state of its own.
     */
    #[Test]
    #[DataProvider('tables')]
    public function aStateThatCoreRefusesDoesNotTakeTheSecretFromATranslation(string $table): void
    {
        [$parent, $shared] = $this->parentWithSecret($table);
        $this->getConnectionPool()->getConnectionForTable($table)->update($table, ['pid' => 1], ['uid' => $parent]);
        $translation = $this->translationOf($table, $parent, 'custom');
        $this->allowEditor($table, $shared);

        $this->process([$table => [
            $parent      => $this->submitted($table, $shared, '', ''),
            $translation => ['l10n_state' => [$this->fieldOf($table) => 'parent']],
        ]]);

        $this->setUpBackendUser(1);
        self::assertSame('', $this->identifierOf($table, $parent));
        self::assertSame('the value', $this->valueOf($table, $translation));
    }

    /**
     * Core refuses to hand the clear on to a record that the editor may not
     * edit. It must not go on naming the deleted secret.
     */
    #[Test]
    #[DataProvider('tables')]
    public function aClearOfTheSourceEmptiesAFollowerThatTheEditorMayNotEdit(string $table): void
    {
        $this->addWorkspace();
        [$parent, $shared] = $this->parentWithSecret($table);
        $source            = $this->translationOf($table, $parent, 'custom', 0, 1);
        $follower          = $this->translationOf($table, $parent, 'source', $source);
        self::assertSame('', $this->process([$table => [$source => $this->submitted($table, $shared, 'changed', 'checksum')]]));
        $own = $this->identifierOf($table, $source);
        self::assertSame($own, $this->identifierOf($table, $follower));
        $GLOBALS['BE_USER']->setWorkspace(1);
        self::assertSame('', $this->process([$table => [$follower => ['title' => 'Changed']]]));
        $GLOBALS['BE_USER']->setWorkspace(0);
        $version = $this->versionOf($table, $follower);
        self::assertSame($own, $this->identifierOf($table, $version));
        $this->allowEditor($table, $own);

        $this->process([$table => [$source => $this->submitted($table, $own, '', '')]]);

        $this->setUpBackendUser(1);
        self::assertSame('', $this->identifierOf($table, $source));
        self::assertFalse($this->get(VaultServiceInterface::class)->exists($own));
        self::assertSame('', $this->identifierOf($table, $follower));
        self::assertSame('', $this->identifierOf($table, $version), 'Its workspace version');
    }

    /**
     * An import can write the value as CDATA. Core does not write the
     * translation, because the editor may not edit it.
     */
    #[Test]
    public function aClearEmptiesATranslationThatHoldsTheIdentifierAsCdata(): void
    {
        [$parent, $shared] = $this->parentWithSecret(self::FLEX);
        $this->getConnectionPool()->getConnectionForTable(self::FLEX)->update(self::FLEX, ['pid' => 1], ['uid' => $parent]);
        $translation = $this->translationOf(self::FLEX, $parent, 'parent');
        $this->writeAsCdata($translation, $shared);
        $this->allowEditor(self::FLEX, $shared);

        $this->process([self::FLEX => [$parent => $this->submitted(self::FLEX, $shared, '', '')]]);

        $this->setUpBackendUser(1);
        self::assertFalse($this->get(VaultServiceInterface::class)->exists($shared));
        self::assertSame('', $this->identifierOf(self::FLEX, $translation));
    }

    #[Test]
    public function aClearEmptiesAVersionThatHoldsTheIdentifierAsCdata(): void
    {
        $this->addWorkspace();
        [$parent, $shared] = $this->parentWithSecret(self::FLEX);
        $translation       = $this->translationOf(self::FLEX, $parent, 'custom');
        $GLOBALS['BE_USER']->setWorkspace(1);
        self::assertSame('', $this->process([self::FLEX => [$parent => ['title' => 'Changed']]]));
        $GLOBALS['BE_USER']->setWorkspace(0);
        $version = $this->versionOf(self::FLEX, $parent);
        $this->writeAsCdata($version, $shared);

        self::assertSame('', $this->process([self::FLEX => [$parent => $this->submitted(self::FLEX, $shared, '', '')]]));

        self::assertSame('', $this->identifierOf(self::FLEX, $version));
        self::assertSame('the value', $this->valueOf(self::FLEX, $translation));
    }

    /**
     * The new secret cannot be stored: the field names what it held before.
     */
    #[Test]
    #[DataProvider('tables')]
    public function aValueOfItsOwnThatCannotBeStoredLeavesTheSharedSecret(string $table): void
    {
        [$parent, $shared] = $this->parentWithSecret($table);
        $translation       = $this->translationOf($table, $parent, 'custom');
        $first             = $this->insert($table, ['title' => 'First value']);
        $value             = $table === self::FLEX ? $this->flex('first') : 'first';
        QueryRecordingMiddleware::refuse('/^INSERT\W+INTO\W+tx_nrvault_secret\W/i');

        try {
            $errors = $this->process([$table => [$translation => $this->submitted($table, $shared, 'own', 'checksum'), $first => [$this->fieldOf($table) => $value]]]);
        } finally {
            QueryRecordingMiddleware::$refusedPattern = null;
        }

        self::assertNotSame('', $errors);
        self::assertSame(2, QueryRecordingMiddleware::$refusals);
        self::assertSame($shared, $this->identifierOf($table, $translation));
        self::assertSame('the value', $this->valueOf($table, $translation));
        self::assertSame('the value', $this->valueOf($table, $parent));
        $stored = $this->getConnectionPool()->getConnectionForTable($table)->select([$this->fieldOf($table)], $table, ['uid' => $first])->fetchOne();
        self::assertIsString($stored);
        $flex = $table === self::FLEX ? GeneralUtility::xml2arrayProcess($stored) : [];
        self::assertIsArray($flex);
        self::assertSame('', $table === self::FLEX ? ArrayUtility::getValueByPath($flex, 'data/sDEF/lDEF/apiKey/vDEF') : $stored, 'A field without an earlier secret is empty again');
    }

    /**
     * Nobody holds the secret after the save, so it is deleted.
     */
    #[Test]
    #[DataProvider('tables')]
    public function aClearOfAllRecordsDeletesTheSecret(string $table): void
    {
        [$parent, $shared] = $this->parentWithSecret($table);
        $translation       = $this->translationOf($table, $parent, 'custom');
        $clear             = $this->submitted($table, $shared, '', '');

        self::assertSame('', $this->process([$table => [$parent => $clear, $translation => $clear]]));

        self::assertSame('', $this->identifierOf($table, $parent));
        self::assertSame('', $this->identifierOf($table, $translation));
        self::assertFalse($this->get(VaultServiceInterface::class)->exists($shared));
    }

    /**
     * A publish must not bring back what was cleared, and the version of the
     * translation keeps its secret.
     */
    #[Test]
    #[DataProvider('tables')]
    public function aLiveClearEmptiesTheVersionsOfTheClearedRecordOnly(string $table): void
    {
        $this->addWorkspace();
        [$parent, $shared] = $this->parentWithSecret($table);
        $translation       = $this->translationOf($table, $parent, 'custom');
        $GLOBALS['BE_USER']->setWorkspace(1);
        self::assertSame('', $this->process([$table => [$parent => ['title' => 'Changed'], $translation => ['title' => 'Changed']]]));
        self::assertSame($shared, $this->identifierOf($table, $this->versionOf($table, $parent)));
        $GLOBALS['BE_USER']->setWorkspace(0);

        self::assertSame('', $this->process([$table => [$parent => $this->submitted($table, $shared, '', '')]]));

        self::assertSame('', $this->identifierOf($table, $this->versionOf($table, $parent)));
        self::assertSame($shared, $this->identifierOf($table, $this->versionOf($table, $translation)));
        self::assertSame(['Field "' . $this->fieldOf($table) . '" was cleared. The field was also emptied in the workspace versions that still held it (workspace "Workspace", record ' . $table . ':' . $parent . '); publishing such a version publishes an empty field.'], $this->flashMessages());
    }

    /**
     * No record holds the secret any more. Publishing the version must not
     * bring back its identifier.
     */
    #[Test]
    #[DataProvider('tables')]
    public function aLiveClearThatDeletesTheSecretEmptiesTheVersions(string $table): void
    {
        $this->addWorkspace();
        [$record, $identifier] = $this->parentWithSecret($table);
        $GLOBALS['BE_USER']->setWorkspace(1);
        self::assertSame('', $this->process([$table => [$record => ['title' => 'Changed']]]));
        $GLOBALS['BE_USER']->setWorkspace(0);
        $version = $this->versionOf($table, $record);
        self::assertSame($identifier, $this->identifierOf($table, $version));

        self::assertSame('', $this->process([$table => [$record => $this->submitted($table, $identifier, '', '')]]));

        self::assertFalse($this->get(VaultServiceInterface::class)->exists($identifier));
        self::assertSame('', $this->identifierOf($table, $version));
        self::assertCount(1, $this->flashMessages());
    }

    /**
     * The clear itself is saved. The editor learns which version still names
     * the secret.
     */
    #[Test]
    #[DataProvider('tables')]
    public function aVersionThatCannotBeEmptiedIsReported(string $table): void
    {
        $this->addWorkspace();
        [$parent, $shared] = $this->parentWithSecret($table);
        $translation       = $this->translationOf($table, $parent, 'custom');
        $GLOBALS['BE_USER']->setWorkspace(1);
        self::assertSame('', $this->process([$table => [$parent => ['title' => 'Changed']]]));
        $GLOBALS['BE_USER']->setWorkspace(0);
        $version = $this->versionOf($table, $parent);
        QueryRecordingMiddleware::refuse('/^UPDATE\W+' . $table . '\W.* WHERE .*' . $this->fieldOf($table) . '/i');

        try {
            $errors = $this->process([$table => [$parent => $this->submitted($table, $shared, '', '')]]);
        } finally {
            QueryRecordingMiddleware::$refusedPattern = null;
        }

        self::assertStringContainsString('The field was cleared, but the workspace version ' . $table . ':' . $version . ' that held its secret could not be emptied.', $errors);
        self::assertSame([], $this->flashMessages());
        self::assertSame('', $this->identifierOf($table, $parent));
        self::assertSame('the value', $this->valueOf($table, $translation));
    }

    /**
     * The versions share a secret that no live record holds.
     */
    #[Test]
    #[DataProvider('tables')]
    public function aClearInAWorkspaceLeavesAVersionWithItsOwnStateItsValue(string $table): void
    {
        $this->addWorkspace();
        $parent      = $this->insert($table, ['title' => 'Parent']);
        $translation = $this->insert($table, ['title' => 'Translation', 'sys_language_uid' => 1, 'l10n_parent' => $parent, 'l10n_source' => $parent, 'l10n_state' => '{"' . $this->fieldOf($table) . '":"custom"}']);
        $GLOBALS['BE_USER']->setWorkspace(1);
        self::assertSame('', $this->process([$table => [$parent => [$this->fieldOf($table) => $table === self::FLEX ? $this->flex('the value') : 'the value'], $translation => ['title' => 'Changed']]]));
        $version    = $this->versionOf($table, $parent);
        $shared     = $this->identifierOf($table, $version);
        $connection = $this->getConnectionPool()->getConnectionForTable($table);
        $connection->update($table, [$this->fieldOf($table) => $connection->select([$this->fieldOf($table)], $table, ['uid' => $version])->fetchOne()], ['uid' => $this->versionOf($table, $translation)]);

        self::assertSame('', $this->process([$table => [$parent => $this->submitted($table, $shared, '', '')]]));

        self::assertSame('', $this->identifierOf($table, $version));
        self::assertSame('the value', $this->valueOf($table, $this->versionOf($table, $translation)));
    }

    /**
     * The clear is staged over the live secret. Its publish deletes nothing
     * that the translation holds.
     */
    #[Test]
    public function aPublishedClearLeavesATranslationWithItsOwnStateItsValue(): void
    {
        $this->addWorkspace();
        [$parent, $shared] = $this->parentWithSecret(self::TCA);
        $translation       = $this->translationOf(self::TCA, $parent, 'custom');
        $GLOBALS['BE_USER']->setWorkspace(1);
        self::assertSame('', $this->process([self::TCA => [$translation => ['title' => 'Changed'], $parent => $this->submitted(self::TCA, $shared, '', '')]]));
        self::assertSame($shared, $this->identifierOf(self::TCA, $this->versionOf(self::TCA, $translation)));

        $commands = [];
        foreach ([$parent, $translation] as $uid) {
            $commands[self::TCA][$uid] = ['version' => ['action' => 'publish', 'swapWith' => $this->versionOf(self::TCA, $uid)]];
        }

        $GLOBALS['BE_USER']->setWorkspace(0);
        self::assertSame('', $this->process([], $commands));
        self::assertSame('', $this->identifierOf(self::TCA, $parent));
        self::assertSame('the value', $this->valueOf(self::TCA, $translation));
    }

    /**
     * The parent holds another secret by now.
     */
    #[Test]
    #[DataProvider('changes')]
    public function aChangeOfOneTranslationLeavesTheOtherItsValue(string $table, string $value, string $checksum): void
    {
        [$parent, $shared] = $this->parentWithSecret($table);
        $one               = $this->translationOf($table, $parent, 'custom');
        $other             = $this->translationOf($table, $parent, 'custom');
        $this->getConnectionPool()->getConnectionForTable($table)->update($table, [$this->fieldOf($table) => ''], ['uid' => $parent]);

        self::assertSame('', $this->process([$table => [$one => $this->submitted($table, $shared, $value, $checksum)]]));

        self::assertSame($value, $this->valueOf($table, $one));
        self::assertSame('the value', $this->valueOf($table, $other));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function tables(): iterable
    {
        yield self::TCA => [self::TCA];
        yield self::FLEX => [self::FLEX];
    }

    /**
     * From now on user 4 works, who may change the secret and edit the table on
     * page 1, not at the root.
     */
    private function allowEditor(string $table, string $identifier): void
    {
        $pool = $this->getConnectionPool();
        $pool->getConnectionForTable('be_groups')->update('be_groups', ['tables_modify' => $table, 'non_exclude_fields' => $table . ':' . $this->fieldOf($table), 'custom_options' => 'tx_nrvault:secret.create,tx_nrvault:secret.rotate,tx_nrvault:secret.delete'], ['uid' => 31]);
        $pool->getConnectionForTable('be_users')->update('be_users', ['workspace_perms' => 1], ['uid' => 4]);
        $pool->getConnectionForTable('tx_nrvault_secret')->update('tx_nrvault_secret', ['owner_uid' => 4], ['identifier' => $identifier]);
        $this->setUpBackendUser(4);
    }

    private function writeAsCdata(int $uid, string $identifier): void
    {
        $connection = $this->getConnectionPool()->getConnectionForTable(self::FLEX);
        $xml        = $connection->select(['settings'], self::FLEX, ['uid' => $uid])->fetchOne();
        self::assertIsString($xml);
        $connection->update(self::FLEX, ['settings' => str_replace($identifier, '<![CDATA[' . $identifier . ']]>', $xml)], ['uid' => $uid]);
        self::assertSame($identifier, $this->identifierOf(self::FLEX, $uid));
    }

    private function addWorkspace(): void
    {
        $this->getConnectionPool()->getConnectionForTable('sys_workspace')->insert('sys_workspace', ['uid' => 1, 'pid' => 0, 'title' => 'Workspace']);
    }

    private function versionOf(string $table, int $liveUid): int
    {
        $uid = $this->getConnectionPool()->getConnectionForTable($table)->select(['uid'], $table, ['t3ver_oid' => $liveUid, 't3ver_wsid' => 1])->fetchOne();
        self::assertIsNumeric($uid);

        return (int) $uid;
    }

    /**
     * @return list<string>
     */
    private function flashMessages(): array
    {
        $messages = [];
        foreach ($this->get(FlashMessageService::class)->getMessageQueueByIdentifier()->getAllMessages() as $message) {
            $messages[] = $message->getMessage();
        }

        return $messages;
    }

    private function fieldOf(string $table): string
    {
        return $table === self::TCA ? 'api_token' : 'settings';
    }

    /**
     * @return array{int, string} uid and identifier
     */
    private function parentWithSecret(string $table): array
    {
        $uid = $this->insert($table, ['title' => 'Parent']);
        self::assertSame('', $this->process([$table => [$uid => [$this->fieldOf($table) => $table === self::TCA ? 'the value' : $this->flex('the value')]]]));
        self::assertSame('the value', $this->valueOf($table, $uid));

        return [$uid, $this->identifierOf($table, $uid)];
    }

    /**
     * A translation that holds what the parent holds.
     */
    private function translationOf(string $table, int $parent, string $state, int $source = 0, int $page = 0): int
    {
        $field = $this->fieldOf($table);
        $value = $this->getConnectionPool()->getConnectionForTable($table)->select([$field], $table, ['uid' => $parent])->fetchOne();
        self::assertIsString($value);

        return $this->insert($table, [
            'pid'              => $page,
            'title'            => 'Translation',
            'sys_language_uid' => $source === 0 ? 1 : 2,
            'l10n_parent'      => $parent,
            'l10n_source'      => $source === 0 ? $parent : $source,
            $field             => $value,
        ] + ($table === self::EXCLUDED_FLEX ? [] : ['l10n_state' => '{"' . $field . '":"' . $state . '"}']));
    }

    /**
     * @param array<string, int|string> $values
     */
    private function insert(string $table, array $values): int
    {
        $connection = $this->getConnectionPool()->getConnectionForTable($table);
        $connection->insert($table, $values + ['pid' => 0] + ($table === self::FLEX ? ['kind' => 'vault'] : []));

        return (int) $connection->lastInsertId();
    }

    /**
     * @return array<string, mixed>
     */
    private function submitted(string $table, string $identifier, string $value, string $checksum): array
    {
        $submitted = ['value' => $value, '_vault_identifier' => $identifier, '_vault_checksum' => $checksum];

        return [$this->fieldOf($table) => $table === self::TCA ? $submitted : $this->flex($submitted)];
    }

    /**
     * @param array<string, string>|string $value
     *
     * @return array<string, mixed>
     */
    private function flex(array|string $value): array
    {
        return ['data' => ['sDEF' => ['lDEF' => ['apiKey' => ['vDEF' => $value]]]]];
    }

    private function identifierOf(string $table, int $uid): string
    {
        $value = $this->getConnectionPool()->getConnectionForTable($table)->select([$this->fieldOf($table)], $table, ['uid' => $uid])->fetchOne();
        $value = is_string($value) ? $value : '';

        return preg_match('/[0-9a-f]{8}-[0-9a-f-]{27}/', $value, $match) === 1 ? $match[0] : '';
    }

    private function valueOf(string $table, int $uid): ?string
    {
        $identifier = $this->identifierOf($table, $uid);

        return $identifier === '' ? '' : $this->get(VaultServiceInterface::class)->retrieve($identifier);
    }

    /**
     * @param array<string, mixed> $dataMap
     * @param array<string, mixed> $commandMap
     *
     * @return string the errors the editor sees
     */
    private function process(array $dataMap, array $commandMap = []): string
    {
        $dataHandler = GeneralUtility::makeInstance(DataHandler::class);
        $dataHandler->start($dataMap, $commandMap);
        $dataHandler->process_datamap();
        $dataHandler->process_cmdmap();
        $errors = [];
        /** @phpstan-ignore property.internal */
        foreach ($dataHandler->errorLog as $line) {
            $errors[] = is_scalar($line) ? (string) $line : '';
        }

        return implode("\n", $errors);
    }
}
