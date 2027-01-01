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
use Netresearch\NrVault\Hook\WorkspaceSecretDrafts;
use Netresearch\NrVault\Hook\WorkspaceVersionLookup;
use Netresearch\NrVault\Service\VaultServiceInterface;
use Netresearch\NrVault\Tests\Functional\AbstractVaultFunctionalTestCase;
use Netresearch\NrVault\Utility\TranslationSharedSecretResolver;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use TYPO3\CMS\Core\DataHandling\DataHandler;
use TYPO3\CMS\Core\Messaging\FlashMessageService;
use TYPO3\CMS\Core\Utility\GeneralUtility;

use function implode;
use function is_scalar;
use function is_string;
use function preg_match;
use function sprintf;

/**
 * Records that still share a secret after a translation stopped to follow its
 * parent (#708): it became an independent record, or it only has a state of
 * its own.
 */
#[CoversClass(ClearedTranslationCleanup::class)]
#[CoversClass(DataHandlerHook::class)]
#[CoversClass(FlexFormVaultHook::class)]
#[CoversClass(SharedSecretDecision::class)]
#[CoversClass(TranslationSharedSecretResolver::class)]
#[CoversClass(WorkspaceSecretDrafts::class)]
#[CoversClass(WorkspaceVersionLookup::class)]
final class FormerTranslationSecretTest extends AbstractVaultFunctionalTestCase
{
    /** `allowLanguageSynchronization`, with workspaces. */
    private const SYNCHRONISED = 'tx_nrvaulttest_synced';

    /** `l10n_mode = exclude`. */
    private const EXCLUDED = 'tx_nrvaulttest_versionedl10n';

    private const SYNCHRONISED_FLEX = 'tx_nrvaulttest_syncedflex';

    private const EXCLUDED_FLEX = 'tx_nrvaulttest_flex';

    private const EMPTIED = 'The secret of field "%s" was deleted. The field was also emptied in %d translation(s) that held it.';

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
     * Either of the two records changes its value: the other one keeps the
     * secret and the value.
     */
    #[Test]
    #[DataProvider('changes')]
    public function aChangeOfOneRecordLeavesTheOtherItsSecret(string $table, bool $changesParent, string $value, string $checksum): void
    {
        [$parent, $identifier] = $this->recordWithSecret($table);
        $former                = $this->rowHolding($table, $parent, 0);
        [$changed, $other]     = $changesParent ? [$parent, $former] : [$former, $parent];

        $this->change($table, $changed, $identifier, $value, $checksum);

        self::assertSame($identifier, $this->identifierOf($table, $other));
        self::assertSame('the value', $this->get(VaultServiceInterface::class)->retrieve($identifier));
        $own = $this->identifierOf($table, $changed);
        self::assertSame($value, $own === '' ? '' : $this->get(VaultServiceInterface::class)->retrieve($own));
        self::assertNotSame($identifier, $own);
    }

    /**
     * @return iterable<string, array{string, bool, string, string}>
     */
    public static function changes(): iterable
    {
        foreach ([self::SYNCHRONISED, self::EXCLUDED, self::SYNCHRONISED_FLEX, self::EXCLUDED_FLEX] as $table) {
            foreach (['the former translation' => false, 'the former parent' => true] as $record => $changesParent) {
                yield $table . ', ' . $record . ', a new value' => [$table, $changesParent, 'own', 'checksum'];
                yield $table . ', ' . $record . ', a clear and a new value' => [$table, $changesParent, 'own', ''];
                yield $table . ', ' . $record . ', a clear' => [$table, $changesParent, '', ''];
            }
        }
    }

    /**
     * The save that ends the relation also enters the value.
     */
    #[Test]
    #[DataProvider('tables')]
    public function aTranslationThatLeavesItsParentWithANewValueLeavesTheSecretAlone(string $table): void
    {
        [$parent, $identifier] = $this->recordWithSecret($table);
        $translation           = $this->rowHolding($table, $parent, $parent);
        $submitted             = $this->submitted($identifier, 'own', 'checksum');

        self::assertSame('', $this->process([$table => [$translation => ['l10n_parent' => 0, $this->fieldOf($table) => $this->isFlex($table) ? $this->flex($submitted) : $submitted]]]));

        self::assertSame('the value', $this->get(VaultServiceInterface::class)->retrieve($identifier));
        self::assertSame('own', $this->get(VaultServiceInterface::class)->retrieve($this->identifierOf($table, $translation)));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function tables(): iterable
    {
        foreach ([self::SYNCHRONISED, self::EXCLUDED, self::SYNCHRONISED_FLEX, self::EXCLUDED_FLEX] as $table) {
            yield $table => [$table];
        }
    }

    /**
     * In the live workspace the record is a translation still, its version is
     * none any more.
     */
    #[Test]
    public function aVersionThatLeftItsParentGetsNoValueOfItsOwn(): void
    {
        $this->addWorkspace();
        [$parent, $identifier] = $this->recordWithSecret(self::SYNCHRONISED);
        $translation           = $this->rowHolding(self::SYNCHRONISED, $parent, $parent);
        $GLOBALS['BE_USER']->setWorkspace(1);
        self::assertSame('', $this->process([self::SYNCHRONISED => [$translation => ['title' => 'Changed']]]));
        $this->getConnectionPool()->getConnectionForTable(self::SYNCHRONISED)->update(self::SYNCHRONISED, ['l10n_parent' => 0, 'l10n_source' => 0], ['uid' => $this->versionOf($translation)]);

        $errors = $this->process([self::SYNCHRONISED => [$translation => ['api_token' => $this->submitted($identifier, 'own', 'checksum')]]]);

        self::assertStringContainsString('in the live workspace only', $errors);
        self::assertSame($identifier, $this->identifierOf(self::SYNCHRONISED, $this->versionOf($translation)));
    }

    /**
     * Publishing would change the secret the other record holds.
     */
    #[Test]
    public function aFormerTranslationGetsNoValueOfItsOwnInAWorkspace(): void
    {
        $this->addWorkspace();
        [$parent, $identifier] = $this->recordWithSecret(self::EXCLUDED);
        $former                = $this->rowHolding(self::EXCLUDED, $parent, 0);
        $GLOBALS['BE_USER']->setWorkspace(1);

        $errors = $this->process([self::EXCLUDED => [$former => ['api_token' => $this->submitted($identifier, 'own', 'checksum')]]]);

        self::assertStringContainsString('in the live workspace only', $errors);
        self::assertSame('the value', $this->get(VaultServiceInterface::class)->retrieve($identifier));
    }

    /**
     * The change was staged while the record had no former translation.
     */
    #[Test]
    public function aSecondChangeInAWorkspaceIsRefusedToo(): void
    {
        $this->addWorkspace();
        [$parent, $identifier] = $this->recordWithSecret(self::SYNCHRONISED);
        $GLOBALS['BE_USER']->setWorkspace(1);
        self::assertSame('', $this->process([self::SYNCHRONISED => [$parent => ['api_token' => $this->submitted($identifier, 'draft', 'checksum')]]]));
        $draft = $this->identifierOf(self::SYNCHRONISED, $this->versionOf($parent));
        $this->rowHolding(self::SYNCHRONISED, $parent, 0);

        $errors = $this->process([self::SYNCHRONISED => [$parent => ['api_token' => $this->submitted($draft, 'next draft', 'checksum')]]]);

        self::assertStringContainsString('in the live workspace only', $errors);
        self::assertSame('draft', $this->get(VaultServiceInterface::class)->retrieve($draft));
    }

    /**
     * A clear deletes the secret, so a translation in the recycler that still
     * holds it is emptied too. One with a secret of its own is not touched.
     */
    #[Test]
    #[DataProvider('synchronisedTables')]
    public function aClearOfTheParentEmptiesTheTranslationsThatHoldTheSecret(string $table): void
    {
        [$parent, $identifier] = $this->recordWithSecret($table);
        [$other, $ownSecret]   = $this->recordWithSecret($table);
        $sharing               = $this->rowHolding($table, $parent, $parent);
        $sharingToo            = $this->rowHolding($table, $parent, $parent);
        $independent           = $this->rowHolding($table, $other, $parent);
        $field                 = $this->fieldOf($table);
        foreach ([$sharing, $sharingToo] as $uid) {
            $this->getConnectionPool()->getConnectionForTable($table)->update($table, ['deleted' => 1], ['uid' => $uid]);
        }

        $this->change($table, $parent, $identifier, '', '');

        self::assertFalse($this->get(VaultServiceInterface::class)->exists($identifier));
        self::assertSame('', $this->identifierOf($table, $sharing));
        self::assertSame('', $this->identifierOf($table, $sharingToo));
        self::assertSame($ownSecret, $this->identifierOf($table, $independent));
        self::assertStringContainsString(sprintf(self::EMPTIED, $field, 2), $this->flashMessages());
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function synchronisedTables(): iterable
    {
        yield 'a field' => [self::SYNCHRONISED];
        yield 'a FlexForm' => [self::SYNCHRONISED_FLEX];
    }

    /**
     * The translation follows its parent, but the editor may not edit it, so
     * core does not hand the clear on. In a workspace only its versions change.
     * The clear of the translation is published with its own version.
     */
    #[Test]
    #[DataProvider('heldInTheWorkspace')]
    public function aClearInAWorkspaceEmptiesTheVersionsOfTheTranslations(bool $draft): void
    {
        $this->addWorkspace();
        [$parent, $identifier] = $this->recordWithSecret(self::SYNCHRONISED);
        $translation           = $this->rowHolding(self::SYNCHRONISED, $parent, $parent, '{"api_token":"parent"}');
        $this->allowEditorToChange($parent, $identifier);
        $GLOBALS['BE_USER']->setWorkspace(1);
        self::assertSame('', $this->process([self::SYNCHRONISED => [$translation => ['title' => 'Changed']]]));
        $version = $this->versionOf($translation);
        $held    = $identifier;
        if ($draft) {
            self::assertSame('', $this->process([self::SYNCHRONISED => [$parent => ['api_token' => $this->submitted($identifier, 'draft', 'checksum')]]]));
            $held = $this->identifierOf(self::SYNCHRONISED, $this->versionOf($parent));
            $this->getConnectionPool()->getConnectionForTable(self::SYNCHRONISED)->update(self::SYNCHRONISED, ['api_token' => $held], ['uid' => $version]);
        }

        $messages = $this->clearAsEditor($parent, $held);

        self::assertSame('', $this->identifierOf(self::SYNCHRONISED, $version));
        self::assertSame($identifier, $this->identifierOf(self::SYNCHRONISED, $translation), 'The live translation is not touched');
        self::assertSame('the value', $this->get(VaultServiceInterface::class)->retrieve($identifier));
        self::assertSame(!$draft, $this->get(VaultServiceInterface::class)->exists($held), 'The draft is deleted');
        self::assertStringContainsString('emptied in 1 translation(s)', $messages);

        self::assertSame('', $this->publish($parent, $translation));

        self::assertSame('', $this->identifierOf(self::SYNCHRONISED, $parent));
        self::assertSame('', $this->identifierOf(self::SYNCHRONISED, $translation));
        self::assertFalse($this->get(VaultServiceInterface::class)->exists($identifier));
    }

    /**
     * Another record names the draft too.
     */
    #[Test]
    public function aClearInAWorkspaceKeepsADraftThatAnotherRowHolds(): void
    {
        $this->addWorkspace();
        [$parent, $identifier] = $this->recordWithSecret(self::SYNCHRONISED);
        $translation           = $this->rowHolding(self::SYNCHRONISED, $parent, $parent, '{"api_token":"parent"}');
        $this->allowEditorToChange($parent, $identifier);
        $GLOBALS['BE_USER']->setWorkspace(1);
        self::assertSame('', $this->process([self::SYNCHRONISED => [$translation => ['title' => 'Changed'], $parent => ['api_token' => $this->submitted($identifier, 'draft', 'checksum')]]]));
        $parentVersion = $this->versionOf($parent);
        $draft         = $this->identifierOf(self::SYNCHRONISED, $parentVersion);
        $this->getConnectionPool()->getConnectionForTable(self::SYNCHRONISED)->update(self::SYNCHRONISED, ['api_token' => $draft], ['uid' => $this->versionOf($translation)]);
        $holder = $this->rowHolding(self::SYNCHRONISED, $parentVersion, $translation);

        $this->clearAsEditor($parent, $draft);

        self::assertSame('', $this->identifierOf(self::SYNCHRONISED, $this->versionOf($translation)));
        self::assertSame($draft, $this->identifierOf(self::SYNCHRONISED, $holder));
        self::assertSame('draft', $this->get(VaultServiceInterface::class)->retrieve($draft));
    }

    /**
     * The live translation has a secret of its own. The clear of the parent
     * was allowed for the secret of the parent only.
     */
    #[Test]
    public function aClearInAWorkspaceStagesNothingForAnotherLiveSecret(): void
    {
        $this->addWorkspace();
        [$parent, $identifier] = $this->recordWithSecret(self::SYNCHRONISED);
        [$other, $ownSecret]   = $this->recordWithSecret(self::SYNCHRONISED);
        $translation           = $this->rowHolding(self::SYNCHRONISED, $other, $parent, '{"api_token":"parent"}');
        $this->allowEditorToChange($parent, $identifier);
        $GLOBALS['BE_USER']->setWorkspace(1);
        self::assertSame('', $this->process([self::SYNCHRONISED => [$translation => ['title' => 'Changed']]]));
        $this->getConnectionPool()->getConnectionForTable(self::SYNCHRONISED)->update(self::SYNCHRONISED, ['api_token' => $identifier], ['uid' => $this->versionOf($translation)]);

        $this->clearAsEditor($parent, $identifier);

        self::assertSame($identifier, $this->identifierOf(self::SYNCHRONISED, $this->versionOf($translation)));
        self::assertSame('', $this->publish($parent, $translation));
        self::assertSame($ownSecret, $this->identifierOf(self::SYNCHRONISED, $translation));
        self::assertTrue($this->get(VaultServiceInterface::class)->exists($ownSecret));
    }

    /**
     * @return iterable<string, array{bool}>
     */
    public static function heldInTheWorkspace(): iterable
    {
        yield 'the live secret' => [false];
        yield 'the draft of the parent' => [true];
    }

    /**
     * The publish of the parent has rotated the shared secret to the value of
     * the translation already. Another value is dropped, and the editor is told.
     */
    #[Test]
    #[DataProvider('valuesOfTheTranslation')]
    public function onlyAChangeThatIsLostIsReported(bool $sameValue): void
    {
        $this->addWorkspace();
        [$parent, $identifier] = $this->recordWithSecret(self::SYNCHRONISED);
        $translation           = $this->rowHolding(self::SYNCHRONISED, $parent, $parent, '{"api_token":"parent"}');
        $GLOBALS['BE_USER']->setWorkspace(1);
        self::assertSame('', $this->process([self::SYNCHRONISED => [$parent => ['api_token' => $this->submitted($identifier, 'changed', 'checksum')]]]));
        $draft = $this->identifierOf(self::SYNCHRONISED, $this->versionOf($translation));
        self::assertNotSame($identifier, $draft);
        if (!$sameValue) {
            self::assertNotSame($draft, $this->identifierOf(self::SYNCHRONISED, $this->versionOf($parent)));
            $this->get(VaultServiceInterface::class)->rotate($draft, 'another value');
        }

        $errors = $this->publish($parent, $translation);

        self::assertSame('changed', $this->get(VaultServiceInterface::class)->retrieve($identifier));
        self::assertSame($identifier, $this->identifierOf(self::SYNCHRONISED, $translation));
        self::assertFalse($this->get(VaultServiceInterface::class)->exists($draft));
        if ($sameValue) {
            self::assertSame('', $errors);
        } else {
            self::assertStringContainsString('was ignored and dropped', $errors);
        }
    }

    /**
     * @return iterable<string, array{bool}>
     */
    public static function valuesOfTheTranslation(): iterable
    {
        yield 'the same value' => [true];
        yield 'another value' => [false];
    }

    private function fieldOf(string $table): string
    {
        return $this->isFlex($table) ? 'settings' : 'api_token';
    }

    private function isFlex(string $table): bool
    {
        return $table === self::SYNCHRONISED_FLEX || $table === self::EXCLUDED_FLEX;
    }

    /**
     * User 4 may change the secret and edit the parent, on page 1, but not its
     * translations at the root.
     */
    private function allowEditorToChange(int $parent, string $identifier): void
    {
        $pool = $this->getConnectionPool();
        $pool->getConnectionForTable('be_groups')->update('be_groups', ['tables_modify' => self::SYNCHRONISED, 'non_exclude_fields' => self::SYNCHRONISED . ':api_token', 'custom_options' => 'tx_nrvault:secret.rotate,tx_nrvault:secret.delete'], ['uid' => 31]);
        $pool->getConnectionForTable('sys_workspace')->update('sys_workspace', ['adminusers' => 'be_users_4'], ['uid' => 1]);
        $pool->getConnectionForTable('tx_nrvault_secret')->update('tx_nrvault_secret', ['owner_uid' => 4], ['identifier' => $identifier]);
        $pool->getConnectionForTable(self::SYNCHRONISED)->update(self::SYNCHRONISED, ['pid' => 1], ['uid' => $parent]);
    }

    /**
     * @return string the messages for the editor
     */
    private function clearAsEditor(int $parent, string $identifier): string
    {
        $this->setUpBackendUser(4);
        $GLOBALS['BE_USER']->setWorkspace(1);
        self::assertStringContainsString('without permission', $this->process([self::SYNCHRONISED => [$parent => ['api_token' => $this->submitted($identifier, '', '')]]]), 'Core refuses the translation');
        $messages = $this->flashMessages();
        $this->setUpBackendUser(1);

        return $messages;
    }

    private function addWorkspace(): void
    {
        $this->getConnectionPool()->getConnectionForTable('sys_workspace')->insert('sys_workspace', ['uid' => 1, 'pid' => 0, 'title' => 'Workspace']);
    }

    /**
     * @return array{int, string} uid and stored identifier
     */
    private function recordWithSecret(string $table): array
    {
        $dataHandler = GeneralUtility::makeInstance(DataHandler::class);
        $values      = ['pid' => 0, 'title' => 'Parent', 'sys_language_uid' => 0, $this->fieldOf($table) => $this->isFlex($table) ? $this->flex('the value') : 'the value'];
        self::assertSame('', $this->process([$table => ['NEW1' => $values + ($table === self::SYNCHRONISED_FLEX ? ['kind' => 'vault'] : [])]], [], $dataHandler));
        /** @phpstan-ignore property.internal */
        $uid = $dataHandler->substNEWwithIDs['NEW1'] ?? null;
        self::assertIsNumeric($uid);
        $identifier = $this->identifierOf($table, (int) $uid);
        self::assertNotSame('', $identifier);

        return [(int) $uid, $identifier];
    }

    /**
     * A row in another language that holds what $source holds. With $parent 0
     * it is no translation any more.
     */
    private function rowHolding(string $table, int $source, int $parent, string $state = '{"api_token":"custom","settings":"custom"}'): int
    {
        $field      = $this->fieldOf($table);
        $connection = $this->getConnectionPool()->getConnectionForTable($table);
        $value      = $connection->select([$field], $table, ['uid' => $source])->fetchOne();
        $connection->insert($table, ['pid' => 0, 'title' => 'Other', 'sys_language_uid' => 1, 'l10n_parent' => $parent, $field => $value]
            + ($table === self::SYNCHRONISED || $table === self::SYNCHRONISED_FLEX ? ['l10n_state' => $state, 'l10n_source' => $parent] : [])
            + ($table === self::SYNCHRONISED_FLEX ? ['kind' => 'vault'] : []));

        return (int) $connection->lastInsertId();
    }

    private function change(string $table, int $uid, string $identifier, string $value, string $checksum): void
    {
        $submitted = $this->submitted($identifier, $value, $checksum);
        self::assertSame('', $this->process([$table => [$uid => [$this->fieldOf($table) => $this->isFlex($table) ? $this->flex($submitted) : $submitted]]]));
    }

    /**
     * @return array<string, string>
     */
    private function submitted(string $identifier, string $value, string $checksum): array
    {
        return ['value' => $value, '_vault_identifier' => $identifier, '_vault_checksum' => $checksum];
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

    private function publish(int ...$uids): string
    {
        $commands = [];
        foreach ($uids as $uid) {
            $commands[self::SYNCHRONISED][$uid] = ['version' => ['action' => 'publish', 'swapWith' => $this->versionOf($uid)]];
        }

        $GLOBALS['BE_USER']->setWorkspace(0);

        return $this->process([], $commands);
    }

    /**
     * @param array<string, mixed> $dataMap
     * @param array<string, mixed> $commandMap
     *
     * @return string the errors the editor sees
     */
    private function process(array $dataMap, array $commandMap = [], ?DataHandler $dataHandler = null): string
    {
        $dataHandler ??= GeneralUtility::makeInstance(DataHandler::class);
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

    private function versionOf(int $liveUid): int
    {
        $uid = $this->getConnectionPool()->getConnectionForTable(self::SYNCHRONISED)->select(['uid'], self::SYNCHRONISED, ['t3ver_oid' => $liveUid, 't3ver_wsid' => 1])->fetchOne();
        self::assertIsNumeric($uid);

        return (int) $uid;
    }

    private function identifierOf(string $table, int $uid): string
    {
        $field = $this->fieldOf($table);
        $value = $this->getConnectionPool()->getConnectionForTable($table)->select([$field], $table, ['uid' => $uid])->fetchOne();
        $value = is_string($value) ? $value : '';

        return $this->isFlex($table) ? (preg_match('/[0-9a-f]{8}-[0-9a-f-]{27}/', $value, $match) === 1 ? $match[0] : '') : $value;
    }

    private function flashMessages(): string
    {
        $messages = [];
        foreach ($this->get(FlashMessageService::class)->getMessageQueueByIdentifier()->getAllMessages() as $message) {
            $messages[] = $message->getMessage();
        }

        return implode("\n", $messages);
    }
}
