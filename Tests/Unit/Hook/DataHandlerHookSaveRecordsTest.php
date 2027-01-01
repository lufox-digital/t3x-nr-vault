<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Unit\Hook;

use Netresearch\NrVault\Exception\AccessDeniedException;
use Netresearch\NrVault\Hook\DataHandlerHook;
use Netresearch\NrVault\Task\OrphanCleanupTask;
use PHPUnit\Framework\Attributes\AllowMockObjectsWithoutExpectations;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use RuntimeException;

use function array_map;

/**
 * What the rows, the vault and the editor have after a save.
 */
#[CoversClass(DataHandlerHook::class)]
#[AllowMockObjectsWithoutExpectations]
final class DataHandlerHookSaveRecordsTest extends DataHandlerHookRecordsTestCase
{
    /**
     * A scheduler task of a user without a uid belongs to nobody, not to a
     * user that exists.
     */
    #[Test]
    public function aCleanupTaskInsertedWithoutAUserUidHasNoCreator(): void
    {
        $record = ['tasktype' => OrphanCleanupTask::class];

        $this->subject->processDatamap_postProcessFieldArray('new', 'tx_scheduler_task', 'NEW1', $record, $this->dataHandler);

        self::assertSame(['tasktype' => OrphanCleanupTask::class, 'nr_vault_creator_uid' => 0], $record);
    }

    /**
     * What happens to one vault field does not decide about the next one of the
     * same record: its new secret is stored and the record names it.
     *
     * @param array<string, mixed>       $firstField
     * @param array<string, string|null> $record
     * @param array<string, mixed>       $submitted
     */
    #[Test]
    #[DataProvider('firstFieldsThatAreNotStored')]
    public function aFieldThatIsNotStoredDoesNotKeepTheNextOneFromBeingStored(array $firstField, array $record, array $submitted, int $workspace, ?string $expectedFirst): void
    {
        $this->useTable(['api_key' => $firstField, 'api_secret' => self::VAULT_FIELD]);
        $this->dataHandler = $this->dataHandlerIn($workspace);
        $this->addRecord(1, ['api_key' => self::LIVE]);
        $this->addRecord(2, $record);
        $this->addSecret(self::LIVE, 'live');
        $this->addSecret(self::OTHER, 'other');
        $this->addSecret(self::SECOND_LIVE, 'second-live');

        $this->save([2 => $submitted + ['api_secret' => self::typed('second')]]);

        $row = $workspace > 0 ? 3 : 2;
        self::assertSame($expectedFirst, $this->columnOf($row));
        $stored = (string) $this->columnOf($row, 'api_secret');
        self::assertMatchesRegularExpression(self::UUID_PATTERN, $stored);
        self::assertSame('second', $this->valueOf($stored));
        self::assertSame(['live', 'other', 'second-live'], [$this->valueOf(self::LIVE), $this->valueOf(self::OTHER), $this->valueOf(self::SECOND_LIVE)]);
    }

    /**
     * @return iterable<string, array{array<string, mixed>, array<string, string|null>, array<string, mixed>, int, string|null}>
     */
    public static function firstFieldsThatAreNotStored(): iterable
    {
        yield 'not submitted' => [self::VAULT_FIELD, [], [], 0, ''];
        yield 'left empty' => [self::VAULT_FIELD, [], ['api_key' => self::cleared('')], 0, ''];
        yield 'shared with the default record' => [self::SHARED_FIELD, ['l10n_parent' => '1'], ['api_key' => self::typed('ignored')], 0, self::LIVE];
        yield 'the identifier of the followed record' => [self::SYNCHRONISED_FIELD, ['l10n_parent' => '1', 'l10n_state' => self::FOLLOWS_PARENT], ['api_key' => self::LIVE], 0, self::LIVE];
        yield 'an identifier of another record' => [self::VAULT_FIELD, [], ['api_key' => self::typed('forged', self::OTHER)], 0, ''];
        yield 'an identifier of another record, in a workspace' => [self::VAULT_FIELD, ['api_key' => self::SECOND_LIVE], ['api_key' => self::typed('forged', self::OTHER)], 3, self::SECOND_LIVE];
        yield 'shared with an unrelated record, in a workspace' => [self::VAULT_FIELD, ['api_key' => self::LIVE], ['api_key' => self::typed('own', self::LIVE)], 3, self::LIVE];
    }

    /**
     * Two vault fields of one record: each new secret is stored for its field,
     * also when the first one cannot be stored.
     */
    #[Test]
    #[DataProvider('storeOutcomes')]
    public function everyFieldOfARecordGetsItsOwnSecret(bool $firstIsRefused): void
    {
        $this->useTable();
        $this->addRecord(1);
        $this->beforeVaultCall = static function (string $operation, string $identifier, string $value) use ($firstIsRefused): void {
            if ($firstIsRefused && $value === self::PLAINTEXT . 'first') {
                throw AccessDeniedException::forIdentifier($identifier, 'refused');
            }
        };

        $this->save([1 => ['api_key' => self::typed('first'), 'api_secret' => self::typed('second')]]);

        self::assertSame('second', $this->valueOf((string) $this->columnOf(1, 'api_secret')));
        if ($firstIsRefused) {
            self::assertSame('', $this->columnOf(1), 'The field names no secret that does not exist');
            $this->assertVaultErrorFor(1, 'api_key');
            self::assertSame('api_key', $this->diagnostics[0]['field'] ?? null);
            self::assertIsString($this->diagnostics[0]['identifier'] ?? null);
            self::assertMatchesRegularExpression(self::UUID_PATTERN, $this->diagnostics[0]['identifier']);
        } else {
            self::assertSame('first', $this->valueOf((string) $this->columnOf(1)));
            self::assertSame([], $this->log);
        }
    }

    /**
     * @return iterable<string, array{bool}>
     */
    public static function storeOutcomes(): iterable
    {
        yield 'both are stored' => [false];
        yield 'the first is refused' => [true];
    }

    /**
     * Core has created no record for the id, so the secret would belong to none.
     */
    #[Test]
    public function aRecordCoreDidNotCreateGetsNoSecret(): void
    {
        $this->useTable();
        $fields = ['api_key' => self::typed('new')];

        $this->subject->processDatamap_preProcessFieldArray($fields, self::TABLE, 'NEW1', $this->dataHandler);
        $this->subject->processDatamap_afterDatabaseOperations('new', self::TABLE, 'NEW1', $fields, $this->dataHandler);

        self::assertSame([], $this->vaultCalls);
        self::assertSame([], $this->log);
    }

    /**
     * Called without a DataHandler, the hook compares a submitted identifier
     * with the live row, never with a version of some workspace.
     */
    #[Test]
    public function withoutADataHandlerTheLiveRowDecides(): void
    {
        $this->useTable();
        $this->addRecord(1, ['api_key' => self::LIVE]);
        $this->addVersion(11, 1, ['api_key' => self::OTHER], 1);
        $fields = ['api_key' => self::typed('rotated', self::LIVE)];

        $this->subject->processDatamap_preProcessFieldArray($fields, self::TABLE, 1);

        self::assertSame(['api_key' => self::LIVE], $fields);
    }

    /**
     * The backend edits hidden records as well: a change of their secret is no
     * forged identifier.
     */
    #[Test]
    public function theSecretOfAHiddenRecordIsChanged(): void
    {
        $this->useTable();
        $this->addRecord(1, ['api_key' => self::LIVE, 'hidden' => '1']);
        $this->addSecret(self::LIVE, 'live');

        $this->save([1 => ['api_key' => self::typed('rotated', self::LIVE)]]);

        self::assertSame(self::LIVE, $this->columnOf(1));
        self::assertSame('rotated', $this->valueOf(self::LIVE));
        self::assertSame([], $this->log);
    }

    /**
     * A lookup that fails proves nothing: the submitted value is left out, the
     * stored secret stays, and the editor reads which field is meant.
     *
     * @param array<string, mixed> $submitted
     */
    #[Test]
    #[DataProvider('savesWhoseLookupFails')]
    public function aFieldWhoseStoredSecretCannotBeReadIsNotChanged(array $submitted, int $workspace): void
    {
        $this->useTable(ctrl: ['transOrigPointerField' => '', 'translationSource' => '']);
        $this->addRecord(1, ['api_key' => self::LIVE]);
        $this->addSecret(self::LIVE, 'live');
        $this->dataHandler        = $this->dataHandlerIn($workspace);
        $this->tables->beforeRead = static function (): never {
            throw new RuntimeException('database down', 1799000010);
        };
        $fields = ['title' => 'Changed', 'api_key' => $submitted];

        $this->subject->processDatamap_preProcessFieldArray($fields, self::TABLE, 1, $this->dataHandler);

        self::assertSame(['title' => 'Changed'], $fields);
        $this->assertVaultErrorFor(1, 'api_key');
        self::assertMatchesRegularExpression('/^Vault error: \S.* reference [0-9a-f]{16}\. \S/', $this->log[0]['message']);
        self::assertSame('live', $this->valueOf(self::LIVE));
    }

    /**
     * @return iterable<string, array{array<string, mixed>, int}>
     */
    public static function savesWhoseLookupFails(): iterable
    {
        yield 'a change' => [self::typed('rotated', self::LIVE), 0];
        yield 'a clear' => [self::cleared(self::LIVE), 0];
        yield 'a change in a workspace' => [self::typed('rotated', self::LIVE), 3];
    }

    /**
     * The form's clear control and a new value replace the stored secret. Where
     * that cannot be read, the new value is saved, nothing is deleted, and the
     * editor reads which field can have left a secret behind.
     */
    #[Test]
    public function aReplacedSecretThatCannotBeLookedUpStaysAndIsReported(): void
    {
        $this->useTable(ctrl: ['transOrigPointerField' => '', 'translationSource' => '']);
        $this->addRecord(1, ['api_key' => self::LIVE]);
        $this->addSecret(self::LIVE, 'live');
        $this->tables->beforeRead = static function (string $table, array $columns): void {
            if ($columns === ['api_key']) {
                throw new RuntimeException('database down', 1799000011);
            }
        };

        $this->save([1 => ['api_key' => ['_vault_checksum' => ''] + self::typed('retyped', self::LIVE)]]);

        self::assertSame('retyped', $this->valueOf((string) $this->columnOf(1)));
        self::assertSame('live', $this->valueOf(self::LIVE));
        $this->assertVaultErrorFor(1, 'api_key');
    }

    /**
     * With allowLanguageSynchronization core hands the value the default record
     * submits on to each translation that follows it, and with it the default
     * record's identifier. The translation accepts that identifier, which it
     * does not store itself, only under these conditions.
     *
     * @param array<string, string|null>             $translation
     * @param array<string, mixed>                   $fields      submitted for the translation beside the field
     * @param array<int, array<string, string|null>> $versions    version uid => columns
     */
    #[Test]
    #[DataProvider('identifiersHandedOnToATranslation')]
    public function aTranslationAcceptsTheIdentifierOfTheRecordItFollows(array $translation, array $fields, bool $parentIsSaved, int $workspace, array $versions, bool $isAccepted): void
    {
        $this->useTable(['api_key' => self::SYNCHRONISED_FIELD]);
        $this->dataHandler = $this->dataHandlerIn($workspace);
        $this->addRecord(1, $workspace > 0 ? [] : ['api_key' => self::LIVE]);
        $this->addRecord(2, $translation + ['l10n_parent' => '1']);
        $this->addRecord(8, ['api_key' => self::OTHER]);
        if ($workspace > 0) {
            $this->addVersion(11, 1, ['api_key' => self::LIVE]);
        }

        foreach ($versions as $uid => $columns) {
            $this->addVersion($uid, 2, $columns + ['l10n_parent' => '1']);
        }

        $this->addSecret(self::LIVE, 'live');
        $this->addSecret(self::OTHER, 'other');
        $submitted = ['api_key' => self::typed('rotated', self::LIVE)];

        $this->save(($parentIsSaved ? [1 => $submitted] : []) + [8 => ['api_key' => self::typed('other', self::OTHER)], 2 => $submitted + $fields]);

        $row = $workspace > 0 ? 12 : 2;
        if ($isAccepted) {
            self::assertSame(self::LIVE, $this->columnOf($row));
            self::assertSame([], $this->log);
        } else {
            self::assertSame('', $this->columnOf($row));
            self::assertCount(1, $this->log);
            self::assertSame([$row === 12 ? 2 : $row, 1], [$this->log[0]['uid'], $this->log[0]['error']]);
            self::assertStringContainsString('field "api_key"', $this->log[0]['message']);
        }
    }

    /**
     * @return iterable<string, array{array<string, string|null>, array<string, mixed>, bool, int, array<int, array<string, string|null>>, bool}>
     */
    public static function identifiersHandedOnToATranslation(): iterable
    {
        $follows = ['l10n_state' => self::FOLLOWS_PARENT];
        $own     = ['l10n_state' => self::HAS_OWN_VALUE];

        yield 'it follows the record, which is saved too' => [$follows, [], true, 0, [], true];
        yield 'with the state it has' => [$follows, $follows, true, 0, [], true];
        yield 'with the state it has, written differently' => [$follows, ['l10n_state' => '{ "api_key": "parent" }'], true, 0, [], true];
        yield 'with the state it has, in another order' => [['l10n_state' => '{"api_key":"parent","title":"custom"}'], ['l10n_state' => '{"title":"custom","api_key":"parent"}'], true, 0, [], true];
        yield 'with a state it does not have' => [$follows, $own, true, 0, [], false];
        yield 'the record is not saved' => [$follows, [], false, 0, [], false];
        yield 'it has a value of its own' => [$own, [], true, 0, [], false];
        yield 'it has no state' => [[], [], true, 0, [], false];
        yield 'its state cannot be read' => [['l10n_state' => 'parent'], [], true, 0, [], false];
        yield 'it follows no record' => [$follows + ['l10n_parent' => '0'], [], true, 0, [], false];
        yield 'its version follows the record' => [$own, [], true, 3, [12 => $follows], true];
        yield 'its version has a value of its own' => [$follows, [], true, 3, [12 => $own], false];
    }

    /**
     * A table without workspace support has no t3ver_* columns to read.
     */
    #[Test]
    public function aTranslationOfATableWithoutWorkspacesFollowsItsParent(): void
    {
        $this->useTable(['api_key' => self::SYNCHRONISED_FIELD], ['versioningWS' => false]);
        $this->addRecord(1, ['api_key' => self::LIVE]);
        $this->addRecord(2, ['l10n_parent' => '1', 'l10n_state' => self::FOLLOWS_PARENT]);
        foreach ([1, 2] as $uid) {
            unset($this->tables->rows[self::TABLE][$uid]['t3ver_wsid'], $this->tables->rows[self::TABLE][$uid]['t3ver_oid']);
        }

        $this->addSecret(self::LIVE, 'live');
        $submitted = ['api_key' => self::typed('rotated', self::LIVE)];

        $this->save([1 => $submitted, 2 => $submitted]);

        self::assertSame(self::LIVE, $this->columnOf(2));
        self::assertSame('rotated', $this->valueOf(self::LIVE));
        self::assertSame([], $this->log);
    }

    /**
     * Core copies the stored identifier of the followed record as a plain
     * string. It is taken over as the identifier it is, and the secret the
     * translation held alone goes.
     *
     * @param array<string, mixed> $field
     * @param list<string>         $expectedSecrets
     */
    #[Test]
    #[DataProvider('plainStringsForATranslation')]
    public function aPlainStringIsAnIdentifierOnlyWhenTheFollowedRecordStoresIt(array $field, string $stored, string $submitted, bool $isIdentifier, array $expectedSecrets): void
    {
        $this->useTable(['api_key' => $field]);
        $this->addRecord(1, ['api_key' => self::LIVE]);
        $this->addRecord(2, ['api_key' => $stored, 'l10n_parent' => '1', 'l10n_state' => self::FOLLOWS_PARENT]);
        $this->addSecret(self::LIVE, 'live');
        $this->addSecret(self::OTHER, 'other');

        $this->save([2 => ['api_key' => $submitted]]);

        if ($isIdentifier) {
            self::assertSame($submitted, $this->columnOf(2));
            self::assertSame($expectedSecrets, array_keys($this->secrets));
        } else {
            self::assertNotSame($submitted, $this->columnOf(2));
            self::assertSame($submitted, $this->vault[(string) $this->columnOf(2)] ?? null);
        }
    }

    /**
     * @return iterable<string, array{array<string, mixed>, string, string, bool, list<string>}>
     */
    public static function plainStringsForATranslation(): iterable
    {
        yield 'the identifier, the field is empty' => [self::SYNCHRONISED_FIELD, '', self::LIVE, true, [self::LIVE, self::OTHER]];
        yield 'the identifier it holds already' => [self::SYNCHRONISED_FIELD, self::LIVE, self::LIVE, true, [self::LIVE, self::OTHER]];
        yield 'the identifier, instead of its own secret' => [self::SYNCHRONISED_FIELD, self::OTHER, self::LIVE, true, [self::LIVE]];
        yield 'a typed value' => [self::SYNCHRONISED_FIELD, '', self::PLAINTEXT . 'typed', false, []];
        yield 'the identifier, typed for a field that follows no record' => [self::VAULT_FIELD, '', self::LIVE, false, []];
    }

    /**
     * A clear on the live record deletes the secret. The translations and the
     * workspace versions that hold it are emptied, in every workspace, and the
     * editor reads which ones.
     */
    #[Test]
    public function aClearedSecretIsNamedByNoTranslationAndNoVersionAnyMore(): void
    {
        $this->useTable();
        $this->tables->rows['sys_workspace'] = [3 => ['uid' => '3', 'title' => 'Spring'], 4 => ['uid' => '4', 'title' => ''], 5 => ['uid' => '5', 'title' => 'Board']];
        $this->closedWorkspaces              = [5];
        $this->addRecord(1, ['api_key' => self::LIVE]);
        $this->addRecord(2, ['api_key' => self::LIVE, 'l10n_parent' => '1', 'hidden' => '1']);
        $this->addRecord(6, ['api_key' => self::OTHER]);
        $this->addVersion(11, 1, ['api_key' => self::LIVE, 'hidden' => '1']);
        $this->addVersion(12, 2, ['api_key' => self::LIVE, 'l10n_parent' => '1'], 4);
        $this->addVersion(13, 0, ['api_key' => self::LIVE, 'l10n_parent' => '1']);
        $this->addVersion(14, 1, ['api_key' => self::LIVE], 5);
        $this->addVersion(15, 1, ['api_key' => self::DRAFT], 4);
        foreach ([self::LIVE, self::OTHER, self::DRAFT] as $identifier) {
            $this->addSecret($identifier, 'any');
        }

        $this->save([1 => ['api_key' => self::cleared(self::LIVE)]]);

        self::assertSame([self::OTHER, self::DRAFT], array_keys($this->secrets));
        self::assertSame(
            [1 => '', 2 => '', 6 => self::OTHER, 11 => '', 12 => '', 13 => '', 14 => '', 15 => self::DRAFT],
            array_map(static fn (array $row): ?string => $row['api_key'], $this->tables->rows[self::TABLE]),
        );
        self::assertSame([], $this->log);
        self::assertCount(2, $this->flashMessages);
        self::assertStringContainsString('secret of field "api_key" was deleted', $this->flashMessages[0]);
        self::assertStringContainsString('workspace "Spring", record tx_test:1;', $this->flashMessages[0]);
        self::assertStringContainsString('workspace "#4", record tx_test:2;', $this->flashMessages[0]);
        self::assertStringContainsString('workspace "Spring", record tx_test:13;', $this->flashMessages[0]);
        self::assertStringContainsString('1 version(s) in workspaces you cannot access', $this->flashMessages[0]);
        self::assertStringNotContainsString('Board', $this->flashMessages[0]);
        self::assertStringContainsString('1 translation(s)', $this->flashMessages[1]);
    }

    /**
     * A version that became a translation of the record in its workspace is
     * reached as well, and with no closed workspace none is mentioned.
     */
    #[Test]
    public function aClearReachesAVersionThatNamesTheRecordAsItsParent(): void
    {
        $this->useTable();
        $this->addRecord(1, ['api_key' => self::LIVE]);
        $this->addRecord(2);
        $this->addVersion(12, 2, ['api_key' => self::LIVE, 'l10n_parent' => '1']);
        $this->addSecret(self::LIVE, 'live');

        $this->save([1 => ['api_key' => self::cleared(self::LIVE)]]);

        self::assertSame('', $this->columnOf(12));
        self::assertCount(1, $this->flashMessages);
        self::assertStringNotContainsString('cannot access', $this->flashMessages[0]);
    }

    /**
     * A record translated from this one, but with another parent, holds the
     * secret on its own account.
     */
    #[Test]
    public function aClearKeepsTheSecretForAVersionWithAnotherParent(): void
    {
        $this->useTable();
        $this->addRecord(1, ['api_key' => self::LIVE]);
        $this->addRecord(2, ['l10n_source' => '1', 'l10n_parent' => '7']);
        $this->addVersion(12, 2, ['api_key' => self::LIVE, 'l10n_source' => '1', 'l10n_parent' => '7']);
        $this->addSecret(self::LIVE, 'live');

        $this->save([1 => ['api_key' => self::cleared(self::LIVE)]]);

        self::assertSame(['', self::LIVE], [$this->columnOf(1), $this->columnOf(12)]);
        self::assertSame('live', $this->valueOf(self::LIVE));
        self::assertSame([], $this->flashMessages);
    }

    /**
     * A table without a translation pointer: the clear reaches the versions of
     * the record itself.
     */
    #[Test]
    public function aClearReachesTheVersionsOfARecordThatCannotBeTranslated(): void
    {
        $this->useTable(ctrl: ['transOrigPointerField' => '', 'translationSource' => '']);
        $this->addRecord(1, ['api_key' => self::LIVE]);
        $this->addVersion(11, 1, ['api_key' => self::LIVE]);
        $this->addSecret(self::LIVE, 'live');

        $this->save([1 => ['api_key' => self::cleared(self::LIVE)]]);

        self::assertSame(['', ''], [$this->columnOf(1), $this->columnOf(11)]);
        self::assertSame([], $this->secrets);
        self::assertSame([], $this->log);
    }

    /**
     * The versions are emptied before the notice about them is built: when that
     * fails, the editor reads that they were emptied.
     */
    #[Test]
    public function aNoticeThatCannotBeBuiltIsReplacedByAnError(): void
    {
        $this->useTable();
        $this->addRecord(1, ['api_key' => self::LIVE]);
        $this->addVersion(11, 1, ['api_key' => self::LIVE]);
        $this->addSecret(self::LIVE, 'live');
        $this->tables->beforeRead = static function (string $table): void {
            if ($table === 'sys_workspace') {
                throw new RuntimeException('database down', 1799000041);
            }
        };

        $this->save([1 => ['api_key' => self::cleared(self::LIVE)]]);

        self::assertSame('', $this->columnOf(11));
        self::assertSame([], $this->flashMessages);
        self::assertCount(1, $this->log);
        self::assertStringContainsString('The secret was deleted and the workspace versions that held it were emptied', $this->log[0]['message']);
    }

    /**
     * What a run that threw has cleared does not reach the next run of the same
     * DataHandler.
     */
    #[Test]
    public function aClearOfARunThatThrewEmptiesNoTranslationLater(): void
    {
        $this->useTable();
        $this->addRecord(1, ['api_key' => self::LIVE]);
        $this->addRecord(2, ['api_key' => self::LIVE, 'l10n_parent' => '1']);
        $this->addSecret(self::LIVE, 'live');
        $this->saveRecord(1, ['api_key' => self::cleared(self::LIVE)]);
        self::assertSame('', $this->columnOf(1));

        $this->save([1 => ['title' => 'Later']]);

        self::assertSame(self::LIVE, $this->columnOf(2));
        self::assertSame([], $this->flashMessages);
    }

    /**
     * A former translation holds the secret of the record too. A change on one
     * of them leaves the secret of the other as it is.
     *
     * @param array<string, mixed> $submitted
     */
    #[Test]
    #[DataProvider('changesOfASharedSecret')]
    public function aChangeOfASharedSecretStaysWithTheRecord(array $submitted, ?string $expectedValue): void
    {
        $this->useTable();
        $this->addRecord(1, ['api_key' => self::LIVE]);
        $this->addRecord(6, ['api_key' => self::LIVE]);
        $this->addVersion(11, 1, ['api_key' => self::LIVE]);
        $this->addVersion(16, 6, ['api_key' => self::LIVE]);
        $this->addVersion(17, 0, ['api_key' => self::LIVE, 'l10n_parent' => '1']);
        $this->addSecret(self::LIVE, 'shared');

        $this->save([1 => ['api_key' => $submitted]]);

        $identifier = (string) $this->columnOf(1);
        self::assertNotSame(self::LIVE, $identifier);
        self::assertSame($expectedValue, $this->valueOf($identifier));
        self::assertSame('shared', $this->valueOf(self::LIVE));
        self::assertSame([self::LIVE, self::LIVE, self::LIVE], [$this->columnOf(6), $this->columnOf(16), $this->columnOf(17)]);
        self::assertSame([], $this->log);
        self::assertSame($expectedValue === null ? '' : self::LIVE, $this->columnOf(11), 'Only a clear empties the version of the record');
        self::assertCount($expectedValue === null ? 1 : 0, $this->flashMessages);
        if ($expectedValue === null) {
            self::assertStringContainsString('ield "api_key" was cleared', $this->flashMessages[0]);
            self::assertStringContainsString('record tx_test:1)', $this->flashMessages[0]);
        }
    }

    /**
     * @return iterable<string, array{array<string, mixed>, string|null}>
     */
    public static function changesOfASharedSecret(): iterable
    {
        yield 'a new value' => [self::typed('own', self::LIVE), 'own'];
        yield 'a clear' => [self::cleared(self::LIVE), null];
    }

    /**
     * In a workspace such a change would reach the other record when it is
     * published: it is refused, and the editor reads for which field.
     */
    #[Test]
    public function aChangeOfASharedSecretIsRefusedInAWorkspace(): void
    {
        $this->useTable();
        $this->dataHandler = $this->dataHandlerIn(3);
        $this->addRecord(1, ['api_key' => self::LIVE]);
        $this->addRecord(6, ['api_key' => self::LIVE]);
        $this->addSecret(self::LIVE, 'shared');

        $this->save([1 => ['title' => 'Changed', 'api_key' => self::typed('own', self::LIVE)]]);

        self::assertSame(['Changed', self::LIVE], [$this->columnOf(7, 'title'), $this->columnOf(7)]);
        self::assertSame([self::LIVE => self::PLAINTEXT . 'shared'], $this->vault);
        self::assertCount(1, $this->log);
        self::assertSame([self::TABLE, 1, 2, 1], [$this->log[0]['table'], $this->log[0]['uid'], $this->log[0]['action'], $this->log[0]['error']]);
        self::assertStringContainsString('field "api_key" was not saved', $this->log[0]['message']);
    }

    /**
     * A record gets a secret of its own instead of the shared one. The
     * translation that follows it shares the new secret with it.
     */
    #[Test]
    public function aTranslationFollowsItsParentToTheNewSecret(): void
    {
        $this->useTable(['api_key' => self::SYNCHRONISED_FIELD]);
        $this->addRecord(1, ['api_key' => self::LIVE]);
        $this->addRecord(2, ['api_key' => self::LIVE, 'l10n_parent' => '1', 'l10n_state' => self::FOLLOWS_PARENT]);
        $this->addRecord(6, ['api_key' => self::LIVE]);
        $this->addSecret(self::LIVE, 'shared');
        $submitted = ['api_key' => self::typed('own', self::LIVE)];

        $this->save([1 => $submitted, 2 => $submitted]);

        $own = (string) $this->columnOf(1);
        self::assertSame('own', $this->valueOf($own));
        self::assertSame([$own, self::LIVE], [$this->columnOf(2), $this->columnOf(6)]);
        self::assertSame('shared', $this->valueOf(self::LIVE));
        self::assertCount(2, $this->vault);
        self::assertSame([], $this->log);
    }
}
