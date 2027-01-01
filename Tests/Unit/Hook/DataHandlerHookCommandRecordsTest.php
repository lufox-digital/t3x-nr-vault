<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Unit\Hook;

use Netresearch\NrVault\Exception\AccessDeniedException;
use Netresearch\NrVault\Exception\SecretNotFoundException;
use Netresearch\NrVault\Hook\DataHandlerHook;
use PHPUnit\Framework\Attributes\AllowMockObjectsWithoutExpectations;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use RuntimeException;

use function array_intersect_key;
use function array_map;
use function array_values;
use function str_contains;

/**
 * What the rows, the vault and the editor have after a discard, a delete and a
 * copy.
 */
#[CoversClass(DataHandlerHook::class)]
#[AllowMockObjectsWithoutExpectations]
final class DataHandlerHookCommandRecordsTest extends DataHandlerHookRecordsTestCase
{
    /**
     * What the workspace recorded goes with every version one command discards.
     */
    #[Test]
    public function aCommandThatDiscardsTwoVersionsDropsWhatWasRecordedForBoth(): void
    {
        $this->useStagedDraft();
        $this->addRecord(6, ['api_key' => self::SECOND_LIVE]);
        $this->addVersion(16, 6, ['api_key' => self::SECOND_DRAFT]);
        $this->addSecret(self::SECOND_LIVE, 'second-live');
        $this->addSecret(self::SECOND_DRAFT, 'second-staged');
        $this->addDraftRecord(6, 16, self::SECOND_DRAFT, self::SECOND_LIVE);

        $this->command('version', 11, ['action' => 'clearWSID'], function (): void {
            foreach ([11, 16] as $uid) {
                $this->subject->processCmdmap_discardAction(self::TABLE, $uid, $this->tables->rows[self::TABLE][$uid]);
                unset($this->tables->rows[self::TABLE][$uid]);
            }
        });

        self::assertSame([], $this->draftRecords());
        self::assertSame([self::LIVE, self::SECOND_LIVE], array_keys($this->vault));
    }

    /**
     * A discard that core runs outside a command belongs to no DataHandler, also
     * not to one whose command has ended.
     */
    #[Test]
    public function aDiscardAfterTheCommandHasEndedIsNotCollected(): void
    {
        $this->useStagedDraft();
        $this->command('move', 6, 1);

        $this->subject->processCmdmap_discardAction(self::TABLE, 11, $this->tables->rows[self::TABLE][11]);
        unset($this->tables->rows[self::TABLE][11]);
        $this->command('move', 6, 1);

        self::assertSame('staged', $this->valueOf(self::DRAFT));
        self::assertCount(1, $this->draftRecords());
    }

    /**
     * The secrets of a record core deletes go with it: of each field, and also
     * of a hidden record. A secret that another record holds stays, and its
     * delete gate does not stop the command.
     *
     * @param array<string, string|null> $record
     * @param list<string>               $expectedSecrets
     * @param array<string, mixed>       $ctrl
     */
    #[Test]
    #[DataProvider('deletedRecords')]
    public function aDeletedRecordTakesItsOwnSecretsWithIt(array $record, array $ctrl, array $expectedSecrets): void
    {
        $this->useTable(ctrl: $ctrl);
        $this->addRecord(1, ['api_key' => self::OTHER]);
        $this->addRecord(5, $record);
        $this->addSecret(self::LIVE, 'live');
        $this->addSecret(self::SECOND_LIVE, 'second-live');
        $this->addSecret(self::OTHER, 'other');
        $this->beforeVaultCall = static function (string $operation, string $identifier): void {
            if ($identifier === self::OTHER) {
                throw AccessDeniedException::forIdentifier($identifier, 'refused');
            }
        };

        $isSoftDelete = ($ctrl['delete'] ?? 'deleted') !== '';
        if ($isSoftDelete) {
            $this->delete(5);
        } else {
            $this->command('delete', 5, null, function (): void {
                unset($this->tables->rows[self::TABLE][5]);
            });
        }

        self::assertSame($expectedSecrets, array_keys($this->vault));
        self::assertSame($isSoftDelete ? '1' : null, $this->tables->rows[self::TABLE][5]['deleted'] ?? null, 'The command was not cancelled');
        self::assertSame([], $this->log);
    }

    /**
     * @return iterable<string, array{array<string, string|null>, array<string, mixed>, list<string>}>
     */
    public static function deletedRecords(): iterable
    {
        yield 'two secrets' => [['api_key' => self::LIVE, 'api_secret' => self::SECOND_LIVE], [], [self::OTHER]];
        yield 'the first field is empty' => [['api_secret' => self::SECOND_LIVE], [], [self::LIVE, self::OTHER]];
        yield 'the first field is null' => [['api_key' => null, 'api_secret' => self::SECOND_LIVE], [], [self::LIVE, self::OTHER]];
        yield 'a hidden record' => [['api_key' => self::LIVE, 'hidden' => '1'], [], [self::SECOND_LIVE, self::OTHER]];
        yield 'a secret of another record beside its own' => [['api_key' => self::OTHER, 'api_secret' => self::SECOND_LIVE], [], [self::LIVE, self::OTHER]];
        yield 'a table core deletes rows of' => [['api_key' => self::LIVE], ['delete' => ''], [self::SECOND_LIVE, self::OTHER]];
    }

    /**
     * A record in the recycler keeps its secrets when it is deleted again: it
     * can come back.
     */
    #[Test]
    public function aRecordThatIsDeletedAlreadyKeepsItsSecrets(): void
    {
        $this->useTable();
        $this->addRecord(5, ['api_key' => self::LIVE, 'deleted' => '1']);
        $this->addSecret(self::LIVE, 'live');

        $this->delete(5);

        self::assertSame('live', $this->valueOf(self::LIVE));
        self::assertSame([], $this->vaultCalls);
    }

    /**
     * Only a delete asks whether the secrets of a record may be deleted.
     */
    #[Test]
    public function aCommandThatDeletesNothingAsksForNoRightToDelete(): void
    {
        $this->useTable();
        $this->addRecord(5, ['api_key' => self::LIVE]);
        $this->addSecret(self::LIVE, 'live');

        $this->command('move', 5, 1);

        self::assertSame([], $this->vaultCalls);
    }

    /**
     * Two deletes of one DataHandler are refused before core runs either: both
     * are cancelled, and each error names the record, the field and the
     * reference of its cause.
     */
    #[Test]
    public function everyRefusedDeleteIsCancelled(): void
    {
        $this->useTable();
        $this->addRecord(5, ['api_key' => self::LIVE, 'api_secret' => self::SECOND_LIVE]);
        $this->addRecord(6, ['api_secret' => self::OTHER]);
        $this->addSecret(self::LIVE, 'live');
        $this->addSecret(self::OTHER, 'other');
        $this->beforeVaultCall = static function (string $operation, string $identifier): never {
            throw AccessDeniedException::forIdentifier($identifier, 'refused');
        };

        foreach ([5, 6] as $uid) {
            $this->subject->processCmdmap_preProcess('delete', self::TABLE, $uid, null, $this->dataHandler, false);
        }

        foreach ([5 => 'api_key', 6 => 'api_secret'] as $uid => $field) {
            $isCancelled = false;
            $this->subject->processCmdmap('delete', self::TABLE, $uid, null, $isCancelled, $this->dataHandler, false);
            self::assertTrue($isCancelled);

            $entry      = $this->log[$uid - 5];
            $diagnostic = $this->diagnostics[$uid - 5];
            self::assertSame([self::TABLE, $uid, 3], [$entry['table'], $entry['uid'], $entry['action']]);
            self::assertStringContainsString('field "' . $field . '": ', $entry['message']);
            self::assertSame([self::TABLE, $field, $uid], [$diagnostic['table'] ?? null, $diagnostic['field'] ?? null, $diagnostic['uid'] ?? null]);
            self::assertIsString($diagnostic['reference'] ?? null);
            self::assertStringContainsString($diagnostic['reference'] . '. The record was preserved. No secret of this record was deleted.', $entry['message']);
        }

        self::assertSame(['live', 'other'], [$this->valueOf(self::LIVE), $this->valueOf(self::OTHER)]);
        self::assertSame(['assertDeletable ' . self::LIVE, 'assertDeletable ' . self::OTHER], $this->vaultCalls, 'The first refusal decides about a record');
    }

    /**
     * In a workspace core discards the version of a live record that is marked
     * as deleted already. Its secret goes with it, so its delete gate decides.
     */
    #[Test]
    #[DataProvider('deleteGates')]
    public function theSecretOfADiscardedDeletePlaceholderDecidesAboutTheDelete(bool $isRefused): void
    {
        $this->useTable();
        $this->dataHandler = $this->dataHandlerIn(3);
        $this->addRecord(1, ['api_key' => self::LIVE]);
        $this->addVersion(11, 1, ['api_key' => self::DRAFT, 't3ver_state' => '2']);

        self::assertSame($isRefused, $this->isDeleteCancelled(1, $isRefused, self::TABLE));
        self::assertSame(['assertDeletable ' . self::DRAFT], $this->vaultCalls);
    }

    /**
     * A record without vault fields whose inline children have some: core
     * discards the children with its workspace version and asks nobody, so the
     * hook asks for the secret of the child.
     *
     * @param array<string, mixed> $ctrl
     */
    #[Test]
    #[DataProvider('parentsOfInlineChildren')]
    public function theSecretOfADiscardedInlineChildDecidesAboutTheDelete(int $workspace, array $ctrl, string $type, bool $isRefused, bool $isCancelled): void
    {
        $this->useTable();
        $this->mockTcaSchemaForTable('tx_parent', ['children' => ['type' => 'inline']]);
        $GLOBALS['TCA']['tx_parent'] = [
            'ctrl'    => $ctrl + ['versioningWS' => true, 'delete' => 'deleted'],
            'columns' => ['children' => ['config' => ['type' => $type, 'foreign_table' => self::TABLE, 'foreign_field' => 'title']]],
        ];
        $this->dataHandler                   = $this->dataHandlerIn($workspace);
        $this->tables->rows['tx_parent'][20] = ['uid' => '20', 'deleted' => '0', 't3ver_oid' => '0', 't3ver_wsid' => '3', 't3ver_state' => '1'];
        $this->addVersion(21, 0, ['api_key' => self::DRAFT, 'title' => '20']);

        self::assertSame($isCancelled, $this->isDeleteCancelled(20, $isRefused, 'tx_parent'));
        if ($workspace === 0 || $ctrl !== [] || $type !== 'inline') {
            self::assertSame([], $this->tables->reads, 'Nothing is looked up for a table that reaches no secret');
        }
    }

    /**
     * @return iterable<string, array{int, array<string, mixed>, string, bool, bool}>
     */
    public static function parentsOfInlineChildren(): iterable
    {
        yield 'the secret may not be deleted' => [3, [], 'inline', true, true];
        yield 'the secret may be deleted' => [3, [], 'inline', false, false];
        yield 'in the live workspace' => [0, [], 'inline', true, false];
        yield 'a table without workspaces' => [3, ['versioningWS' => false], 'inline', true, false];
        yield 'a table without inline children' => [3, [], 'input', true, false];
    }

    /**
     * @return iterable<string, array{bool}>
     */
    public static function deleteGates(): iterable
    {
        yield 'it may not be deleted' => [true];
        yield 'it may be deleted' => [false];
    }

    /**
     * Each record a copy duplicated gets secrets of its own with the values of
     * the source, linked to the new record. The source is unchanged.
     *
     * @param array<string, string|null> $source
     */
    #[Test]
    #[DataProvider('copiedRecords')]
    public function everyDuplicatedRecordGetsItsOwnSecrets(array $source): void
    {
        $this->useTable();
        $this->mockTcaSchemaForTable('tx_plain', ['title' => ['type' => 'input']]);
        $this->addRecord(1, $source + ['api_secret' => self::SECOND_LIVE]);
        $this->addRecord(2, ['api_key' => self::OTHER]);
        $this->addRecord(5, $source + ['api_secret' => self::SECOND_LIVE]);
        $this->addRecord(6, ['api_key' => self::OTHER]);
        $this->addSecret(self::LIVE, 'live');
        $this->addSecret(self::SECOND_LIVE, 'second-live');
        $this->addSecret(self::OTHER, 'other');

        $this->command('copy', 1, 99, $this->duplicated(['tx_plain' => [1 => 7], self::TABLE => [1 => 5, 2 => 6]]));

        self::assertSame([$source['api_key'] ?? '', self::SECOND_LIVE, self::OTHER], [$this->columnOf(1) ?? '', $this->columnOf(1, 'api_secret'), $this->columnOf(2)]);
        $copied = [(string) $this->columnOf(5), (string) $this->columnOf(5, 'api_secret'), (string) $this->columnOf(6)];
        self::assertSame([$source['api_key'] === self::LIVE ? 'live' : null, 'second-live', 'other'], array_map($this->valueOf(...), $copied));
        self::assertNotContains(self::SECOND_LIVE, $copied);
        self::assertNotContains(self::OTHER, $copied);
        self::assertNotContains(self::LIVE, $copied);
        self::assertSame(
            ['table' => self::TABLE, 'field' => 'api_secret', 'uid' => 5, 'copied_from' => self::SECOND_LIVE],
            array_intersect_key($this->secrets[$copied[1]]->metadata, ['table' => 1, 'field' => 1, 'uid' => 1, 'copied_from' => 1]),
        );
        self::assertSame([], $this->log);
    }

    /**
     * @return iterable<string, array{array<string, string|null>}>
     */
    public static function copiedRecords(): iterable
    {
        yield 'two secrets' => [['api_key' => self::LIVE]];
        yield 'the first field is empty' => [['api_key' => '']];
        yield 'the first field is null' => [['api_key' => null]];
    }

    /**
     * Entries of core's map that name no pair of records copy nothing, and the
     * pairs beside them are copied.
     */
    #[Test]
    public function anEntryThatNamesNoCopyIsSkipped(): void
    {
        $this->useTable();
        $this->addRecord(1, ['api_key' => self::LIVE]);
        $this->addRecord(5, ['api_key' => self::LIVE]);
        $this->addRecord(6, ['api_key' => self::OTHER]);
        $this->addSecret(self::LIVE, 'live');
        $this->addSecret(self::OTHER, 'other');

        $this->command('copy', 1, 99, $this->duplicated([7 => [1 => 6], 'tx_none' => 'none', self::TABLE => ['NEW1' => 6, 0 => 6, 6 => 'NEW2', 1 => 5]]));

        self::assertSame([self::LIVE, self::OTHER], [$this->columnOf(1), $this->columnOf(6)]);
        self::assertNotSame(self::LIVE, $this->columnOf(5));
        self::assertSame('live', $this->valueOf((string) $this->columnOf(5)));
        self::assertCount(3, $this->vault);
    }

    /**
     * Core keeps its map after the copy: a later command of the same
     * DataHandler does not clone the secrets again.
     */
    #[Test]
    public function aLaterCommandDoesNotCopySecretsAgain(): void
    {
        $this->useTable();
        $this->addRecord(1, ['api_key' => self::LIVE]);
        $this->addRecord(5, ['api_key' => self::LIVE]);
        $this->addSecret(self::LIVE, 'live');
        $this->command('copy', 1, 99, $this->duplicated([self::TABLE => [1 => 5]]));
        $copied = $this->columnOf(5);

        $this->command('move', 5, 1);

        self::assertSame($copied, $this->columnOf(5));
        self::assertCount(2, $this->vault);
    }

    /**
     * A translation shares the secret of a field that cannot be translated. Any
     * other field, and the field of a plain copy, gets a secret of its own.
     */
    #[Test]
    #[DataProvider('duplicatesOfASharedField')]
    public function onlyATranslationKeepsTheSecretOfASharedField(string $parent, bool $isShared): void
    {
        $this->useTable(['api_key' => self::SHARED_FIELD, 'api_secret' => self::VAULT_FIELD]);
        $fields = ['api_key' => self::LIVE, 'api_secret' => self::SECOND_LIVE];
        $this->addRecord(1, $fields);
        $this->addRecord(5, $fields + ['l10n_parent' => $parent]);
        $this->addSecret(self::LIVE, 'live');
        $this->addSecret(self::SECOND_LIVE, 'second-live');

        $this->command('localize', 1, 2, $this->duplicated([self::TABLE => [1 => 5]]));

        self::assertSame($isShared, $this->columnOf(5) === self::LIVE);
        self::assertSame(['live', 'second-live'], [$this->valueOf((string) $this->columnOf(5)), $this->valueOf((string) $this->columnOf(5, 'api_secret'))]);
        self::assertNotSame(self::SECOND_LIVE, $this->columnOf(5, 'api_secret'));
    }

    /**
     * @return iterable<string, array{string, bool}>
     */
    public static function duplicatesOfASharedField(): iterable
    {
        yield 'a translation' => ['1', true];
        yield 'a copy' => ['0', false];
    }

    /**
     * A copy whose secrets cannot be cloned, or whose row cannot be written,
     * names no secret of the source, unless its fields cannot be emptied either.
     * The error names the record, the field, the reference of the cause, and
     * whether the fields could be emptied.
     */
    #[Test]
    #[DataProvider('copiesThatFail')]
    public function aCopyThatFailsSharesNoSecretWithItsSource(string $missingSecret, int $failingUpdates, string $field, string $identifier, bool $isEmptied): void
    {
        $this->useTable();
        $fields = ['api_key' => self::LIVE, 'api_secret' => self::SECOND_LIVE];
        $this->addRecord(1, $fields);
        $this->addRecord(5, $fields);
        $this->addSecret(self::LIVE, 'live');
        $this->addSecret(self::SECOND_LIVE, 'second-live');
        unset($this->vault[$missingSecret], $this->secrets[$missingSecret]);
        $sourceSecrets              = $this->vault;
        $this->tables->beforeUpdate = static function () use (&$failingUpdates): void {
            if ($failingUpdates-- > 0) {
                throw new RuntimeException('database down', 1799000030);
            }
        };

        $this->command('copy', 1, 99, $this->duplicated([self::TABLE => [1 => 5]]));

        self::assertSame($sourceSecrets, $this->vault, 'No clone is left behind');
        self::assertSame($isEmptied ? ['', ''] : array_values($fields), [$this->columnOf(5), $this->columnOf(5, 'api_secret')]);
        $this->assertVaultErrorFor(5, $field);
        self::assertSame(2, $this->log[0]['error']);
        self::assertSame($isEmptied, !str_contains($this->log[0]['message'], 'needs manual review'));
        self::assertSame([$field, $identifier], [$this->diagnostics[0]['field'] ?? null, $this->diagnostics[0]['identifier'] ?? null]);
        self::assertSame($missingSecret === '' ? RuntimeException::class : SecretNotFoundException::class, $this->diagnostics[0]['exceptionClass'] ?? null);
    }

    /**
     * @return iterable<string, array{string, int, string, string, bool}>
     */
    public static function copiesThatFail(): iterable
    {
        yield 'the secret of the first field is missing' => [self::LIVE, 0, 'api_key', self::LIVE, true];
        yield 'the secret of the second field is missing' => [self::SECOND_LIVE, 0, 'api_secret', self::SECOND_LIVE, true];
        yield 'the new identifiers cannot be written' => ['', 1, 'api_key', self::LIVE, true];
        yield 'the fields cannot be emptied either' => ['', 2, 'api_key', self::LIVE, false];
    }

    /**
     * A clone that cannot be deleted again stays in the vault. An administrator
     * finds it in the log.
     */
    #[Test]
    public function aCloneThatCannotBeDeletedAgainIsLogged(): void
    {
        $this->useTable();
        $fields = ['api_key' => self::LIVE, 'api_secret' => self::SECOND_LIVE];
        $this->addRecord(1, $fields);
        $this->addRecord(5, $fields);
        $this->addSecret(self::LIVE, 'live');
        $this->beforeVaultCall = static function (string $operation): void {
            if ($operation === 'delete') {
                throw new RuntimeException('vault down', 1799000031);
            }
        };

        $this->command('copy', 1, 99, $this->duplicated([self::TABLE => [1 => 5]]));

        self::assertSame(['', ''], [$this->columnOf(5), $this->columnOf(5, 'api_secret')]);
        self::assertCount(2, $this->vault);
        $clone = array_keys($this->vault)[1];
        self::assertSame(
            [self::TABLE, 'api_key', 5, $clone],
            [$this->diagnostics[0]['table'] ?? null, $this->diagnostics[0]['field'] ?? null, $this->diagnostics[0]['uid'] ?? null, $this->diagnostics[0]['identifier'] ?? null],
        );
    }

    /**
     * Another extension runs a copy inside a copy of the same DataHandler. The
     * values core copies are no typed secrets until the outer one ends.
     */
    #[Test]
    public function aCopyInsideACopyDoesNotEndTheOuterOne(): void
    {
        $this->useTable();
        $this->subject->processCmdmap_preProcess('copy', self::TABLE, 1, 99, $this->dataHandler, false);
        $this->subject->processCmdmap_preProcess('copy', self::TABLE, 2, 99, $this->dataHandler, false);

        $this->subject->processCmdmap_postProcess('copy', self::TABLE, 2, 99, $this->dataHandler, false);
        self::assertSame(['api_key' => '', 'api_secret' => ''], $this->fieldsCoreCopies(['api_key' => self::LIVE, 'api_secret' => self::SECOND_LIVE]));

        $this->subject->processCmdmap_postProcess('copy', self::TABLE, 1, 99, $this->dataHandler, false);
        self::assertMatchesRegularExpression(self::UUID_PATTERN, $this->fieldsCoreCopies(['api_key' => self::PLAINTEXT . 'typed'])['api_key'] ?? '');
    }

    /**
     * A copy whose clone step throws is over as well: a value written later is
     * a typed secret again.
     */
    #[Test]
    public function aCopyWhoseCloneStepThrowsIsOver(): void
    {
        $this->useTable();
        $this->addRecord(1, ['api_key' => self::LIVE]);
        $this->subject->processCmdmap_preProcess('copy', self::TABLE, 1, 99, $this->dataHandler, false);
        ($this->duplicated([self::TABLE => [1 => 5]]))();
        $this->tables->beforeRead = static function (): never {
            throw new RuntimeException('database down', 1799000032);
        };

        try {
            $this->subject->processCmdmap_postProcess('copy', self::TABLE, 1, 99, $this->dataHandler, false);
            self::fail('The failed lookup reaches core');
        } catch (RuntimeException $e) {
            self::assertSame(1799000032, $e->getCode());
        }

        self::assertMatchesRegularExpression(self::UUID_PATTERN, $this->fieldsCoreCopies(['api_key' => self::PLAINTEXT . 'typed'])['api_key'] ?? '');
    }
}
