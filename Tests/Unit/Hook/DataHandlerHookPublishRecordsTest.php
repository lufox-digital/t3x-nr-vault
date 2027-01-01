<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Unit\Hook;

use Netresearch\NrVault\Domain\Model\Secret;
use Netresearch\NrVault\Exception\ConcurrentModificationException;
use Netresearch\NrVault\Hook\DataHandlerHook;
use PHPUnit\Framework\Attributes\AllowMockObjectsWithoutExpectations;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use RuntimeException;
use Throwable;

/**
 * What the rows, the vault and the editor have after a publish, also after one
 * that failed.
 */
#[CoversClass(DataHandlerHook::class)]
#[AllowMockObjectsWithoutExpectations]
final class DataHandlerHookPublishRecordsTest extends DataHandlerHookRecordsTestCase
{
    /**
     * Publishing applies what the workspace recorded for each field of the
     * version: the live secret takes the value of the draft, which goes, or is
     * deleted where the workspace cleared the field. Nothing stays recorded.
     */
    #[Test]
    #[DataProvider('fieldOrders')]
    public function aPublishAppliesEveryRecordedChange(string $changed, string $cleared): void
    {
        $this->useTable();
        $this->dataHandler = $this->dataHandlerIn(3);
        $this->addRecord(1, [$changed => self::LIVE, $cleared => self::SECOND_LIVE]);
        $this->addVersion(11, 1, [$changed => self::DRAFT, $cleared => '', 'title' => 'Published']);
        $this->addVersion(14, 1, [$changed => self::LIVE, $cleared => self::SECOND_LIVE], 4);
        $this->addSecret(self::LIVE, 'live', 42);
        $this->addSecret(self::SECOND_LIVE, 'second-live');
        $this->addSecret(self::DRAFT, 'staged');
        $this->addDraftRecord(1, 11, self::DRAFT, self::LIVE, $changed);
        $this->addDraftRecord(1, 11, '', self::SECOND_LIVE, $cleared);
        $this->addDraftRecord(1, 14, self::OTHER, self::LIVE, $changed, 4);

        $this->publish(1, 11);

        self::assertSame(['Published', self::LIVE, ''], [$this->columnOf(1, 'title'), $this->columnOf(1, $changed), $this->columnOf(1, $cleared)]);
        self::assertSame([self::LIVE => self::PLAINTEXT . 'staged'], $this->vault);
        self::assertSame(42, $this->secrets[self::LIVE]->ownerUid);
        self::assertSame([self::LIVE, ''], [$this->columnOf(14, $changed), $this->columnOf(14, $cleared)], 'The version of the other workspace names no deleted secret');
        self::assertSame([['field' => $changed, 'draft' => self::OTHER, 'version' => '14']], $this->draftRecords(), 'What another workspace recorded stays');
        self::assertSame([], $this->log);
        self::assertCount(1, $this->flashMessages);
        self::assertStringContainsString('"' . $cleared . '"', $this->flashMessages[0]);
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function fieldOrders(): iterable
    {
        yield 'the first field is changed' => ['api_key', 'api_secret'];
        yield 'the first field is cleared' => ['api_secret', 'api_key'];
    }

    /**
     * Two changed fields, and two cleared ones, are all applied.
     */
    #[Test]
    #[DataProvider('kindsOfChanges')]
    public function aPublishAppliesTheSameKindOfChangeToEveryField(string $firstDraft, string $secondDraft): void
    {
        $this->useTable();
        $this->dataHandler = $this->dataHandlerIn(3);
        $this->addRecord(1, ['api_key' => self::LIVE, 'api_secret' => self::SECOND_LIVE]);
        $this->addVersion(11, 1, ['api_key' => $firstDraft, 'api_secret' => $secondDraft]);
        $this->addSecret(self::LIVE, 'live');
        $this->addSecret(self::SECOND_LIVE, 'second-live');
        foreach ([$firstDraft => 'staged', $secondDraft => 'second-staged'] as $draft => $value) {
            if ($draft !== '') {
                $this->addSecret($draft, $value);
            }
        }

        $this->addDraftRecord(1, 11, $firstDraft, self::LIVE);
        $this->addDraftRecord(1, 11, $secondDraft, self::SECOND_LIVE, 'api_secret');

        $this->publish(1, 11);

        self::assertSame($firstDraft === '' ? [] : [self::LIVE => self::PLAINTEXT . 'staged', self::SECOND_LIVE => self::PLAINTEXT . 'second-staged'], $this->vault);
        self::assertSame($firstDraft === '' ? ['', ''] : [self::LIVE, self::SECOND_LIVE], [$this->columnOf(1), $this->columnOf(1, 'api_secret')]);
        self::assertSame([], $this->draftRecords());
        self::assertSame([], $this->log);
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function kindsOfChanges(): iterable
    {
        yield 'changed' => [self::DRAFT, self::SECOND_DRAFT];
        yield 'cleared' => ['', ''];
    }

    /**
     * Versions of two records published by one command each, and a publish that
     * is nested in the other: what each workspace change recorded is applied.
     */
    #[Test]
    public function aPublishInsideAnotherOneKeepsTheChangeOfTheOuterOne(): void
    {
        $this->useStagedDraft();
        $this->addRecord(6, ['api_key' => self::SECOND_LIVE]);
        $this->addVersion(16, 6, ['api_key' => self::SECOND_DRAFT]);
        $this->addSecret(self::SECOND_LIVE, 'second-live');
        $this->addSecret(self::SECOND_DRAFT, 'second-staged');
        $this->addDraftRecord(6, 16, self::SECOND_DRAFT, self::SECOND_LIVE);

        $this->subject->processCmdmap_preProcess('version', self::TABLE, 1, ['action' => 'publish', 'swapWith' => 11], $this->dataHandler, false);
        $this->tables->rows[self::TABLE][1]['api_key'] = (string) $this->columnOf(11);
        unset($this->tables->rows[self::TABLE][11]);
        $this->publish(6, 16);

        self::assertSame(['staged', 'second-staged'], [$this->valueOf(self::LIVE), $this->valueOf(self::SECOND_LIVE)]);
        self::assertSame([], $this->draftRecords());
    }

    /**
     * The live record keeps its secret when the version holds something the
     * workspace did not record for it, or publishes a delete. What the version
     * held itself goes.
     *
     * @param array<string, string|null> $version
     * @param array{int, string}|null    $recorded version uid and live secret of the record
     */
    #[Test]
    #[DataProvider('versionsWithoutARecordedChange')]
    public function aPublishKeepsTheLiveSecretWhenNoChangeIsRecordedForTheVersion(array $version, ?array $recorded, ?string $reason): void
    {
        $this->useTable();
        $this->dataHandler = $this->dataHandlerIn(3);
        $this->addRecord(1, ['api_key' => self::LIVE]);
        $this->addVersion(11, 1, $version);
        $this->addSecret(self::LIVE, 'live');
        $this->addSecret(self::DRAFT, 'staged');
        $this->addSecret(self::SECOND_DRAFT, 'unrecorded');
        if ($recorded !== null) {
            $this->addDraftRecord(1, $recorded[0], self::DRAFT, $recorded[1]);
        }

        $this->publish(1, 11);

        self::assertSame(self::LIVE, $this->columnOf(1));
        self::assertSame('live', $this->valueOf(self::LIVE));
        self::assertSame($version['api_key'] === self::DRAFT ? null : 'staged', $this->valueOf(self::DRAFT));
        self::assertSame($version['api_key'] === self::SECOND_DRAFT ? null : 'unrecorded', $this->valueOf(self::SECOND_DRAFT));
        self::assertSame([], $this->draftRecords());
        self::assertCount($reason === null ? 0 : 1, $this->log);
        if ($reason !== null) {
            self::assertSame([1, 2, 1], [$this->log[0]['uid'], $this->log[0]['action'], $this->log[0]['error']]);
            self::assertStringContainsString('field "api_key"', $this->log[0]['message']);
            self::assertStringContainsString($reason, $this->log[0]['message']);
        }
    }

    /**
     * @return iterable<string, array{array<string, string|null>, array{int, string}|null, string|null}>
     */
    public static function versionsWithoutARecordedChange(): iterable
    {
        yield 'the field is empty' => [['api_key' => ''], null, null];
        yield 'it holds another secret' => [['api_key' => self::DRAFT], null, null];
        yield 'it holds the live secret' => [['api_key' => self::LIVE], null, null];
        yield 'the change is of another version' => [['api_key' => self::DRAFT], [12, self::LIVE], 'another version'];
        yield 'the change is of a secret the record held before' => [['api_key' => self::DRAFT], [11, self::OTHER], 'was replaced'];
        yield 'the change is another secret than it holds' => [['api_key' => self::SECOND_DRAFT], [11, self::LIVE], null];
        yield 'it publishes a delete' => [['api_key' => self::DRAFT, 't3ver_state' => '2'], [11, self::LIVE], null];
    }

    /**
     * A field the version left unchanged does not keep the change of the next
     * one from being applied.
     */
    #[Test]
    #[DataProvider('unchangedFields')]
    public function aPublishAppliesTheChangeAfterAnUnchangedField(string $unchanged): void
    {
        $this->useStagedDraft();
        foreach ([1, 11] as $uid) {
            $this->tables->rows[self::TABLE][$uid]['api_secret'] = $this->columnOf($uid);
            $this->tables->rows[self::TABLE][$uid]['api_key']    = $unchanged;
        }

        $this->tables->rows[self::DRAFTS] = [];
        $this->addDraftRecord(1, 11, self::DRAFT, self::LIVE, 'api_secret');
        $this->addSecret(self::OTHER, 'unchanged');

        $this->publish(1, 11);

        self::assertSame([$unchanged, self::LIVE], [$this->columnOf(1), $this->columnOf(1, 'api_secret')]);
        self::assertSame(['unchanged', 'staged'], [$this->valueOf(self::OTHER), $this->valueOf(self::LIVE)]);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function unchangedFields(): iterable
    {
        yield 'with the secret of the live record' => [self::OTHER];
        yield 'empty in both' => [''];
    }

    /**
     * The live secret cannot be changed while the version is published: it
     * stays as it is, and so does the staged copy, whose value is kept nowhere
     * else. The editor reads which change was not applied.
     */
    #[Test]
    #[DataProvider('vaultFailures')]
    public function aStagedChangeThatCannotBeAppliedStaysInTheVault(Throwable $failure): void
    {
        $this->useStagedDraft();
        $this->addRecord(2, ['api_key' => self::LIVE, 'l10n_parent' => '1']);
        $this->addVersion(12, 2, ['api_key' => self::DRAFT, 'l10n_parent' => '1']);
        $this->beforeVaultCall = static function (string $operation) use ($failure): void {
            if ($operation === 'rotate') {
                throw $failure;
            }
        };

        $this->publish(1, 11);

        self::assertSame(['live', 'staged'], [$this->valueOf(self::LIVE), $this->valueOf(self::DRAFT)]);
        self::assertSame([self::LIVE, self::LIVE], [$this->columnOf(1), $this->columnOf(12)], 'No row names the staged copy');
        self::assertCount(1, $this->log);
        self::assertSame([self::TABLE, 1, 2, 1], [$this->log[0]['table'], $this->log[0]['uid'], $this->log[0]['action'], $this->log[0]['error']]);
        self::assertStringContainsString('field "api_key"', $this->log[0]['message']);
        self::assertStringContainsString('The staged copy stays in the vault', $this->log[0]['message']);
    }

    /**
     * @return iterable<string, array{Throwable}>
     */
    public static function vaultFailures(): iterable
    {
        yield 'another write changed it' => [new ConcurrentModificationException('changed', 1799000050)];
        yield 'the vault fails' => [new RuntimeException('vault down', 1799000051)];
    }

    /**
     * The change is applied, but its staged copy cannot be deleted: the editor
     * reads that it is left.
     */
    #[Test]
    public function aStagedCopyThatCannotBeDeletedIsReported(): void
    {
        $this->useStagedDraft();
        $this->beforeVaultCall = static function (string $operation): void {
            if ($operation === 'delete') {
                throw new RuntimeException('vault down', 1799000052);
            }
        };

        $this->publish(1, 11);

        self::assertSame(['staged', 'staged'], [$this->valueOf(self::LIVE), $this->valueOf(self::DRAFT)]);
        $this->assertVaultErrorFor(1, 'api_key');
    }

    /**
     * Another write changed the live secret that the version clears: the live
     * record names the newer secret again, and the editor reads that the clear
     * was not applied.
     */
    #[Test]
    public function aPublishedClearKeepsASecretThatWasChangedMeanwhile(): void
    {
        $this->useStagedDraft(draft: '');
        $this->addRecord(6);
        $this->beforeVaultCall = static function (string $operation): void {
            if ($operation === 'delete') {
                throw new ConcurrentModificationException('changed', 1799000053);
            }
        };

        $this->publish(1, 11);

        self::assertSame([self::LIVE, ''], [$this->columnOf(1), $this->columnOf(6)]);
        self::assertSame('live', $this->valueOf(self::LIVE));
        self::assertSame([], $this->flashMessages);
        self::assertCount(1, $this->log);
        self::assertSame([self::TABLE, 1, 2, 1], [$this->log[0]['table'], $this->log[0]['uid'], $this->log[0]['action'], $this->log[0]['error']]);
        self::assertStringContainsString('field "api_key" was not applied', $this->log[0]['message']);
    }

    /**
     * The version of a record translated from the published one shares its
     * draft: it gets the live identifier, because the draft goes.
     */
    #[Test]
    public function aPublishedDraftIsReplacedInTheVersionOfARecordTranslatedFromTheRecord(): void
    {
        $this->useStagedDraft();
        $this->addRecord(2, ['l10n_source' => '1', 'l10n_parent' => '7']);
        $this->addVersion(12, 2, ['api_key' => self::DRAFT, 'l10n_source' => '1', 'l10n_parent' => '7']);

        $this->publish(1, 11);

        self::assertSame(self::LIVE, $this->columnOf(12));
        self::assertSame([self::LIVE => self::PLAINTEXT . 'staged'], $this->vault);
        self::assertSame([], $this->log);
    }

    /**
     * A version that moves the record is no delete: its change is applied.
     */
    #[Test]
    public function aPublishedMoveAppliesTheRecordedChange(): void
    {
        $this->useStagedDraft();
        $this->tables->rows[self::TABLE][11]['t3ver_state'] = '4';

        $this->publish(1, 11);

        self::assertSame([self::LIVE => self::PLAINTEXT . 'staged'], $this->vault);
    }

    /**
     * A translation that shares the secret is published after its default
     * record, which has applied the change already. The editor reads that a
     * change was dropped only when the translation's own one differs.
     */
    #[Test]
    #[DataProvider('changesOfATranslation')]
    public function aTranslationPublishedAfterItsParentReportsOnlyADifferentChange(string $held, string $value, bool $isReported): void
    {
        $this->useStagedDraft();
        $this->addRecord(2, ['api_key' => self::LIVE, 'l10n_parent' => '1']);
        $this->addVersion(12, 2, ['api_key' => $held, 'l10n_parent' => '1']);
        $this->addDraftRecord(2, 12, $held, self::LIVE);
        $this->addSecret($held, $value);

        $this->publish(1, 11);
        $this->publish(2, 12);

        self::assertSame([self::LIVE => self::PLAINTEXT . 'staged'], $this->vault);
        self::assertSame([self::LIVE, self::LIVE], [$this->columnOf(1), $this->columnOf(2)]);
        self::assertSame([], $this->draftRecords());
        self::assertCount($isReported ? 1 : 0, $this->log);
        if ($isReported) {
            self::assertSame(2, $this->log[0]['uid']);
            self::assertStringContainsString('field "api_key"', $this->log[0]['message']);
        }
    }

    /**
     * @return iterable<string, array{string, string, bool}>
     */
    public static function changesOfATranslation(): iterable
    {
        yield 'it holds the applied draft' => [self::DRAFT, 'staged', false];
        yield 'its own draft has the same value' => [self::OTHER, 'staged', false];
        yield 'its own draft has another value' => [self::OTHER, 'different', true];
    }

    /**
     * Another request rotated the live secret since the change was staged. In a
     * command map that applied nothing, the editor reads that it was dropped.
     */
    #[Test]
    public function aChangeStagedOverAnEarlierValueIsDroppedAndReported(): void
    {
        $this->useStagedDraft();
        $this->secrets[self::LIVE] = new Secret(identifier: self::LIVE, version: 2);

        $this->publish(1, 11);

        self::assertSame([self::LIVE => self::PLAINTEXT . 'live'], $this->vault);
        self::assertCount(1, $this->log);
        self::assertStringContainsString('field "api_key"', $this->log[0]['message']);
        self::assertStringContainsString('rotated', $this->log[0]['message']);
    }

    /**
     * The live secret was cleared after the change was staged: the draft is
     * dropped. A new secret, which the workspace did not stage over another
     * one, is published.
     */
    #[Test]
    #[DataProvider('stagedOverNothing')]
    public function aPublishOverAnEmptyLiveField(bool $isRecorded): void
    {
        $this->useTable();
        $this->dataHandler = $this->dataHandlerIn(3);
        $this->addRecord(1);
        $this->addRecord(6, ['api_key' => self::OTHER]);
        $this->addVersion(11, 1, ['api_key' => self::DRAFT, 'api_secret' => self::SECOND_DRAFT]);
        $this->addSecret(self::DRAFT, 'staged');
        $this->addSecret(self::SECOND_DRAFT, 'new');
        if ($isRecorded) {
            $this->addDraftRecord(1, 11, self::DRAFT, self::LIVE);
        }

        $this->publish(1, 11);

        self::assertSame([$isRecorded ? '' : self::DRAFT, self::SECOND_DRAFT], [$this->columnOf(1), $this->columnOf(1, 'api_secret')]);
        self::assertSame($isRecorded ? [self::SECOND_DRAFT] : [self::DRAFT, self::SECOND_DRAFT], array_keys($this->vault));
        self::assertSame(self::OTHER, $this->columnOf(6), 'Other records keep their secret');
        self::assertCount($isRecorded ? 1 : 0, $this->log);
        if ($isRecorded) {
            self::assertSame([self::TABLE, 1, 2, 1], [$this->log[0]['table'], $this->log[0]['uid'], $this->log[0]['action'], $this->log[0]['error']]);
            self::assertStringContainsString('field "api_key" was dropped', $this->log[0]['message']);
        }
    }

    /**
     * @return iterable<string, array{bool}>
     */
    public static function stagedOverNothing(): iterable
    {
        yield 'a change of a secret cleared since' => [true];
        yield 'a new secret' => [false];
    }

    /**
     * Core left the version in place: nothing is applied, the version holds its
     * change again, and the workspace still has it on record.
     */
    #[Test]
    public function aPublishCoreRefusedAppliesNothing(): void
    {
        $this->useStagedDraft();

        $this->command('version', 1, ['action' => 'publish', 'swapWith' => 11]);

        self::assertSame(self::DRAFT, $this->columnOf(11));
        self::assertSame(['live', 'staged'], [$this->valueOf(self::LIVE), $this->valueOf(self::DRAFT)]);
        self::assertSame([['field' => 'api_key', 'draft' => self::DRAFT, 'version' => '11']], $this->draftRecords());
        self::assertSame([], $this->log);
    }

    /**
     * The secret the version held was deleted while core refused the publish:
     * the version does not name it again.
     */
    #[Test]
    public function aRefusedPublishGivesTheVersionNoDeletedSecretBack(): void
    {
        $this->useStagedDraft();

        $this->command('version', 1, ['action' => 'publish', 'swapWith' => 11], function (): void {
            unset($this->secrets[self::DRAFT], $this->vault[self::DRAFT]);
        });

        self::assertSame(self::LIVE, $this->columnOf(11));
    }

    /**
     * A command that publishes nothing, or names no version of this record,
     * leaves the version and the vault as they are.
     *
     * @param array<string, mixed> $ctrl
     */
    #[Test]
    #[DataProvider('commandsThatPublishNoVersion')]
    public function aCommandThatPublishesNoVersionOfTheRecordChangesNothing(int|string $id, mixed $value, array $ctrl, bool $readsRows): void
    {
        $this->useStagedDraft();
        $this->addRecord(6, ['api_key' => self::OTHER]);
        $GLOBALS['TCA'] = [self::TABLE => ['ctrl' => $ctrl + ['versioningWS' => true, 'delete' => 'deleted']]];

        $this->subject->processCmdmap_preProcess('version', self::TABLE, $id, $value, $this->dataHandler, false);

        self::assertSame(self::DRAFT, $this->columnOf(11), 'The version is not prepared for a publish');
        self::assertSame($readsRows, $this->tables->reads !== []);

        $this->subject->processCmdmap_postProcess('version', self::TABLE, $id, $value, $this->dataHandler, false);

        self::assertSame(['live', 'staged'], [$this->valueOf(self::LIVE), $this->valueOf(self::DRAFT)]);
        self::assertCount(1, $this->draftRecords());
        self::assertSame([], $this->log);
    }

    /**
     * @return iterable<string, array{int|string, mixed, array<string, mixed>, bool}>
     */
    public static function commandsThatPublishNoVersion(): iterable
    {
        $publish = ['action' => 'publish', 'swapWith' => 11];

        yield 'no array' => [1, 'publish', [], false];
        yield 'another action' => [1, ['action' => 'setStage'] + $publish, [], false];
        yield 'no action' => [1, ['swapWith' => 11], [], false];
        yield 'no version' => [1, ['action' => 'publish'], [], false];
        yield 'a record that does not exist yet' => ['NEW1', $publish, [], false];
        yield 'a version in place of the live record' => [11, $publish, [], false];
        yield 'a table without workspaces' => [1, $publish, ['versioningWS' => false], false];
        yield 'a version of another record' => [6, $publish, [], true];
        yield 'a live record in place of the version' => [1, ['swapWith' => 6] + $publish, [], true];
        yield 'a version that does not exist' => [1, ['swapWith' => 99] + $publish, [], true];
    }

    /**
     * A publish that threw leaves the version with the live identifier. It gets
     * back what it held before a command that ends the version, and keeps the
     * prepared value under a command that another hook can run inside a publish.
     */
    #[Test]
    #[DataProvider('commandsAfterAPublishThatThrew')]
    public function aVersionWhosePublishThrewIsPutBackBeforeItEnds(string $command, int|string $id, mixed $value, bool $isPutBack): void
    {
        $this->useStagedDraft();
        $this->subject->processCmdmap_preProcess('version', self::TABLE, 1, ['action' => 'publish', 'swapWith' => 11], $this->dataHandler, false);
        self::assertSame(self::LIVE, $this->columnOf(11), 'The version is prepared for its publish');

        $this->subject->processCmdmap_preProcess($command, self::TABLE, $id, $value, $this->dataHandlerIn(3), false);

        self::assertSame($isPutBack ? self::DRAFT : self::LIVE, $this->columnOf(11));
    }

    /**
     * @return iterable<string, array{string, int|string, mixed, bool}>
     */
    public static function commandsAfterAPublishThatThrew(): iterable
    {
        yield 'discard of the version' => ['discard', 11, null, true];
        yield 'delete of the live record' => ['delete', 1, null, true];
        yield 'removal from the workspace' => ['version', 11, ['action' => 'clearWSID'], true];
        yield 'a version command without an action' => ['version', 11, 'flush', true];
        yield 'a publish that names it for another record' => ['version', 6, ['action' => 'publish', 'swapWith' => 11], true];
        yield 'a change of its stage' => ['version', 11, ['action' => 'setStage'], false];
        yield 'a change of its stage, as the version of another record' => ['version', 6, ['action' => 'setStage', 'swapWith' => 11], false];
        yield 'a new version' => ['version', 1, ['action' => 'new'], false];
        yield 'a command for another record' => ['discard', 6, null, false];
        yield 'a move' => ['move', 11, 1, false];
    }

    /**
     * The next command map of the same DataHandler puts the version back first.
     */
    #[Test]
    public function aVersionWhosePublishThrewIsPutBackByTheNextCommandMap(): void
    {
        $this->useStagedDraft();
        $this->subject->processCmdmap_preProcess('version', self::TABLE, 1, ['action' => 'publish', 'swapWith' => 11], $this->dataHandler, false);

        $this->subject->processCmdmap_beforeStart($this->dataHandler);

        self::assertSame(self::DRAFT, $this->columnOf(11));
    }
}
