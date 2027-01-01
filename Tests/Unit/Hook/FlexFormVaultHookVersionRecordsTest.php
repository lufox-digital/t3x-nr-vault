<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Unit\Hook;

use Netresearch\NrVault\Domain\Dto\SecretRecordLink;
use Netresearch\NrVault\Exception\VaultException;
use Netresearch\NrVault\Hook\FlexFormVaultHook;
use Netresearch\NrVault\Hook\PreparedVersionRows;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;

/**
 * What the rows, the vault and the editor have after a discard and a publish.
 */
#[CoversClass(FlexFormVaultHook::class)]
final class FlexFormVaultHookVersionRecordsTest extends FlexFormVaultHookRecordsTestCase
{
    // ---- Discard ----

    #[Test]
    public function aDiscardDeletesTheSecretsOfEveryColumnOfTheVersion(): void
    {
        $this->addVersionToDiscard(['flex_a' => $this->flex(['token' => self::FIRST]), 'flex_b' => $this->flex(['token' => self::SECOND])]);
        $this->link(self::FIRST, 20);
        $this->link(self::SECOND, 10, ['flexField' => 'flex_b']);

        $this->discard(20);

        self::assertSame([], $this->secrets);
        self::assertSame([], $this->editorLog);
    }

    #[Test]
    public function aColumnWithoutADataStructureKeepsItsSecretAndTheNextOneIsDiscarded(): void
    {
        $this->withoutStructure = ['flex_a'];
        $this->addVersionToDiscard(['flex_a' => $this->flex(['token' => self::FIRST]), 'flex_b' => $this->flex(['token' => self::SECOND])]);
        $this->link(self::FIRST, 20);
        $this->link(self::SECOND, 20, ['flexField' => 'flex_b']);

        $this->discard(20);

        self::assertSame([self::FIRST], array_keys($this->secrets));
        $this->assertServerLogNames(0, ['table' => self::TABLE, 'flexField' => 'flex_a', 'uid' => 20]);
        $this->assertEditorWasTold(20, 2, 1, $this->referenceOf(0));
    }

    /**
     * @return iterable<string, array{array<string, mixed>, array<string, mixed>}>
     */
    public static function linksOfOtherSecrets(): iterable
    {
        $versionOfALiveRecord = ['t3ver_oid' => '10'];
        yield 'from another source' => [$versionOfALiveRecord, ['source' => SecretRecordLink::SOURCE_TCA_FIELD]];
        yield 'of another table' => [$versionOfALiveRecord, ['table' => 'tx_other']];
        yield 'of another column' => [$versionOfALiveRecord, ['flexField' => 'flex_b']];
        yield 'without a uid' => [$versionOfALiveRecord, ['uid' => null]];
        yield 'of another record, for a version without a live record' => [['t3ver_oid' => '0'], ['uid' => 0]];
        yield 'of another record, for a version whose live uid is not read' => [['t3ver_oid' => null], ['uid' => 1]];
    }

    /**
     * @param array<string, mixed> $version
     * @param array<string, mixed> $link
     */
    #[Test]
    #[DataProvider('linksOfOtherSecrets')]
    public function aDiscardKeepsASecretWhoseLinkDoesNotNameTheVersion(array $version, array $link): void
    {
        $this->addVersionToDiscard(['flex_a' => $this->flex(['token' => self::FIRST]), ...$version]);
        $this->link(self::FIRST, 20, $link);

        $this->discard(20);

        self::assertSame([self::FIRST], array_keys($this->secrets));
        $this->assertEditorWasTold(20, 2, 4, 'field "flex_a"');
    }

    #[Test]
    public function aDiscardedRowWithoutAUidIsNotHandled(): void
    {
        $this->addVersionToDiscard(['uid' => null, 'flex_a' => $this->flex(['token' => self::FIRST])]);
        $this->link(self::FIRST, 20);

        $this->discard(20);

        self::assertSame([self::FIRST], array_keys($this->secrets));
        self::assertSame([], $this->editorLog);
    }

    #[Test]
    public function aDiscardAfterTheCommandEndedIsNotSettledByALaterCommand(): void
    {
        $this->addVersionToDiscard(['flex_a' => $this->flex(['token' => self::FIRST])]);
        $this->link(self::FIRST, 20);
        $this->beginCommand($this->dataHandler, 'delete');
        $this->endCommand($this->dataHandler, 'delete');

        $this->discardRow(20);
        $this->beginCommand($this->dataHandler, 'move');
        $this->endCommand($this->dataHandler, 'move');

        self::assertSame([self::FIRST], array_keys($this->secrets));
    }

    #[Test]
    public function aDiscardAfterANestedCommandEndedBelongsToTheOuterOne(): void
    {
        $this->addVersionToDiscard(['flex_a' => $this->flex(['token' => self::FIRST])]);
        $this->link(self::FIRST, 20);
        $this->beginCommand($this->dataHandler, 'delete');
        $this->beginCommand($this->dataHandler, 'delete');
        $this->endCommand($this->dataHandler, 'delete');

        $this->discardRow(20);
        $this->endCommand($this->dataHandler, 'delete');

        self::assertSame([], $this->secrets);
    }

    /**
     * @return iterable<string, array{bool, string}>
     */
    public static function endsOfACommandThatThrew(): iterable
    {
        foreach ([true, false] as $nested) {
            $position = $nested ? 'inside' : 'before';
            yield $position . ' the running command, next command map' => [$nested, 'processCmdmap_beforeStart'];
            yield $position . ' the running command, end of its command map' => [$nested, 'processCmdmap_afterFinish'];
        }
    }

    /**
     * Core does not say which DataHandler discards a record, so it is the one
     * whose command runs. One whose command threw does not count any more.
     */
    #[Test]
    #[DataProvider('endsOfACommandThatThrew')]
    public function aDiscardBelongsToTheRunningCommandAndNotToOneThatThrew(bool $nested, string $end): void
    {
        $this->addVersionToDiscard(['flex_a' => $this->flex(['token' => self::FIRST])]);
        $this->link(self::FIRST, 20);
        $threw = $this->createDataHandler();
        foreach ($nested ? [$this->dataHandler, $threw] : [$threw, $this->dataHandler] as $dataHandler) {
            $this->beginCommand($dataHandler, 'delete');
        }

        $end === 'processCmdmap_beforeStart' ? $this->subject->processCmdmap_beforeStart($threw) : $this->subject->processCmdmap_afterFinish($threw);
        $this->discardRow(20);
        $this->endCommand($this->dataHandler, 'delete');

        self::assertSame([], $this->secrets);
    }

    // ---- Publish ----

    #[Test]
    public function everyColumnOfAVersionThatWasNotPublishedGetsItsOwnSecretBack(): void
    {
        $this->seedPublish();

        $this->startPublish();
        self::assertSame([self::FIRST, self::SECOND], [$this->storedAt(20, 'token'), $this->storedAt(20, 'token', 'flex_b')], 'Core copies the live secrets onto the live record');
        $this->endCommand($this->dataHandler, 'version');

        self::assertSame([self::THIRD, self::FOURTH], [$this->storedAt(20, 'token'), $this->storedAt(20, 'token', 'flex_b')]);
        self::assertCount(4, $this->secrets);
        self::assertSame([], $this->editorLog);
    }

    /**
     * After a publish that threw, {@see PreparedVersionRows} puts the version
     * back before the next command on the live record or on the version.
     */
    #[Test]
    #[DataProvider('recordsOfAPublish')]
    public function aVersionWhosePublishThrewIsPutBackBeforeTheNextCommand(int $uid): void
    {
        $this->seedPublish();
        $this->startPublish();

        $this->preparedVersionRows->restoreVersion(self::TABLE, $uid);

        self::assertSame([self::THIRD, self::FOURTH], [$this->storedAt(20, 'token'), $this->storedAt(20, 'token', 'flex_b')]);
    }

    #[Test]
    public function aPublishKeepsTheLiveSecretsAndDeletesThoseOfTheVersion(): void
    {
        $this->seedPublish();
        $this->link(self::THIRD, 10);
        $this->link(self::FOURTH, 10, ['flexField' => 'flex_b']);

        $this->startPublish();
        $this->publishRows();
        $this->endCommand($this->dataHandler, 'version');

        self::assertSame([self::FIRST, self::SECOND], [$this->storedAt(10, 'token'), $this->storedAt(10, 'token', 'flex_b')]);
        self::assertSame([self::FIRST, self::SECOND], array_keys($this->secrets));
        self::assertSame([], $this->editorLog);
    }

    #[Test]
    public function aColumnThatCannotBePutBackIsReportedAndTheNextOneIsPutBack(): void
    {
        $this->seedPublish();

        $this->startPublish();
        $this->unwritableColumns = ['flex_a'];
        $this->endCommand($this->dataHandler, 'version');

        self::assertSame(self::FOURTH, $this->storedAt(20, 'token', 'flex_b'));
        $this->assertServerLogNames(0, ['table' => self::TABLE, 'flexField' => 'flex_a', 'uid' => 20]);
        $this->assertEditorWasTold(20, 2, 1, $this->referenceOf(0));
    }

    #[Test]
    public function aLiveSecretIsKeptAfterASectionItemTheEditorRemoved(): void
    {
        $this->addRow(10, ['flex_a' => $this->flex([], [1 => ['key' => self::FIRST]], ['token' => self::SECOND])]);
        $this->addRow(20, ['t3ver_oid' => '10', 't3ver_wsid' => '1', 'flex_a' => $this->flex(['token' => self::THIRD])]);
        $this->secrets = [self::FIRST => 'synthetic-secret-1', self::SECOND => 'synthetic-secret-2', self::THIRD => 'synthetic-secret-3'];
        $this->link(self::FIRST, 10);
        $this->link(self::THIRD, 10);

        $this->startPublish();
        $this->publishRows();
        $this->endCommand($this->dataHandler, 'version');

        self::assertSame(self::SECOND, $this->storedAt(10, 'token'));
        self::assertSame([self::SECOND], array_keys($this->secrets), 'The secrets of the removed item and of the version are deleted');
    }

    /**
     * @return iterable<string, array{int}>
     */
    public static function recordsOfAPublish(): iterable
    {
        yield 'the live record' => [10];
        yield 'the version' => [20];
    }

    #[Test]
    #[DataProvider('recordsOfAPublish')]
    public function aColumnWithoutAValueIsSkippedAndTheNextLiveSecretIsKept(int $uid): void
    {
        $this->seedPublish();
        $this->rows[$uid]['flex_a'] = null;

        $this->startPublish();

        self::assertSame(self::SECOND, $this->storedAt(20, 'token', 'flex_b'));
        self::assertSame([], $this->editorLog);
    }

    #[Test]
    public function aPublishOfAVersionWhoseLiveRowIsGoneIsNoFailure(): void
    {
        $this->seedPublish();
        unset($this->rows[10]);

        $this->startPublish();

        self::assertSame([self::THIRD, self::FOURTH], [$this->storedAt(20, 'token'), $this->storedAt(20, 'token', 'flex_b')]);
        self::assertSame([], $this->editorLog);
    }

    #[Test]
    public function aPublishOverALiveRecordWithoutASecretNeedsNoDataStructure(): void
    {
        $this->seedPublish();
        $this->withoutStructure   = ['flex_a'];
        $this->rows[10]['flex_a'] = $this->toXml($this->flex(['token' => '']));

        $this->startPublish();

        self::assertSame(self::THIRD, $this->storedAt(20, 'token'));
        self::assertSame([], $this->editorLog);
    }

    /**
     * @return iterable<string, array{list<string>, bool}>
     */
    public static function versionsThatCannotBeCompared(): iterable
    {
        yield 'no data structure' => [['flex_a'], false];
        yield 'unreadable XML' => [[], true];
    }

    /**
     * @param list<string> $withoutStructure
     */
    #[Test]
    #[DataProvider('versionsThatCannotBeCompared')]
    public function aVersionThatCannotBeComparedWithTheLiveRecordIsReported(array $withoutStructure, bool $isBroken): void
    {
        $this->seedPublish();
        $this->withoutStructure = $withoutStructure;
        if ($isBroken) {
            $this->rows[20]['flex_a'] = self::BROKEN_XML;
        }

        $this->startPublish();

        self::assertCount(4, $this->secrets);
        $this->assertServerLogNames(0, ['table' => self::TABLE, 'uid' => 10, 'exceptionClass' => VaultException::class]);
        $this->assertEditorWasTold(10, 2, 1, $this->referenceOf(0));
    }
}
