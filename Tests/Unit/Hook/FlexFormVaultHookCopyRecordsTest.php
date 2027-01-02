<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Unit\Hook;

use Netresearch\NrVault\Exception\SecretNotFoundException;
use Netresearch\NrVault\Exception\VaultException;
use Netresearch\NrVault\Hook\FlexFormVaultHook;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use RuntimeException;

use function count;

/**
 * What the rows, the vault and the editor have after a copy and a delete.
 */
#[CoversClass(FlexFormVaultHook::class)]
final class FlexFormVaultHookCopyRecordsTest extends FlexFormVaultHookRecordsTestCase
{
    // ---- Copy and localize ----

    #[Test]
    public function everySecretOfACopiedRecordIsClonedAlsoWhenTheRecordIsHidden(): void
    {
        $this->mockTcaSchemaForTable('pages', ['title' => ['type' => 'input']]);
        $elements  = ['label' => 'shown', 'token' => self::FIRST, 'other' => self::SECOND];
        $endpoints = [1 => ['name' => 'n', 'key' => self::THIRD]];
        $this->addRow(42, ['hidden' => '1', 'flex_a' => $this->flex($elements, $endpoints)]);
        $this->addRow(100, ['hidden' => '1', 'flex_a' => $this->flex($elements, $endpoints)]);
        $this->secrets = [self::FIRST => 'synthetic-secret-1', self::SECOND => 'synthetic-secret-2', self::THIRD => 'synthetic-secret-3'];

        $this->copy(['pages' => [1 => 2], self::TABLE => [42 => '100']]);

        foreach (['token' => self::FIRST, 'other' => self::SECOND, 'endpoints/1/key' => self::THIRD] as $path => $source) {
            $this->assertHoldsACloneOf($source, 100, $path);
            self::assertSame($source, $this->storedAt(42, $path), 'The source keeps its secret');
        }

        self::assertCount(6, $this->secrets);
        self::assertSame('shown', $this->storedAt(100, 'label'));
    }

    #[Test]
    public function aValueTheCopyGotFromAnOrdinaryWriteStaysAndAnEmptyPositionIsFilled(): void
    {
        $this->addRow(42, ['flex_a' => $this->flex(['token' => self::FIRST, 'other' => self::SECOND])]);
        $this->addRow(100, ['flex_a' => $this->flex(['token' => self::THIRD, 'other' => ''])]);
        $this->secrets = [self::FIRST => 'synthetic-secret-1', self::SECOND => 'synthetic-secret-2', self::THIRD => 'synthetic-secret-3'];

        $this->copy([self::TABLE => [42 => 100]]);

        self::assertSame(self::THIRD, $this->storedAt(100, 'token'));
        $this->assertHoldsACloneOf(self::SECOND, 100, 'other');
        self::assertCount(4, $this->secrets);
    }

    /**
     * Another hook can drop an item while core copies the record.
     */
    #[Test]
    public function aSecretOfAnItemTheCopyDoesNotHaveIsNotCloned(): void
    {
        $this->addRow(42, ['flex_a' => $this->flex(['token' => self::FIRST], [1 => ['key' => self::SECOND], 2 => ['key' => self::THIRD]])]);
        $this->addRow(100, ['flex_a' => $this->flex(['token' => self::FIRST], [2 => ['key' => self::THIRD]])]);
        $this->secrets = [self::FIRST => 'synthetic-secret-1', self::SECOND => 'synthetic-secret-2', self::THIRD => 'synthetic-secret-3'];

        $this->copy([self::TABLE => [42 => 100]]);

        $this->assertHoldsACloneOf(self::FIRST, 100, 'token');
        $this->assertHoldsACloneOf(self::THIRD, 100, 'endpoints/2/key');
        self::assertCount(5, $this->secrets, 'Every clone is named by the copy');
        self::assertSame([], $this->editorLog);
    }

    /**
     * @return iterable<string, array{string, string, string}>
     */
    public static function positionsTheDataStructureDoesNotHave(): iterable
    {
        yield 'a container with another name' => ['endpoints', 'formerEndpoint', 'key'];
        yield 'a section with another name' => ['formerEndpoints', 'endpoint', 'key'];
        yield 'an element that is on the sheet now' => ['endpoints', 'endpoint', 'token'];
    }

    /**
     * Core copies the values of a container that is gone from the data
     * structure, for example because it got a new name.
     */
    #[Test]
    #[DataProvider('positionsTheDataStructureDoesNotHave')]
    public function aSecretAtAPositionTheDataStructureDoesNotHaveIsCloned(string $section, string $container, string $element): void
    {
        $this->addRow(42, ['flex_a' => $this->sectionItem($section, $container, [$element => self::FIRST])]);
        $this->addRow(100, ['flex_a' => $this->sectionItem($section, $container, [$element => self::FIRST])]);
        $this->secrets = [self::FIRST => 'synthetic-secret-1'];

        $this->copy([self::TABLE => [42 => 100]]);

        $clone = $this->storedInSection(100, $section, $container, $element);
        self::assertNotSame(self::FIRST, $clone);
        self::assertSame('synthetic-secret-1', $this->secretOf($clone));
        self::assertSame(self::FIRST, $this->storedInSection(42, $section, $container, $element));
        self::assertSame([], $this->editorLog);
    }

    #[Test]
    #[DataProvider('positionsTheDataStructureDoesNotHave')]
    public function aSecretAtAPositionTheDataStructureDoesNotHaveIsDeletedWithTheRecord(string $section, string $container, string $element): void
    {
        $this->addRow(10, ['flex_a' => $this->sectionItem($section, $container, [$element => self::FIRST])]);
        $this->secrets = [self::FIRST => 'synthetic-secret-1', self::SECOND => 'synthetic-secret-2'];

        self::assertFalse($this->deleteRecord(10), 'Core may delete the record');
        self::assertSame([self::SECOND], array_keys($this->secrets));
    }

    /**
     * @return iterable<string, array{string, list<string>}>
     */
    public static function duplicatesOfSharedColumns(): iterable
    {
        yield 'a translation' => ['42', ['flex_b']];
        yield 'a copy in the same language' => ['0', ['flex_a', 'flex_b', 'flex_c']];
    }

    /**
     * @param list<string> $cloned
     */
    #[Test]
    #[DataProvider('duplicatesOfSharedColumns')]
    public function aTranslationSharesTheSecretsOfColumnsThatAreNotTranslatable(string $parent, array $cloned): void
    {
        $this->mockColumns(['flex_a' => self::notTranslatableFlexForm(), 'flex_b' => ['type' => 'flex'], 'flex_c' => self::notTranslatableFlexForm()]);
        $columns = ['flex_a' => $this->flex(['token' => self::FIRST]), 'flex_b' => $this->flex(['token' => self::SECOND]), 'flex_c' => $this->flex(['token' => self::THIRD])];
        $this->addRow(42, $columns);
        $this->addRow(100, ['l10n_parent' => $parent, ...$columns]);
        $this->secrets = [self::FIRST => 'synthetic-secret-1', self::SECOND => 'synthetic-secret-2', self::THIRD => 'synthetic-secret-3'];

        $this->copy([self::TABLE => [42 => 100]], 'localize');

        $changed = array_filter(
            ['flex_a', 'flex_b', 'flex_c'],
            fn (string $column): bool => $this->storedAt(100, 'token', $column) !== $this->storedAt(42, 'token', $column),
        );
        self::assertSame($cloned, array_values($changed));
        self::assertCount(3 + count($cloned), $this->secrets);
    }

    /**
     * @return iterable<string, array{string|null, string|null}>
     */
    public static function columnsThatGiveNothingToClone(): iterable
    {
        $xml = '<T3FlexForms><data><sheet index="sDEF"><language index="lDEF"><field index="token"><value index="vDEF">' . self::FIRST . '</value></field></language></sheet></data></T3FlexForms>';
        yield 'the source has none' => [null, $xml];
        yield 'the copy has none' => [$xml, null];
        yield 'the copy is empty' => [$xml, ''];
        yield 'the source is unreadable' => [self::BROKEN_XML . self::FIRST, $xml];
        yield 'the copy is unreadable' => [$xml, self::BROKEN_XML];
    }

    #[Test]
    #[DataProvider('columnsThatGiveNothingToClone')]
    public function aColumnWithoutXmlToReadStaysAndTheNextOneIsCloned(?string $source, ?string $copy): void
    {
        $this->addRow(42, ['flex_a' => $source, 'flex_b' => $this->flex(['token' => self::SECOND])]);
        $this->addRow(100, ['flex_a' => $copy, 'flex_b' => $this->flex(['token' => self::SECOND])]);
        $this->secrets = [self::FIRST => 'synthetic-secret-1', self::SECOND => 'synthetic-secret-2'];

        $this->copy([self::TABLE => [42 => 100]]);

        self::assertSame($copy, $this->rows[100]['flex_a']);
        $this->assertHoldsACloneOf(self::SECOND, 100, 'token', 'flex_b');
        self::assertCount(3, $this->secrets);
        self::assertSame([], $this->editorLog);
    }

    #[Test]
    public function aVaultElementWithoutTextIsSkippedAndTheNextOneIsCloned(): void
    {
        $flex = $this->flex(['token' => ['nested' => 'no text'], 'other' => self::FIRST]);
        $this->addRow(42, ['flex_a' => $flex]);
        $this->addRow(100, ['flex_a' => $flex]);
        $this->secrets = [self::FIRST => 'synthetic-secret-1'];

        $this->copy([self::TABLE => [42 => 100]]);

        $this->assertHoldsACloneOf(self::FIRST, 100, 'other');
        self::assertCount(2, $this->secrets);
    }

    #[Test]
    public function aColumnWithoutADataStructureIsReportedAndTheNextOneIsCloned(): void
    {
        $this->withoutStructure = ['flex_a'];
        $columns                = ['flex_a' => $this->flex(['token' => self::FIRST]), 'flex_b' => $this->flex(['token' => self::SECOND])];
        $this->addRow(42, $columns);
        $this->addRow(100, $columns);
        $this->secrets = [self::FIRST => 'synthetic-secret-1', self::SECOND => 'synthetic-secret-2'];

        $this->copy([self::TABLE => [42 => 100]]);

        self::assertSame(self::FIRST, $this->storedAt(100, 'token'));
        $this->assertHoldsACloneOf(self::SECOND, 100, 'token', 'flex_b');
        $this->assertServerLogNames(0, ['table' => self::TABLE, 'flexField' => 'flex_a', 'uid' => 100]);
        $this->assertEditorWasTold(100, 1, 2, 'field "flex_a": ', $this->referenceOf(0));
    }

    #[Test]
    public function anEntryOfTheCopyMapThatNamesNoTwoRecordsIsSkippedAndTheNextOneIsCloned(): void
    {
        $this->addRow(1, ['flex_a' => $this->flex(['token' => self::FIRST, 'other' => ''])]);
        $this->addRow(42, ['flex_a' => $this->flex(['token' => self::SECOND, 'other' => self::THIRD])]);
        $this->addRow(100, ['flex_a' => $this->flex(['token' => self::FIRST, 'other' => ''])]);
        $this->addRow(50, ['flex_a' => $this->flex(['token' => self::THIRD])]);
        $this->addRow(101, ['flex_a' => $this->flex(['token' => self::THIRD])]);
        $this->secrets = [self::FIRST => 'synthetic-secret-1', self::SECOND => 'synthetic-secret-2', self::THIRD => 'synthetic-secret-3'];
        $rows          = $this->rows;

        $this->copy(['tx_unknown' => 'no map', self::TABLE => ['NEW1' => 100, 42 => 'NEW2', 0 => 100, 50 => 101]]);

        $this->assertHoldsACloneOf(self::THIRD, 101, 'token');
        self::assertCount(4, $this->secrets);
        unset($rows[101], $this->rows[101]);
        self::assertSame($rows, $this->rows);
    }

    #[Test]
    public function aCopyThatFailsIsClearedAndItsClonesAreDeleted(): void
    {
        $flex = $this->flex(['label' => 'shown', 'token' => self::FIRST, 'other' => self::SECOND]);
        $this->addRow(42, ['flex_a' => $flex]);
        $this->addRow(100, ['flex_a' => $flex]);
        $this->secrets      = [self::FIRST => 'synthetic-secret-1'];
        $this->withoutValue = [self::SECOND];

        $this->copy([self::TABLE => [42 => 100]]);

        self::assertSame([self::FIRST => 'synthetic-secret-1'], $this->secrets);
        self::assertSame(['shown', '', ''], [$this->storedAt(100, 'label'), $this->storedAt(100, 'token'), $this->storedAt(100, 'other')]);
        $this->assertServerLogNames(0, ['table' => self::TABLE, 'flexField' => 'flex_a', 'uid' => 100, 'identifier' => self::SECOND, 'exceptionClass' => SecretNotFoundException::class]);
        $this->assertEditorWasTold(100, 1, 2, 'field "flex_a": ', $this->referenceOf(0), 'were cleared');
    }

    #[Test]
    public function aCopyThatCannotBeClearedIsReportedWithEveryFailedStep(): void
    {
        $flex = $this->flex(['token' => self::FIRST]);
        $this->addRow(42, ['flex_a' => $flex]);
        $this->addRow(100, ['flex_a' => $flex]);
        $this->secrets           = [self::FIRST => 'synthetic-secret-1'];
        $this->unwritableColumns = ['flex_a'];
        $this->vaultFailure      = static function (string $operation): void {
            if ($operation === 'delete') {
                throw new VaultException('synthetic-cause', 1798800002);
            }
        };

        $this->copy([self::TABLE => [42 => 100]]);

        $clone = array_values(array_diff(array_keys($this->secrets), [self::FIRST]))[0] ?? null;
        self::assertCount(3, $this->serverLog);
        $record = ['table' => self::TABLE, 'flexField' => 'flex_a', 'uid' => 100];
        $this->assertServerLogNames(0, $record + ['identifier' => $clone]);
        $this->assertServerLogNames(1, $record);
        $this->assertServerLogNames(2, $record + ['identifier' => self::FIRST]);
        $this->assertEditorWasTold(100, 1, 2, 'field "flex_a": ', $this->referenceOf(2), 'needs manual review');
    }

    /**
     * Within a copy, the value core submits for the new record is the
     * identifier of the source. It is emptied, and the clone fills it later.
     */
    #[Test]
    public function theCopyEndsWithTheOutermostOfItsCommands(): void
    {
        $this->beginCommand($this->dataHandler, 'copy');
        $this->beginCommand($this->dataHandler, 'copy');
        $this->endCommand($this->dataHandler, 'copy');
        self::assertSame('', $this->valueOfACopiedRecord());

        $this->endCommand($this->dataHandler, 'copy');
        self::assertNotSame('', $this->valueOfACopiedRecord());
    }

    #[Test]
    public function aCopyWhoseRecordsCannotBeReadEndsTheCopyAllTheSame(): void
    {
        $this->unreadableColumns = ['*'];
        $caught                  = null;

        try {
            $this->copy([self::TABLE => [42 => 100]]);
        } catch (RuntimeException $e) {
            $caught = $e;
        }

        self::assertNotNull($caught);
        $this->unreadableColumns = [];
        self::assertNotSame('', $this->valueOfACopiedRecord());
    }

    #[Test]
    public function aCommandThatDuplicatesNothingClonesNothingOfAnEarlierCopy(): void
    {
        $flex = $this->flex(['token' => self::FIRST]);
        $this->addRow(42, ['flex_a' => $flex]);
        $this->addRow(100, ['flex_a' => $flex]);
        $this->secrets = [self::FIRST => 'synthetic-secret-1'];

        $this->copy([self::TABLE => [42 => 100]], 'move');

        self::assertSame(self::FIRST, $this->storedAt(100, 'token'));
        self::assertSame([self::FIRST => 'synthetic-secret-1'], $this->secrets);
    }

    // ---- Delete ----

    /**
     * @return iterable<string, array{string|null}>
     */
    public static function columnsWithoutASecret(): iterable
    {
        yield 'no value' => [null];
        yield 'an empty value' => [''];
        yield 'no identifier' => ['<T3FlexForms/>'];
        yield 'a vault element without text' => ['<T3FlexForms><data><sheet index="sDEF"><language index="lDEF"><field index="token"><value index="vDEF"><part index="nested">' . self::SECOND . '</part></value></field></language></sheet></data></T3FlexForms>'];
    }

    #[Test]
    #[DataProvider('columnsWithoutASecret')]
    public function theSecretOfALaterColumnIsDeletedWithTheRecord(?string $firstColumn): void
    {
        $this->addRow(10, ['title' => 'Ticket ' . self::THIRD, 'flex_a' => $firstColumn, 'flex_b' => $this->flex(['token' => self::FIRST])]);
        $this->secrets = [self::FIRST => 'synthetic-secret-1', self::SECOND => 'synthetic-secret-2', self::THIRD => 'synthetic-secret-3'];

        self::assertFalse($this->deleteRecord(10), 'Core may delete the record');
        self::assertSame([self::SECOND, self::THIRD], array_keys($this->secrets));
        self::assertSame([], $this->editorLog);
    }

    #[Test]
    public function aSharedSecretStaysAndTheNextOneOfTheColumnIsDeleted(): void
    {
        $this->addRow(10, ['flex_a' => $this->flex(['token' => self::FIRST, 'other' => self::SECOND])]);
        $this->addRow(99, ['flex_a' => $this->flex(['token' => self::FIRST])]);
        $this->secrets = [self::FIRST => 'synthetic-secret-1', self::SECOND => 'synthetic-secret-2'];

        $this->deleteRecord(10);

        self::assertSame([self::FIRST], array_keys($this->secrets));
    }

    #[Test]
    public function aSecretAnotherRecordTookOverDuringTheDeleteStays(): void
    {
        $this->addRow(10, ['flex_a' => $this->flex(['token' => self::FIRST])]);
        $this->secrets = [self::FIRST => 'synthetic-secret-1'];

        $this->deleteRecord(10, fn () => $this->addRow(99, ['flex_a' => $this->flex(['token' => self::FIRST])]));

        self::assertSame([self::FIRST], array_keys($this->secrets));
    }

    /**
     * @return iterable<string, array{string, bool}>
     */
    public static function failingStepsOfADirectDelete(): iterable
    {
        yield 'the check before the delete' => ['assertDeletable', false];
        yield 'the delete' => ['delete', true];
    }

    /**
     * The report names the first column that holds the secret, and warns of a
     * deleted secret only once a delete was tried.
     */
    #[Test]
    #[DataProvider('failingStepsOfADirectDelete')]
    public function aFailedDirectDeleteTellsWhetherASecretMayBeGone(string $failingOperation, bool $mayBeGone): void
    {
        $flex = $this->flex(['token' => self::FIRST]);
        $this->addRow(10, ['flex_a' => $flex, 'flex_b' => $flex]);
        $this->secrets      = [self::FIRST => 'synthetic-secret-1'];
        $this->vaultFailure = static function (string $operation) use ($failingOperation): void {
            if ($operation === $failingOperation) {
                throw new VaultException('synthetic-cause', 1798800003);
            }
        };
        $recordWasDeleted = false;

        $this->subject->processCmdmap_deleteAction(self::TABLE, 10, $this->rows[10], $recordWasDeleted, $this->dataHandler);

        self::assertTrue($recordWasDeleted, 'Core keeps the record');
        $this->assertServerLogNames(0, ['table' => self::TABLE, 'flexField' => 'flex_a', 'uid' => 10, 'identifier' => self::FIRST]);
        $this->assertEditorWasTold(10, 3, 1, $this->referenceOf(0));
        self::assertSame($mayBeGone, str_contains($this->editorLog[0][4], 'may already have been deleted'));
    }
}
