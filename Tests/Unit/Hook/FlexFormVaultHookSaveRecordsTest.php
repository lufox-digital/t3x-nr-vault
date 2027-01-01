<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Unit\Hook;

use ArrayObject;
use Netresearch\NrVault\Domain\Dto\SecretRecordLink;
use Netresearch\NrVault\Exception\VaultException;
use Netresearch\NrVault\Hook\FlexFormVaultHook;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;

/**
 * What the rows, the vault and the editor have after a save.
 */
#[CoversClass(FlexFormVaultHook::class)]
final class FlexFormVaultHookSaveRecordsTest extends FlexFormVaultHookRecordsTestCase
{
    // ---- Save ----

    #[Test]
    public function everySecretOfAColumnIsStoredWithALinkToItsOwnPosition(): void
    {
        $uid = $this->save('NEW1', ['flex_a' => $this->flex(
            ['label' => 'shown', 'token' => $this->typed('synthetic-secret-1'), 'other' => $this->typed('synthetic-secret-2')],
            [1 => ['name' => 'n', 'key' => $this->typed('synthetic-secret-3')], 2 => ['name' => 'n', 'key' => $this->typed('synthetic-secret-4')]],
        )]);

        $expected = [
            'token'           => ['synthetic-secret-1', 'token'],
            'other'           => ['synthetic-secret-2', 'other'],
            'endpoints/1/key' => ['synthetic-secret-3', 'endpoints/key'],
            'endpoints/2/key' => ['synthetic-secret-4', 'endpoints/key'],
        ];
        self::assertCount(4, $this->secrets);
        foreach ($expected as $path => [$value, $fieldPath]) {
            $identifier = $this->storedAt($uid, $path);
            self::assertSame($value, $this->secretOf($identifier), $path);
            self::assertSame(
                ['source' => SecretRecordLink::SOURCE_FLEXFORM_FIELD, 'table' => self::TABLE, 'flexField' => 'flex_a', 'uid' => $uid, 'sheet' => 'sDEF', 'fieldPath' => $fieldPath],
                $this->links[$identifier],
                $path,
            );
        }

        self::assertSame('shown', $this->storedAt($uid, 'label'));
    }

    /**
     * @return iterable<string, array{mixed, string}>
     */
    public static function submittedValues(): iterable
    {
        yield 'under its key' => [['value' => 'synthetic-secret'], 'synthetic-secret'];
        yield 'as the first item' => [['synthetic-secret', 'ignored'], 'synthetic-secret'];
        yield 'under its key and as the first item' => [['ignored', 'value' => 'synthetic-secret'], 'synthetic-secret'];
        yield 'an integer under its key' => [['value' => 4711], '4711'];
        yield 'a plain string' => ['synthetic-secret', 'synthetic-secret'];
        yield 'a plain integer' => [4711, '4711'];
    }

    #[Test]
    #[DataProvider('submittedValues')]
    public function aValueIsStoredInEveryFormInWhichItCanBeSubmitted(mixed $submitted, string $expected): void
    {
        $this->addRow(10, ['flex_a' => $this->flex(['token' => ''])]);

        $this->save(10, ['flex_a' => $this->flex(['token' => $submitted])]);

        self::assertSame([$this->storedAt(10, 'token') => $expected], $this->secrets);
    }

    /**
     * @return iterable<string, array{mixed}>
     */
    public static function valuesThatAreNoText(): iterable
    {
        yield 'a nested array' => [['value' => ['synthetic-secret'], '_vault_identifier' => '']];
        yield 'a boolean' => [true];
    }

    #[Test]
    #[DataProvider('valuesThatAreNoText')]
    public function aValueThatIsNoTextStoresNothing(mixed $submitted): void
    {
        $this->addRow(10, ['flex_a' => $this->flex(['token' => ''])]);

        $written = $this->writeRecord(10, ['flex_a' => $this->flex(['token' => $submitted])]);

        self::assertSame([], $this->secrets);
        self::assertSame($submitted, $this->valueAt($written['flex_a'], 'token'));
    }

    /**
     * @return iterable<string, array{array<string, mixed>, mixed}>
     */
    public static function columnsBeforeTheFlexForm(): iterable
    {
        yield 'a column of another type' => [['type' => 'input'], 'text'];
        yield 'a FlexForm that is not submitted' => [['type' => 'flex'], null];
        yield 'a FlexForm submitted as XML' => [['type' => 'flex'], '<T3FlexForms/>'];
    }

    /**
     * @param array<string, mixed> $configuration
     */
    #[Test]
    #[DataProvider('columnsBeforeTheFlexForm')]
    public function aSecretIsStoredWhateverColumnStandsBeforeItsFlexForm(array $configuration, mixed $submitted): void
    {
        $this->mockColumns(['before' => $configuration]);
        $this->addRow(10, ['flex_a' => $this->flex(['token' => ''])]);

        $this->save(10, ['before' => $submitted, 'flex_a' => $this->flex(['token' => $this->typed(self::NEW_VALUE)])]);

        self::assertSame([$this->storedAt(10, 'token') => self::NEW_VALUE], $this->secrets);
    }

    /**
     * @return iterable<string, array{string, list<string>}>
     */
    public static function identifiersARetypeNames(): iterable
    {
        yield 'its own stored one' => [self::FIRST, [self::SECOND]];
        yield 'one of another record' => [self::SECOND, [self::FIRST, self::SECOND]];
    }

    /**
     * @param list<string> $kept
     */
    #[Test]
    #[DataProvider('identifiersARetypeNames')]
    public function aRetypeDeletesOnlyTheSecretThePositionStored(string $named, array $kept): void
    {
        $this->addRow(10, ['flex_a' => $this->flex(['token' => self::FIRST])]);
        $this->secrets = [self::FIRST => 'synthetic-secret-old', self::SECOND => 'synthetic-secret-foreign'];

        $this->save(10, ['flex_a' => $this->flex(['token' => self::retype($named)])]);

        $identifier = $this->storedAt(10, 'token');
        self::assertSame(self::NEW_VALUE, $this->secretOf($identifier));
        self::assertSame([...$kept, $identifier], array_keys($this->secrets));
    }

    #[Test]
    public function aForeignIdentifierIsReportedWithItsElementAndColumn(): void
    {
        $this->addRow(10, ['flex_a' => $this->flex(['token' => self::FIRST])]);
        $this->secrets = [self::FIRST => 'synthetic-secret-old', self::SECOND => 'synthetic-secret-foreign'];

        $this->save(10, ['flex_a' => $this->flex(['token' => self::rotate(self::SECOND)])]);

        self::assertSame([self::FIRST => 'synthetic-secret-old', self::SECOND => 'synthetic-secret-foreign'], $this->secrets);
        $this->assertEditorWasTold(10, 2, 1, 'field "token" of "flex_a"');
    }

    #[Test]
    public function aWriteWithoutADataHandlerKeepsTheIdentifierAndChangesNoSecret(): void
    {
        $this->addRow(10, ['flex_a' => $this->flex(['token' => self::FIRST])]);
        $this->secrets = [self::FIRST => 'synthetic-secret-old'];
        $fieldArray    = ['flex_a' => $this->flex(['token' => self::rotate(self::FIRST)])];

        $this->subject->processDatamap_preProcessFieldArray($fieldArray, self::TABLE, 10);

        self::assertSame(self::FIRST, $this->valueAt($fieldArray['flex_a'], 'token'));
        self::assertSame([self::FIRST => 'synthetic-secret-old'], $this->secrets);
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function unreadableColumns(): iterable
    {
        yield 'the first column' => ['flex_a', 'flex_b'];
        yield 'the second column' => ['flex_b', 'flex_a'];
    }

    #[Test]
    #[DataProvider('unreadableColumns')]
    public function anUnreadableColumnIsLeftOutAndTheOtherColumnIsSaved(string $unreadable, string $readable): void
    {
        $this->addRow(10, [$unreadable => self::BROKEN_XML, $readable => $this->flex(['token' => ''])]);

        $this->save(10, [
            'flex_a' => $this->flex(['token' => $this->typed(self::NEW_VALUE)]),
            'flex_b' => $this->flex(['token' => $this->typed(self::NEW_VALUE)]),
        ]);

        self::assertSame(self::BROKEN_XML, $this->rows[10][$unreadable]);
        self::assertSame([$this->storedAt(10, 'token', $readable) => self::NEW_VALUE], $this->secrets);
        $this->assertEditorWasTold(10, 2, 1, 'field "' . $unreadable . '"');
        $this->assertOneFlashMessage('field "' . $unreadable . '"');
    }

    /**
     * @return iterable<string, array{array<string, string>, string, string}>
     */
    public static function changesThatCanFail(): iterable
    {
        yield 'a first secret' => [['value' => self::NEW_VALUE, '_vault_identifier' => ''], '', ''];
        yield 'a retype' => [self::retype(self::FIRST), self::FIRST, self::FIRST];
        yield 'a rotation' => [self::rotate(self::FIRST), self::FIRST, self::FIRST];
    }

    /**
     * @param array<string, string> $submission
     */
    #[Test]
    #[DataProvider('changesThatCanFail')]
    public function aSecretThatCannotBeStoredLeavesTheRecordAsItWasAndIsReported(array $submission, string $stored, string $expected): void
    {
        $this->addRow(10, ['flex_a' => $this->flex(['token' => $stored])]);
        $this->secrets = [self::FIRST => 'synthetic-secret-old'];
        /** @var ArrayObject<int, string> $failed */
        $failed             = new ArrayObject();
        $this->vaultFailure = static function (string $operation, string $identifier) use ($failed): never {
            $failed[] = $identifier;

            throw new VaultException('synthetic-cause', 1798800001);
        };

        $this->save(10, ['flex_a' => $this->flex(['token' => $submission])]);

        self::assertSame($expected, $this->storedAt(10, 'token'));
        self::assertSame([self::FIRST => 'synthetic-secret-old'], $this->secrets);
        $this->assertServerLogNames(0, ['table' => self::TABLE, 'flexField' => 'flex_a', 'fieldPath' => 'token', 'uid' => 10, 'identifier' => $failed[0] ?? null]);
        $this->assertEditorWasTold(10, 2, 1, 'field "token": ', $this->referenceOf(0));
        $this->assertOneFlashMessage('field "token" on ' . self::TABLE . ':10', $this->referenceOf(0));
    }

    /**
     * @return iterable<string, array{mixed}>
     */
    public static function plaintextSubmissions(): iterable
    {
        yield 'with an identifier' => [['value' => 'synthetic-secret', '_vault_identifier' => '']];
        yield 'with a checksum only' => [['value' => 'synthetic-secret', '_vault_checksum' => '']];
        yield 'as the first item' => [['synthetic-secret', '', '_vault_identifier' => '']];
        yield 'under its key, with an empty first item' => [['', 'value' => 'synthetic-secret', '_vault_identifier' => '']];
        yield 'an integer' => [['value' => 4711, '_vault_identifier' => '']];
    }

    #[Test]
    #[DataProvider('plaintextSubmissions')]
    public function plaintextInOrdinaryElementsIsDiscardedAndTheEditorIsTold(mixed $submitted): void
    {
        $this->addRow(10, ['flex_a' => $this->flex(['label' => ''])]);

        $this->save(10, ['flex_a' => $this->flex(['label' => $submitted], [1 => ['name' => $submitted]])]);

        self::assertSame(['', ''], [$this->storedAt(10, 'label'), $this->storedAt(10, 'endpoints/1/name')]);
        self::assertSame([], $this->secrets);
        $this->assertOneFlashMessage('field "flex_a" on ' . self::TABLE . ':10');
    }

    #[Test]
    public function ordinaryValuesAreWrittenAsSubmittedWithoutAMessage(): void
    {
        $this->addRow(10, ['flex_a' => $this->flex(['label' => ''])]);
        $submitted = $this->flex(['label' => 'shown'], [1 => ['name' => ['value' => 'plain']]]);

        $written = $this->writeRecord(10, ['flex_a' => $submitted]);

        self::assertSame(['flex_a' => $submitted], $written);
        self::assertSame([], $this->flashMessages);
    }

    /**
     * @return iterable<string, array{array<string, mixed>, bool}>
     */
    public static function sectionFlags(): iterable
    {
        yield 'a string' => [['section' => '1'], true];
        yield 'an integer' => [['section' => 1], true];
        yield 'in the configuration' => [['config' => ['section' => '1']], true];
        yield 'no section' => [[], false];
    }

    /**
     * @param array<string, mixed> $flag
     */
    #[Test]
    #[DataProvider('sectionFlags')]
    public function aSecretInAContainerIsStoredOnlyWhenTheElementIsASection(array $flag, bool $isSection): void
    {
        $this->sectionFlag = $flag;
        $this->addRow(10, ['flex_a' => '']);

        $this->save(10, ['flex_a' => $this->flex([], [1 => ['key' => $this->typed(self::NEW_VALUE)]])]);

        $stored = $this->storedAt(10, 'endpoints/1/key');
        self::assertSame($isSection ? [$stored => self::NEW_VALUE] : [], $this->secrets);
        self::assertCount($isSection ? 0 : 1, $this->flashMessages);
    }

    /**
     * @return iterable<string, array{string, string, string}>
     */
    public static function ordinaryElementsOfASection(): iterable
    {
        yield 'like one of another container' => ['accounts', 'login', 'password'];
        yield 'like one of another section' => ['accounts', 'login', 'key'];
        yield 'like one of the sheet' => ['accounts', 'login', 'token'];
        yield 'like one of the same container in another section' => ['contacts', 'service', 'password'];
    }

    /**
     * An element is known by its section, its container and its name. The name
     * alone can belong to a vault element elsewhere on the sheet.
     */
    #[Test]
    #[DataProvider('ordinaryElementsOfASection')]
    public function textIsSavedAsTextWhereverAVaultElementHasTheSameName(string $section, string $container, string $element): void
    {
        $this->useElementsWithRepeatedNames();
        $this->addRow(10, ['flex_a' => '']);

        $this->save(10, ['flex_a' => $this->sectionItem($section, $container, [$element => 'ordinary text'])]);

        self::assertSame('ordinary text', $this->storedInSection(10, $section, $container, $element));
        self::assertSame([], $this->secrets);
        self::assertSame([], $this->flashMessages);
    }

    /**
     * @return iterable<string, array{string, string, string}>
     */
    public static function vaultElementsOfASection(): iterable
    {
        yield 'like one of another container' => ['accounts', 'service', 'pin'];
        yield 'like one of another section' => ['accounts', 'service', 'name'];
        yield 'like one of the sheet' => ['accounts', 'service', 'label'];
    }

    #[Test]
    #[DataProvider('vaultElementsOfASection')]
    public function aSecretIsStoredWhereverAnOrdinaryElementHasTheSameName(string $section, string $container, string $element): void
    {
        $this->useElementsWithRepeatedNames();
        $this->addRow(10, ['flex_a' => '']);

        $this->save(10, ['flex_a' => $this->sectionItem($section, $container, [$element => $this->typed(self::NEW_VALUE)])]);

        self::assertSame([$this->storedInSection(10, $section, $container, $element) => self::NEW_VALUE], $this->secrets);
        self::assertSame([], $this->flashMessages);
    }

    /**
     * The data structure changed since the form was opened, for example.
     */
    #[Test]
    public function aSecretInAContainerTheSectionDoesNotHaveIsStored(): void
    {
        $this->useElementsWithRepeatedNames();
        $this->addRow(10, ['flex_a' => '']);

        $this->save(10, ['flex_a' => $this->sectionItem('contacts', 'endpoint', ['key' => $this->typed(self::NEW_VALUE)])]);

        self::assertSame([$this->storedInSection(10, 'contacts', 'endpoint', 'key') => self::NEW_VALUE], $this->secrets);
        self::assertSame([], $this->flashMessages);
    }

    #[Test]
    public function anUnchangedSecretInAContainerTheSectionDoesNotHaveStays(): void
    {
        $this->addRow(10, ['flex_a' => $this->sectionItem('endpoints', 'formerEndpoint', ['key' => self::FIRST])]);
        $this->link(self::FIRST, 10);

        $this->save(10, ['flex_a' => $this->sectionItem('endpoints', 'formerEndpoint', ['key' => ['value' => '', '_vault_identifier' => self::FIRST, '_vault_checksum' => 'synthetic-checksum']])]);

        self::assertSame(self::FIRST, $this->storedInSection(10, 'endpoints', 'formerEndpoint', 'key'));
        self::assertSame([self::FIRST], array_keys($this->secrets));
    }

    #[Test]
    public function theRecordRowHoldsTheStoredColumnsWithTheSubmittedOnesOnTop(): void
    {
        $this->addRow(10, ['type' => 'plugin', 'title' => 'stored']);

        $row = $this->subject->resolveRecordRow(self::TABLE, 10, ['title' => 'submitted']);

        self::assertSame(['plugin', 'submitted'], [$row['type'], $row['title']]);
    }
}
