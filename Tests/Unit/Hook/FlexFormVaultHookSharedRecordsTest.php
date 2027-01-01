<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Unit\Hook;

use Netresearch\NrVault\Hook\FlexFormVaultHook;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\RunInSeparateProcess;
use PHPUnit\Framework\Attributes\Test;
use TYPO3\CMS\Core\Database\ConnectionPool;
use TYPO3\CMS\Core\Information\Typo3Version;
use TYPO3\CMS\Core\Package\PackageManager;
use TYPO3\CMS\Core\Schema\TcaSchemaFactory;
use TYPO3\CMS\Core\Utility\ExtensionManagementUtility;
use TYPO3\CMS\Core\Utility\GeneralUtility;

/**
 * What the rows, the vault and the editor have after a change of a secret that
 * several records or versions hold.
 */
#[CoversClass(FlexFormVaultHook::class)]
final class FlexFormVaultHookSharedRecordsTest extends FlexFormVaultHookRecordsTestCase
{
    // ---- Secrets that several records hold ----

    /**
     * A caller empties the versions of the records named here; a secret another
     * record keeps is marked as shared.
     */
    #[Test]
    public function everyClearedElementIsHandedOverOnceAndASharedSecretStays(): void
    {
        $this->addRow(10, ['flex_a' => $this->flex(['token' => self::FIRST, 'other' => self::SECOND]), 'flex_b' => $this->flex(['token' => self::THIRD])]);
        $this->addRow(99, ['flex_a' => $this->flex(['token' => self::SECOND])]);
        $this->secrets = [self::FIRST => 'synthetic-secret-1', self::SECOND => 'synthetic-secret-2', self::THIRD => 'synthetic-secret-3'];

        $this->save(10, [
            'flex_a' => $this->flex(['token' => self::clear(self::FIRST), 'other' => self::clear(self::SECOND)]),
            'flex_b' => $this->flex(['token' => self::clear(self::THIRD)]),
        ]);

        self::assertSame(['', ''], [$this->storedAt(10, 'token'), $this->storedAt(10, 'other')]);
        self::assertSame([self::SECOND => 'synthetic-secret-2'], $this->secrets);
        self::assertSame(
            [
                ['table' => self::TABLE, 'uid' => 10, 'column' => 'flex_a', 'identifier' => self::FIRST, 'isShared' => false],
                ['table' => self::TABLE, 'uid' => 10, 'column' => 'flex_a', 'identifier' => self::SECOND, 'isShared' => true],
                ['table' => self::TABLE, 'uid' => 10, 'column' => 'flex_b', 'identifier' => self::THIRD, 'isShared' => false],
            ],
            $this->subject->takeClears($this->dataHandler),
        );
        self::assertSame([], $this->subject->takeClears($this->dataHandler));
    }

    #[Test]
    public function aRotationGivesTheRecordASecretOfItsOwnWhenAnotherRecordHoldsTheOldOne(): void
    {
        $this->addRow(10, ['flex_a' => $this->flex(['token' => self::FIRST])]);
        $this->addRow(99, ['flex_a' => $this->flex(['token' => self::FIRST])]);
        $this->secrets = [self::FIRST => 'synthetic-secret-old'];

        $this->save(10, ['flex_a' => $this->flex(['token' => self::rotate(self::FIRST)])]);

        $identifier = $this->storedAt(10, 'token');
        self::assertNotSame(self::FIRST, $identifier);
        self::assertSame([self::FIRST => 'synthetic-secret-old', $identifier => self::NEW_VALUE], $this->secrets);
    }

    /**
     * @return iterable<string, array{array<string, string>, string, string}>
     */
    public static function changesOfAParent(): iterable
    {
        yield 'a clear keeps the secret' => [self::clear(self::FIRST), '', 'synthetic-secret-old'];
        yield 'a rotation reaches the translation' => [self::rotate(self::FIRST), self::FIRST, self::NEW_VALUE];
    }

    /**
     * @param array<string, string> $submission
     */
    #[Test]
    #[DataProvider('changesOfAParent')]
    public function aTranslationWithAStateOfItsOwnKeepsTheSecretOfItsParent(array $submission, string $atParent, string $value): void
    {
        $this->mockColumns(['flex_a' => self::synchronisedFlexForm()]);
        $this->addRow(10, ['flex_a' => $this->flex(['token' => self::FIRST])]);
        $this->addRow(11, ['l10n_parent' => '10', 'sys_language_uid' => '1', 'l10n_state' => '{"flex_a":"custom"}', 'flex_a' => $this->flex(['token' => self::FIRST])]);
        $this->secrets = [self::FIRST => 'synthetic-secret-old'];

        $this->save(10, ['flex_a' => $this->flex(['token' => $submission])]);

        self::assertSame([$atParent, self::FIRST], [$this->storedAt(10, 'token'), $this->storedAt(11, 'token')]);
        self::assertSame([self::FIRST => $value], $this->secrets);
    }

    /**
     * Core hands a value of the parent on to the translation that follows it.
     * The parent gets a new secret, because an unrelated record holds the old
     * one, and the translation shares the new one.
     */
    #[Test]
    public function aTranslationTakesTheNewSecretOfTheParentItFollows(): void
    {
        $this->mockColumns(['flex_a' => self::synchronisedFlexForm()]);
        $this->addRow(10, ['flex_a' => $this->flex(['token' => self::FIRST])]);
        $this->addRow(11, ['l10n_parent' => '10', 'sys_language_uid' => '1', 'flex_a' => $this->flex(['token' => self::FIRST])]);
        $this->addRow(99, ['flex_a' => $this->flex(['token' => self::FIRST])]);
        $this->secrets = [self::FIRST => 'synthetic-secret-old'];
        $submitted     = ['flex_a' => $this->flex(['token' => self::rotate(self::FIRST)])];

        $this->subject->processDatamap_beforeStart($this->dataHandler);
        $this->submit(10, $submitted);
        $this->submit(11, $submitted);
        $this->writeRecord(10, $submitted);
        $this->writeRecord(11, $submitted);
        $this->subject->processDatamap_afterAllOperations($this->dataHandler);

        $identifier = $this->storedAt(10, 'token');
        self::assertNotSame(self::FIRST, $identifier);
        self::assertSame($identifier, $this->storedAt(11, 'token'));
        self::assertSame([self::FIRST => 'synthetic-secret-old', $identifier => self::NEW_VALUE], $this->secrets);
    }

    #[Test]
    public function aTranslationChangesItsOwnSecretInATranslatableColumn(): void
    {
        $this->addRow(10, ['flex_a' => $this->flex(['token' => self::FIRST])]);
        $this->addRow(11, ['l10n_parent' => '10', 'sys_language_uid' => '1', 'flex_a' => $this->flex(['token' => self::SECOND])]);
        $this->secrets = [self::FIRST => 'synthetic-secret-1', self::SECOND => 'synthetic-secret-2'];

        $this->save(11, ['flex_a' => $this->flex(['token' => self::rotate(self::SECOND)])]);

        self::assertSame([self::FIRST => 'synthetic-secret-1', self::SECOND => self::NEW_VALUE], $this->secrets);
        self::assertSame([], $this->editorLog);
    }

    /**
     * @return iterable<string, array{int, int, int}>
     */
    public static function parentsAndTheirTranslations(): iterable
    {
        yield 'live records' => [0, 10, 11];
        yield 'versions in a workspace' => [1, 20, 21];
    }

    /**
     * Core writes the parent first and then hands the same clear on to the
     * translation, whose XML is compared with what the parent held before.
     */
    #[Test]
    #[DataProvider('parentsAndTheirTranslations')]
    public function aClearOfColumnsThatAreNotTranslatableEmptiesParentAndTranslationInOneRun(int $workspace, int $parent, int $translation): void
    {
        $this->backendUser->workspace = $workspace;
        $this->mockColumns(['flex_a' => self::notTranslatableFlexForm(), 'flex_b' => self::notTranslatableFlexForm()]);
        $holding     = ['flex_a' => $this->flex(['token' => self::FIRST]), 'flex_b' => $this->flex(['token' => self::SECOND])];
        $empty       = ['flex_a' => $this->flex(['token' => '']), 'flex_b' => $this->flex(['token' => ''])];
        $pointer     = ['l10n_parent' => '10', 'sys_language_uid' => '1'];
        $ofWorkspace = ['t3ver_wsid' => '1'];
        $this->addRow(10, $workspace === 0 ? $holding : $empty);
        $this->addRow(11, $pointer + ($workspace === 0 ? $holding : $empty));
        $this->addRow(20, ['t3ver_oid' => '10'] + $ofWorkspace + ($workspace === 0 ? $empty : $holding));
        $this->addRow(21, ['t3ver_oid' => '11'] + $ofWorkspace + $pointer + ($workspace === 0 ? $empty : $holding));
        $this->secrets = [self::FIRST => 'synthetic-secret-1', self::SECOND => 'synthetic-secret-2'];
        $submitted     = ['flex_a' => $this->flex(['token' => self::clear(self::FIRST)]), 'flex_b' => $this->flex(['token' => self::clear(self::SECOND)])];

        $this->subject->processDatamap_beforeStart($this->dataHandler);
        $this->writeRecord($parent, $submitted);
        $this->writeRecord($translation, $submitted);
        $this->subject->processDatamap_afterAllOperations($this->dataHandler);

        foreach ([$parent, $translation] as $uid) {
            self::assertSame(['', ''], [$this->storedAt($uid, 'token'), $this->storedAt($uid, 'token', 'flex_b')]);
        }

        self::assertSame([], $this->secrets);
        self::assertSame([], $this->editorLog);
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function recordsWithALanguageParent(): iterable
    {
        yield 'a translation has the one of its parent' => ['1', self::FIRST];
        yield 'a record of the default language has its own' => ['0', self::SECOND];
    }

    /**
     * In a column that is not translatable, core hands the value of the parent
     * on, so its identifier counts, whatever the row of the translation holds.
     */
    #[Test]
    #[DataProvider('recordsWithALanguageParent')]
    public function onlyOneIdentifierCountsInAColumnThatIsNotTranslatable(string $language, string $accepted): void
    {
        $this->mockColumns(['flex_a' => self::notTranslatableFlexForm()]);
        foreach ([self::FIRST, self::SECOND] as $identifier) {
            $this->secrets = [self::FIRST => 'synthetic-secret-old', self::SECOND => 'synthetic-secret-old'];
            $this->addRow(10, ['flex_a' => $this->flex(['token' => self::FIRST])]);
            $this->addRow(11, ['l10n_parent' => '10', 'sys_language_uid' => $language, 'flex_a' => $this->flex(['token' => self::SECOND])]);

            $this->save(11, ['flex_a' => $this->flex(['token' => self::rotate($identifier)])]);

            self::assertSame($identifier === $accepted ? self::NEW_VALUE : 'synthetic-secret-old', $this->secretOf($identifier));
        }

        $this->assertEditorWasTold(11, 2, 1, 'field "token" of "flex_a"');
    }

    /**
     * @return iterable<string, array{array<string, string>}>
     */
    public static function changesOfAStoredSecret(): iterable
    {
        yield 'a rotation' => [self::rotate(self::FIRST)];
        yield 'a retype' => [self::retype(self::FIRST)];
        yield 'a clear' => [self::clear(self::FIRST)];
    }

    /**
     * @param array<string, string> $submission
     */
    #[Test]
    #[DataProvider('changesOfAStoredSecret')]
    #[RunInSeparateProcess]
    public function aChangeHandedOnFromAParentTheEditorMayNotEditIsLeftOut(array $submission): void
    {
        $this->seedTranslationOfAForbiddenParent();
        $submitted = ['flex_a' => $this->flex(['token' => $submission])];
        $this->submit(10, $submitted);
        // Core looks the parent up by static calls and finds no row the editor may see.
        $packageManager = self::createStub(PackageManager::class);
        $packageManager->method('isPackageActive')->willReturn(false);
        /** @phpstan-ignore staticMethod.internal */
        ExtensionManagementUtility::setPackageManager($packageManager);
        if ((new Typo3Version())->getMajorVersion() >= 14) {
            GeneralUtility::addInstance(TcaSchemaFactory::class, self::createStub(TcaSchemaFactory::class));
        } else {
            GeneralUtility::addInstance(ConnectionPool::class, $this->connectionPool);
        }

        $this->save(11, $submitted);

        self::assertSame([], $this->serverLog);
        self::assertSame(self::FIRST, $this->storedAt(11, 'token'));
        self::assertSame([self::FIRST => 'synthetic-secret-old'], $this->secrets);
        $this->assertEditorWasTold(11, 2, 1, '"token"', 'you may not edit');
    }

    /**
     * @return iterable<string, array{array<string, string>, int}>
     */
    public static function savesThatChangeNoStoredSecret(): iterable
    {
        yield 'an untouched save' => [['value' => '', '_vault_identifier' => self::FIRST, '_vault_checksum' => 'synthetic-checksum'], 1];
        yield 'a first secret' => [['value' => self::NEW_VALUE, '_vault_identifier' => '', '_vault_checksum' => ''], 2];
    }

    /**
     * The right to edit the parent matters only for a change of the secret the
     * two records share.
     *
     * @param array<string, string> $submission
     */
    #[Test]
    #[DataProvider('savesThatChangeNoStoredSecret')]
    public function aSaveThatChangesNoStoredSecretNeedsNoRightForTheParent(array $submission, int $secrets): void
    {
        $this->seedTranslationOfAForbiddenParent();
        $submitted = ['flex_a' => $this->flex(['token' => $submission])];
        $this->submit(10, $submitted);

        $this->save(11, $submitted);

        self::assertSame([], $this->editorLog);
        self::assertCount($secrets, $this->secrets);
        self::assertSame('synthetic-secret-old', $this->secretOf(self::FIRST));
    }

    #[Test]
    public function aFailedLookupOfTheRelatedRecordsIsReportedUnderOneReference(): void
    {
        $this->addRow(10, ['flex_a' => $this->flex(['token' => self::FIRST])]);
        $this->secrets           = [self::FIRST => 'synthetic-secret-old'];
        $this->unreadableColumns = ['l10n_parent'];

        $this->save(10, ['flex_a' => $this->flex(['token' => self::rotate(self::FIRST)])]);

        self::assertSame(self::FIRST, $this->storedAt(10, 'token'));
        self::assertSame([self::FIRST => 'synthetic-secret-old'], $this->secrets);
        $this->assertServerLogNames(0, ['table' => self::TABLE, 'flexField' => 'flex_a', 'fieldPath' => 'token', 'uid' => 10, 'identifier' => self::FIRST]);
        $this->assertEditorWasTold(10, 2, 1, 'field "token" of "flex_a" was', $this->referenceOf(0));
    }

    #[Test]
    public function aClearEmptiesATranslationThatStillHoldsTheSecret(): void
    {
        $this->addRow(10, ['flex_a' => $this->flex(['token' => self::FIRST])]);
        $this->addRow(11, ['l10n_parent' => '10', 'flex_a' => $this->flex(['label' => 'kept', 'token' => self::FIRST])]);
        $this->secrets = [self::FIRST => 'synthetic-secret-old'];

        $this->save(10, ['flex_a' => $this->flex(['token' => self::clear(self::FIRST)])]);

        self::assertSame([], $this->secrets);
        self::assertSame(['kept', ''], [$this->storedAt(11, 'label'), $this->storedAt(11, 'token')]);
        self::assertSame([], $this->editorLog);
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function workspaceRecords(): iterable
    {
        yield 'a version of a live record' => ['10', '10'];
        yield 'a record of the workspace only' => ['0', '20'];
    }

    /**
     * A translation points at the live record of a version, and at the record
     * itself where that exists in the workspace only.
     */
    #[Test]
    #[DataProvider('workspaceRecords')]
    public function aClearInAWorkspaceEmptiesTheTranslationOfThatWorkspace(string $live, string $parent): void
    {
        $this->backendUser->workspace = 1;
        $this->addRow(10, ['flex_a' => $this->flex(['token' => ''])]);
        $this->addRow(20, ['t3ver_oid' => $live, 't3ver_wsid' => '1', 'flex_a' => $this->flex(['token' => self::FIRST])]);
        $this->addRow(21, ['l10n_parent' => $parent, 't3ver_wsid' => '1', 'flex_a' => $this->flex(['token' => self::FIRST])]);
        $this->secrets = [self::FIRST => 'synthetic-secret-old'];

        $this->save(20, ['flex_a' => $this->flex(['token' => self::clear(self::FIRST)])]);

        self::assertSame([], $this->secrets);
        self::assertSame('', $this->storedAt(21, 'token'));
        self::assertSame([], $this->editorLog);
    }

    #[Test]
    public function aClearNeedsNoCleanupOfTranslations(): void
    {
        $this->subject = $this->createSubject(emptiesTranslations: false);
        $this->addRow(10, ['flex_a' => $this->flex(['token' => self::FIRST])]);
        $this->secrets = [self::FIRST => 'synthetic-secret-old'];

        $this->save(10, ['flex_a' => $this->flex(['token' => self::clear(self::FIRST)])]);

        self::assertSame([], $this->secrets);
        self::assertSame([], $this->editorLog);
    }

    /**
     * Core calls no hook when a data map run throws. What that run left to do
     * is not done by the next run of the same DataHandler.
     */
    #[Test]
    public function aRetypeInARunThatThrewKeepsTheOldSecretInTheNextRun(): void
    {
        $this->addRow(10, ['flex_a' => $this->flex(['token' => self::FIRST])]);
        $this->secrets = [self::FIRST => 'synthetic-secret-old'];
        $this->subject->processDatamap_beforeStart($this->dataHandler);
        $this->writeRecord(10, ['flex_a' => $this->flex(['token' => self::retype(self::FIRST)])]);

        $this->save(12, ['title' => 'another record']);

        self::assertSame('synthetic-secret-old', $this->secretOf(self::FIRST));
    }

    #[Test]
    public function aClearInARunThatThrewEmptiesNoTranslationInTheNextRun(): void
    {
        $this->addRow(10, ['flex_a' => $this->flex(['token' => self::FIRST])]);
        $this->addRow(11, ['l10n_parent' => '10', 'flex_a' => $this->flex(['token' => self::FIRST])]);
        $this->secrets = [self::FIRST => 'synthetic-secret-old'];
        $this->subject->processDatamap_beforeStart($this->dataHandler);
        $this->writeRecord(10, ['flex_a' => $this->flex(['token' => self::clear(self::FIRST)])]);

        $this->save(12, ['title' => 'another record']);

        self::assertSame(self::FIRST, $this->storedAt(11, 'token'));
    }

    // ---- Workspaces ----

    /**
     * @return iterable<string, array{array<string, string>, string|int}>
     */
    public static function changesOfALiveSecret(): iterable
    {
        foreach (['rotation' => self::rotate(self::FIRST), 'retype' => self::retype(self::FIRST), 'clear' => self::clear(self::FIRST)] as $name => $submission) {
            yield $name . ' at the live uid' => [$submission, 10];
            yield $name . ' at the uid of the version' => [$submission, '20'];
        }
    }

    /**
     * @param array<string, string> $submission
     */
    #[Test]
    #[DataProvider('changesOfALiveSecret')]
    public function aLiveSecretIsNotChangedFromAWorkspace(array $submission, string|int $id): void
    {
        $this->seedVersion(self::FIRST, self::FIRST);
        $this->secrets = [self::FIRST => 'synthetic-secret-old'];

        $written = $this->writeRecord($id, ['flex_a' => $this->flex(['token' => $submission])]);

        self::assertSame(self::FIRST, $this->valueAt($written['flex_a'], 'token'));
        self::assertSame([self::FIRST => 'synthetic-secret-old'], $this->secrets);
        $this->assertEditorWasTold((int) $id, 2, 1, 'field "token" of "flex_a" was', 'only be changed in the live workspace');
    }

    /**
     * @return iterable<string, array{string, string|int}>
     */
    public static function versionsWithASecretOfTheirOwn(): iterable
    {
        yield 'the live record holds none' => ['', '20'];
        yield 'the live record holds another one' => [self::SECOND, '20'];
        yield 'submitted at the live uid' => ['', 10];
    }

    #[Test]
    #[DataProvider('versionsWithASecretOfTheirOwn')]
    public function aSecretOnlyTheVersionHoldsIsRotatedInTheWorkspace(string $live, string|int $id): void
    {
        $this->seedVersion($live, self::FIRST);
        $this->secrets = [self::FIRST => 'synthetic-secret-old'];

        $this->writeRecord($id, ['flex_a' => $this->flex(['token' => self::rotate(self::FIRST)])]);

        self::assertSame([self::FIRST => self::NEW_VALUE], $this->secrets);
        self::assertSame([], $this->editorLog);
    }

    /**
     * @return iterable<string, array{string|int}>
     */
    public static function idsOfAWorkspaceWrite(): iterable
    {
        yield 'the write that creates the version' => [10];
        yield 'a write of the version' => ['20'];
    }

    /**
     * Core submits the live uid and reports the uid of the version it created.
     */
    #[Test]
    #[DataProvider('idsOfAWorkspaceWrite')]
    public function aFirstSecretOfAVersionIsStoredWhenCoreReportsTheVersion(string|int $id): void
    {
        $this->seedVersion('', '');

        $this->writeRecord($id, ['flex_a' => $this->flex(['token' => $this->typed(self::NEW_VALUE)])], 20);

        self::assertSame([$this->storedAt(20, 'token') => self::NEW_VALUE], $this->secrets);
    }
}
