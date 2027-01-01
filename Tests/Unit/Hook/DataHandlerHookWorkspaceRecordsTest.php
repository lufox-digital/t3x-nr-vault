<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Unit\Hook;

use Netresearch\NrVault\Domain\Model\Secret;
use Netresearch\NrVault\Exception\AccessDeniedException;
use Netresearch\NrVault\Hook\DataHandlerHook;
use PHPUnit\Framework\Attributes\AllowMockObjectsWithoutExpectations;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use RuntimeException;

use function array_map;

/**
 * What the rows, the vault and the editor have after a change in a workspace.
 */
#[CoversClass(DataHandlerHook::class)]
#[AllowMockObjectsWithoutExpectations]
final class DataHandlerHookWorkspaceRecordsTest extends DataHandlerHookRecordsTestCase
{
    /**
     * The first changes an editor makes in a workspace over secrets the live
     * record holds: each field gets a draft, recorded for the version, with the
     * owner of the live secret. The live secrets are untouched.
     */
    #[Test]
    public function changesInAWorkspaceAreStagedForEachField(): void
    {
        $this->useTable();
        $this->dataHandler = $this->dataHandlerIn(3);
        $this->addRecord(1, ['api_key' => self::LIVE, 'api_secret' => self::SECOND_LIVE]);
        $this->addSecret(self::LIVE, 'live', 42);
        $this->addSecret(self::SECOND_LIVE, 'second-live', 43);
        $storedInScope         = [];
        $this->beforeVaultCall = function (string $operation, string $identifier) use (&$storedInScope): void {
            $storedInScope[] = $operation === 'store' && $this->publishScope->covers($identifier);
        };

        $this->save([1 => ['api_key' => self::typed('first', self::LIVE), 'api_secret' => self::typed('second', self::SECOND_LIVE)]]);

        self::assertSame(['live', 'second-live'], [$this->valueOf(self::LIVE), $this->valueOf(self::SECOND_LIVE)]);
        self::assertSame([self::LIVE, self::SECOND_LIVE], [$this->columnOf(1), $this->columnOf(1, 'api_secret')]);
        $drafts = [(string) $this->columnOf(2), (string) $this->columnOf(2, 'api_secret')];
        self::assertSame(['first', 'second'], array_map($this->valueOf(...), $drafts));
        self::assertSame([
            ['field' => 'api_key', 'draft' => $drafts[0], 'version' => '2'],
            ['field' => 'api_secret', 'draft' => $drafts[1], 'version' => '2'],
        ], $this->draftRecords());
        self::assertSame([42, 43], [$this->secrets[$drafts[0]]->ownerUid, $this->secrets[$drafts[1]]->ownerUid]);
        self::assertSame([true, true], $storedInScope, 'The right to change the live secret is enough to store the draft');
        self::assertSame([], $this->log);
    }

    /**
     * Another change in the workspace changes the recorded draft in place, and
     * its access stays as it is.
     */
    #[Test]
    #[DataProvider('idsOfAVersion')]
    public function aFurtherChangeInTheWorkspaceRotatesTheRecordedDraft(int $submittedId, string $checksum, bool $isHeldTwice): void
    {
        $this->useStagedDraft();
        if ($isHeldTwice) {
            $this->addRecord(2, ['api_key' => self::LIVE, 'l10n_parent' => '1']);
            $this->addVersion(12, 2, ['api_key' => self::DRAFT, 'l10n_parent' => '1']);
        }

        $this->secrets[self::DRAFT] = new Secret(identifier: self::DRAFT, ownerUid: 99);

        $this->save([$submittedId => ['api_key' => ['_vault_checksum' => $checksum] + self::typed('again', self::DRAFT)]]);

        self::assertSame('live', $this->valueOf(self::LIVE));
        $draft = (string) $this->columnOf(11);
        self::assertSame('again', $this->valueOf($draft));
        self::assertSame([['field' => 'api_key', 'draft' => $draft, 'version' => '11']], $this->draftRecords());
        self::assertSame(self::DRAFT, $draft);
        self::assertSame(99, $this->secrets[$draft]->ownerUid);
        self::assertSame([], $this->log);
    }

    /**
     * @return iterable<string, array{int, string, bool}>
     */
    public static function idsOfAVersion(): iterable
    {
        yield 'core passes the live uid' => [1, 'checksum', false];
        yield 'core passes the uid of the version' => [11, 'checksum', false];
        yield 'the clear control was used before typing' => [11, '', false];
        yield 'a translation holds the draft too' => [1, 'checksum', true];
    }

    /**
     * A value typed for a field the workspace cleared is a new draft over the
     * live secret.
     */
    #[Test]
    public function aValueTypedForAFieldTheWorkspaceClearedIsStagedAgain(): void
    {
        $this->useStagedDraft(draft: '');

        $this->save([1 => ['api_key' => self::typed('again')]]);

        self::assertSame('live', $this->valueOf(self::LIVE));
        $draft = (string) $this->columnOf(11);
        self::assertSame('again', $this->valueOf($draft));
        self::assertSame([['field' => 'api_key', 'draft' => $draft, 'version' => '11']], $this->draftRecords());
    }

    /**
     * A version that holds a secret of its own, which the workspace did not
     * record: only one that is linked to this field of this record, and that no
     * other row holds, is changed. Any other one stays and a draft is stored.
     *
     * @param array<string, mixed> $link
     */
    #[Test]
    #[DataProvider('secretsAVersionHolds')]
    public function aVersionsOwnSecretIsReusedOnlyWhenItIsItsOwn(array $link, bool $isHeldTwice, bool $isReused): void
    {
        $this->useTable();
        $this->dataHandler = $this->dataHandlerIn(3);
        $this->addRecord(1, ['api_key' => self::LIVE]);
        $this->addVersion(11, 1, ['api_key' => self::OTHER]);
        $this->addSecret(self::LIVE, 'live');
        $this->addSecret(self::OTHER, 'own', 99, $link);
        if ($isHeldTwice) {
            $this->addVersion(12, 1, ['api_key' => self::OTHER], 4);
        }

        $this->save([11 => ['api_key' => self::typed('changed', self::OTHER)]]);

        self::assertSame('live', $this->valueOf(self::LIVE));
        $draft = (string) $this->columnOf(11);
        self::assertSame('changed', $this->valueOf($draft));
        self::assertSame($isReused, $draft === self::OTHER);
        self::assertSame($isReused ? 'changed' : 'own', $this->valueOf(self::OTHER));
        self::assertSame(1, $this->secrets[$draft]->ownerUid, 'The draft has the access of the live secret');
        self::assertSame([['field' => 'api_key', 'draft' => $draft, 'version' => '11']], $this->draftRecords());
    }

    /**
     * @return iterable<string, array{array<string, mixed>, bool, bool}>
     */
    public static function secretsAVersionHolds(): iterable
    {
        $link = ['table' => self::TABLE, 'field' => 'api_key', 'uid' => 1];

        yield 'its own' => [$link, false, true];
        yield 'its own, held by another version too' => [$link, true, false];
        yield 'of another field' => [['field' => 'api_secret'] + $link, false, false];
        yield 'of another record' => [['uid' => 6] + $link, false, false];
    }

    /**
     * The new draft cannot take the access of the live secret: it is deleted
     * again, the version holds what it held, and the editor reads which field
     * was not saved.
     */
    #[Test]
    public function aDraftWithoutTheAccessOfTheLiveSecretIsNotKept(): void
    {
        $this->useTable();
        $this->dataHandler = $this->dataHandlerIn(3);
        $this->addRecord(1, ['api_key' => self::LIVE]);
        $this->addSecret(self::LIVE, 'live');
        $this->savesNoSecret = true;

        $this->save([1 => ['title' => 'Changed', 'api_key' => self::typed('first', self::LIVE)]]);

        self::assertSame(['Changed', self::LIVE], [$this->columnOf(2, 'title'), $this->columnOf(2)]);
        self::assertSame([self::LIVE => self::PLAINTEXT . 'live'], $this->vault);
        self::assertSame([], $this->draftRecords());
        $this->assertVaultErrorFor(2, 'api_key');
        self::assertStringContainsString('was not saved', $this->log[0]['message']);
    }

    /**
     * A clear in a workspace is recorded for the version. The draft goes with
     * it, unless another row holds it. The live secret stays until the version
     * is published.
     */
    #[Test]
    #[DataProvider('holdersOfADraft')]
    public function aClearInAWorkspaceDeletesTheDraftOnly(bool $isHeldTwice): void
    {
        $this->useStagedDraft();
        if ($isHeldTwice) {
            $this->addVersion(16, 6, ['api_key' => self::DRAFT]);
        }

        $this->save([1 => ['api_key' => self::cleared(self::DRAFT)]]);

        self::assertSame($isHeldTwice ? 'staged' : null, $this->valueOf(self::DRAFT));
        self::assertSame('live', $this->valueOf(self::LIVE));
        self::assertSame([self::LIVE, ''], [$this->columnOf(1), $this->columnOf(11)]);
        self::assertSame([['field' => 'api_key', 'draft' => '', 'version' => '11']], $this->draftRecords());
        self::assertSame([], $this->log);
        self::assertSame([], $this->flashMessages);
    }

    /**
     * @return iterable<string, array{bool}>
     */
    public static function holdersOfADraft(): iterable
    {
        yield 'only the version holds it' => [false];
        yield 'a version of another record holds it too' => [true];
    }

    /**
     * A translation in the same workspace that holds the draft is cleared with
     * its default record, recorded for its own version and its live record.
     */
    #[Test]
    public function aClearInAWorkspaceReachesTheTranslationThatHoldsTheDraft(): void
    {
        $this->useStagedDraft();
        $this->addRecord(2, ['api_key' => self::LIVE, 'l10n_parent' => '1']);
        $this->addVersion(12, 2, ['api_key' => self::DRAFT, 'l10n_parent' => '1']);

        $this->save([11 => ['api_key' => self::cleared(self::DRAFT)]]);

        self::assertSame(['', ''], [$this->columnOf(11), $this->columnOf(12)]);
        self::assertSame([self::LIVE, self::LIVE], [$this->columnOf(1), $this->columnOf(2)]);
        self::assertSame([self::LIVE], array_keys($this->secrets));
        self::assertSame([
            ['field' => 'api_key', 'draft' => '', 'version' => '11'],
            ['field' => 'api_key', 'draft' => '', 'version' => '12'],
        ], $this->draftRecords());
    }

    /**
     * A clear that cannot be recorded is given up: the draft stays, the version
     * holds it again, and the editor reads which field was not cleared.
     */
    #[Test]
    public function aClearThatCannotBeRecordedKeepsTheDraft(): void
    {
        $this->useStagedDraft();
        $this->tables->beforeUpdate = static function (string $table): void {
            if ($table === self::DRAFTS) {
                throw new RuntimeException('database down', 1799000020);
            }
        };

        $this->save([11 => ['api_key' => self::cleared(self::DRAFT), 'api_secret' => self::typed('second')]]);

        self::assertSame('second', $this->valueOf((string) $this->columnOf(11, 'api_secret')), 'The next field is saved');
        self::assertSame(self::DRAFT, $this->columnOf(11));
        self::assertSame('staged', $this->valueOf(self::DRAFT));
        self::assertSame([['field' => 'api_key', 'draft' => self::DRAFT, 'version' => '11']], $this->draftRecords());
        $this->assertVaultErrorFor(11, 'api_key');
    }

    /**
     * Who may not change or delete the live secret cannot stage that, and reads
     * which field was left out.
     */
    #[Test]
    public function aClearIsNotStagedWithoutTheRightToDeleteTheLiveSecret(): void
    {
        $this->useStagedDraft();
        $this->beforeVaultCall = static function (string $operation, string $identifier): void {
            if ($operation === 'assertDeletable') {
                throw AccessDeniedException::forIdentifier($identifier, 'refused');
            }
        };

        $this->save([11 => ['title' => 'Changed', 'api_key' => self::cleared(self::DRAFT)]]);

        self::assertSame(['Changed', self::DRAFT], [$this->columnOf(11, 'title'), $this->columnOf(11)]);
        self::assertSame('staged', $this->valueOf(self::DRAFT));
        self::assertCount(1, $this->log);
        self::assertStringContainsString('field "api_key"', $this->log[0]['message']);
        self::assertStringContainsString('may delete', $this->log[0]['message']);
    }

    /**
     * Core hands the change of the default record on to its translation, which
     * has a draft of its own by now: that draft gets the new value. A secret
     * nobody recorded as its draft, and a cleared field, stay as they are.
     */
    #[Test]
    #[DataProvider('draftsOfATranslation')]
    public function aTranslationWithItsOwnDraftFollowsTheChangeOfItsParent(string $held, ?string $recorded, string $expectedValue): void
    {
        $this->useTable(['api_key' => self::SYNCHRONISED_FIELD]);
        $this->useStagedDraft(fields: null);
        $this->addRecord(2, ['api_key' => self::LIVE, 'l10n_parent' => '1', 'l10n_state' => self::FOLLOWS_PARENT]);
        $this->addVersion(12, 2, ['api_key' => $held, 'l10n_parent' => '1', 'l10n_state' => self::FOLLOWS_PARENT]);
        $this->addSecret(self::OTHER, 'translation');
        if ($recorded !== null) {
            $this->addDraftRecord(2, 12, $recorded, self::LIVE);
        }

        $submitted = ['api_key' => self::typed('again', self::DRAFT)];
        $this->save([1 => $submitted, 2 => $submitted]);

        self::assertSame('again', $this->valueOf(self::DRAFT));
        self::assertSame($expectedValue, $this->valueOf(self::OTHER));
        self::assertSame('live', $this->valueOf(self::LIVE));
        self::assertSame($held, $this->columnOf(12));
    }

    /**
     * @return iterable<string, array{string, string|null, string}>
     */
    public static function draftsOfATranslation(): iterable
    {
        yield 'its recorded draft' => [self::OTHER, self::OTHER, 'again'];
        yield 'a secret that was not recorded' => [self::OTHER, null, 'translation'];
        yield 'another secret than the recorded one' => [self::OTHER, self::SECOND_DRAFT, 'translation'];
        yield 'a field it has cleared' => ['', '', 'translation'];
    }

    /**
     * A translation shares a field that cannot be translated with its default
     * record: in a workspace with the current version of it, in the live
     * workspace with the live row.
     */
    #[Test]
    #[DataProvider('workspacesOfASharedField')]
    public function aTranslationGetsTheIdentifierItsDefaultRecordHoldsInTheWorkspace(int $workspace, bool $withDataHandler, string $expected): void
    {
        $this->useTable(['api_key' => self::SHARED_FIELD]);
        $this->dataHandler = $this->dataHandlerIn($workspace);
        $this->addRecord(1, ['api_key' => self::LIVE]);
        $this->addRecord(2, ['l10n_parent' => '1']);
        $this->addVersion(11, 1, ['api_key' => self::DRAFT]);
        $this->addVersion(10, 1, ['api_key' => self::OTHER, 'deleted' => '1']);
        $this->addVersion(13, 1, ['api_key' => self::OTHER], 1);
        $fields = ['api_key' => self::typed('ignored')];

        $this->subject->processDatamap_preProcessFieldArray($fields, self::TABLE, 2, $withDataHandler ? $this->dataHandler : null);

        self::assertSame(['api_key' => $expected], $fields);
    }

    /**
     * @return iterable<string, array{int, bool, string}>
     */
    public static function workspacesOfASharedField(): iterable
    {
        yield 'in the workspace' => [3, true, self::DRAFT];
        yield 'in the live workspace' => [0, true, self::LIVE];
        yield 'without a DataHandler' => [0, false, self::LIVE];
    }

    /**
     * A default record has no parent, and takes over nothing from a record that
     * exists only in the workspace.
     */
    #[Test]
    public function aDefaultRecordKeepsItsOwnSharedField(): void
    {
        $this->useTable(['api_key' => self::SHARED_FIELD]);
        $this->dataHandler = $this->dataHandlerIn(3);
        $this->addRecord(1);
        $this->addVersion(13, 0, ['api_key' => self::OTHER]);
        $this->addSecret(self::OTHER, 'other');

        $this->save([1 => ['api_key' => self::typed('own')]]);

        self::assertSame('own', $this->valueOf((string) $this->columnOf(14)));
        self::assertSame('other', $this->valueOf(self::OTHER));
    }
}
