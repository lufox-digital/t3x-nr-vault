<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Unit\Hook;

use Netresearch\NrVault\Hook\WorkspaceVersionLookup;
use Netresearch\NrVault\Tests\Unit\TestCase;
use PHPUnit\Framework\Attributes\AllowMockObjectsWithoutExpectations;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use TYPO3\CMS\Core\Database\ConnectionPool;
use TYPO3\CMS\Core\DataHandling\DataHandler;
use TYPO3\CMS\Core\Information\Typo3Version;

/**
 * Which rows each lookup finds and which it leaves out. A secret of a row that
 * is missed stays in the vault; one of a row too many is deleted in use.
 */
#[CoversClass(WorkspaceVersionLookup::class)]
#[AllowMockObjectsWithoutExpectations]
final class WorkspaceVersionLookupRowsTest extends TestCase
{
    use WorkspaceVersionLookupRowsTrait;

    private const TABLE = 'tx_versioned';

    private const PLAIN = 'tx_plain';

    private const PARENT = 'tx_parent';

    private const IDENTIFIER = '01937b6e-4b6c-7abc-8def-0123456789ab';

    private const XML = '<data><key>' . self::IDENTIFIER . '</key></data>';

    private WorkspaceVersionLookup $subject;

    protected function setUp(): void
    {
        parent::setUp();

        $GLOBALS['TCA'][self::TABLE]['ctrl'] = [
            'versioningWS'          => true,
            'delete'                => 'deleted',
            'transOrigPointerField' => 'l10n_parent',
            'translationSource'     => 'l10n_source',
        ];
        $GLOBALS['TCA'][self::PLAIN]['ctrl']  = ['delete' => 'deleted', 'transOrigPointerField' => 'l10n_parent'];
        $GLOBALS['TCA'][self::PARENT]['ctrl'] = ['versioningWS' => true];

        $this->subject = new WorkspaceVersionLookup($this->poolOverRows());
    }

    #[Test]
    public function aDataHandlerWithoutAUserWorksInTheLiveWorkspace(): void
    {
        $dataHandler = $this->createMock(DataHandler::class);

        self::assertSame(0, $this->subject->workspaceOf($dataHandler));
        self::assertSame(0, $this->subject->workspaceOfWrite(self::TABLE, $dataHandler));
    }

    /**
     * @param array<string, mixed> $columns
     */
    #[Test]
    #[DataProvider('rowsCoreKept')]
    public function aRowIsGoneOnlyWhenItIsDeleted(array $columns, bool $expected): void
    {
        $this->rows[self::TABLE] = [['uid' => 8, 'deleted' => 0], $columns + ['uid' => 9]];

        self::assertSame($expected, $this->subject->rowExists(self::TABLE, 9));
    }

    /**
     * @return iterable<string, array{array<string, mixed>, bool}>
     */
    public static function rowsCoreKept(): iterable
    {
        yield 'a visible row' => [[], true];
        yield 'a hidden row' => [['hidden' => 1], true];
        yield 'a row that starts later' => [['starttime' => PHP_INT_MAX], true];
        yield 'a row that has ended' => [['endtime' => 1], true];
        yield 'a soft-deleted row' => [['deleted' => 1], false];
        yield 'another row' => [['uid' => 10], false];
    }

    /**
     * @param list<array<string, mixed>> $versions
     */
    #[Test]
    #[DataProvider('versionsOfARecord')]
    public function theVersionOfARecordIsTheOneOfItsWorkspace(array $versions, bool $currentOnly, ?int $expected): void
    {
        $this->rows[self::TABLE] = [['uid' => 7, 't3ver_oid' => 0, 't3ver_wsid' => 0, 'deleted' => 0], ...$versions];

        $version = $currentOnly
            ? $this->subject->versionOf(self::TABLE, 7, 2, true)
            : $this->subject->versionOf(self::TABLE, 7, 2);

        self::assertSame($expected, $version['uid'] ?? null);
    }

    /**
     * @return iterable<string, array{list<array<string, mixed>>, bool, int|null}>
     */
    public static function versionsOfARecord(): iterable
    {
        $version = ['uid' => 20, 't3ver_oid' => 7, 't3ver_wsid' => 2, 'deleted' => 0];

        yield 'its version' => [[$version], false, 20];
        yield 'a version of another workspace' => [[['t3ver_wsid' => 1] + $version], false, null];
        yield 'a version of another record' => [[['t3ver_oid' => 8] + $version], false, null];
        yield 'a soft-deleted version, which a discard has to reach' => [[['deleted' => 1] + $version], false, 20];
        yield 'a soft-deleted version is not the current one' => [[['deleted' => 1] + $version], true, null];
        yield 'the newest of several current ones' => [[$version, ['uid' => 22] + $version, ['uid' => 21] + $version, ['uid' => 23, 'deleted' => 1] + $version], true, 22];
    }

    #[Test]
    public function aTableWithoutSoftDeleteHasOnlyCurrentVersions(): void
    {
        unset($GLOBALS['TCA'][self::TABLE]['ctrl']['delete']);
        $this->rows[self::TABLE] = [['uid' => 20, 't3ver_oid' => 7, 't3ver_wsid' => 2]];

        self::assertSame($this->rows[self::TABLE][0], $this->subject->versionOf(self::TABLE, 7, 2, true));
    }

    /**
     * Numbers are text on some database drivers.
     */
    #[Test]
    public function theVersionsThatHoldASecretAreThoseOfTheGivenRecords(): void
    {
        $this->rows[self::TABLE] = [
            $this->holder(7),
            $this->holder('73', ['t3ver_oid' => '8', 't3ver_wsid' => '2']),
            $this->holder('71', ['t3ver_oid' => '7', 't3ver_wsid' => '1']),
            $this->holder(74, ['t3ver_oid' => 7, 't3ver_wsid' => 3, 'deleted' => 1]),
            $this->holder(75, ['t3ver_oid' => 0, 't3ver_wsid' => 1, 'l10n_parent' => 7]),
            $this->holder(76, ['t3ver_oid' => 9, 't3ver_wsid' => 1]),
            $this->holder(77, ['t3ver_oid' => 7, 't3ver_wsid' => 1, 'api_key' => 'another']),
            $this->holder(78, ['t3ver_oid' => 7, 't3ver_wsid' => 1, 'api_key' => self::XML]),
            $this->holder(79, ['l10n_parent' => 7]),
        ];

        self::assertSame([
            ['uid' => 71, 'workspace' => 1, 'live' => 7, 'value' => self::IDENTIFIER],
            ['uid' => 73, 'workspace' => 2, 'live' => 8, 'value' => self::IDENTIFIER],
            ['uid' => 74, 'workspace' => 3, 'live' => 7, 'value' => self::IDENTIFIER],
            ['uid' => 75, 'workspace' => 1, 'live' => 0, 'value' => self::IDENTIFIER],
        ], $this->subject->versionsHolding(self::TABLE, 'api_key', self::IDENTIFIER, [7, 8]));
    }

    #[Test]
    public function aVersionHoldsASecretInsideItsFlexForm(): void
    {
        $this->rows[self::TABLE] = [
            $this->holder(71, ['t3ver_oid' => 7, 't3ver_wsid' => 1, 'api_key' => self::XML]),
            $this->holder(72, ['t3ver_oid' => 7, 't3ver_wsid' => 2, 'api_key' => '<data/>']),
        ];

        self::assertSame(
            [['uid' => 71, 'workspace' => 1, 'live' => 7, 'value' => self::XML]],
            $this->subject->versionsHolding(self::TABLE, 'api_key', self::IDENTIFIER, [7], true),
        );
    }

    /**
     * An underscore is a wildcard in SQL, and a part of many identifiers.
     */
    #[Test]
    public function anUnderscoreInAnIdentifierStandsForItself(): void
    {
        $this->rows[self::TABLE] = [
            $this->holder(71, ['t3ver_oid' => 7, 't3ver_wsid' => 1, 'api_key' => '<data><key>my_key</key></data>']),
            $this->holder(72, ['t3ver_oid' => 7, 't3ver_wsid' => 1, 'api_key' => '<data><key>my-key</key></data>']),
            $this->holder(81, ['l10n_parent' => 7, 'api_key' => '<data><key>my_key</key></data>']),
            $this->holder(82, ['l10n_parent' => 7, 'api_key' => '<data><key>my-key</key></data>']),
        ];

        self::assertSame([71], array_column($this->subject->versionsHolding(self::TABLE, 'api_key', 'my_key', [7], true), 'uid'));
        self::assertSame([81], array_column($this->subject->translationsHolding(self::TABLE, 'api_key', 'my_key', 7, 0, true), 'uid'));
    }

    /**
     * A table without translations has no pointer to ask for.
     */
    #[Test]
    public function aTableWithoutTranslationsHasTheVersionsOfItsRecords(): void
    {
        unset($GLOBALS['TCA'][self::TABLE]['ctrl']['transOrigPointerField']);
        $this->rows[self::TABLE] = [$this->holder(71, ['t3ver_oid' => 7, 't3ver_wsid' => 1])];

        self::assertSame([71], array_column($this->subject->versionsHolding(self::TABLE, 'api_key', self::IDENTIFIER, [7]), 'uid'));
    }

    #[Test]
    public function noVersionIsLookedUpWithoutARecordOrInATableWithoutVersions(): void
    {
        $pool = $this->createMock(ConnectionPool::class);
        $pool->expects(self::never())->method('getQueryBuilderForTable');
        $subject = new WorkspaceVersionLookup($pool);

        self::assertSame([], $subject->versionsHolding(self::TABLE, 'api_key', self::IDENTIFIER, []));
        self::assertSame([], $subject->versionsHolding(self::PLAIN, 'api_key', self::IDENTIFIER, [7]));
    }

    /**
     * @param list<array{uid: int, live: int, value: string}> $expected
     */
    #[Test]
    #[DataProvider('translationsInAWorkspace')]
    public function theTranslationsThatHoldASecretAreThoseOfOneWorkspace(int $workspace, bool $embedded, array $expected): void
    {
        $this->rows[self::TABLE] = [
            $this->holder('12', ['l10n_parent' => 5]),
            $this->holder(11, ['l10n_source' => 5, 'deleted' => 1]),
            $this->holder(13, ['l10n_parent' => 6]),
            $this->holder(14, ['l10n_parent' => 5, 'api_key' => 'another']),
            $this->holder(15, ['l10n_parent' => 5, 'api_key' => self::XML]),
            $this->holder(21, ['l10n_parent' => 5, 't3ver_oid' => '12', 't3ver_wsid' => 1]),
        ];

        self::assertSame($expected, $this->subject->translationsHolding(self::TABLE, 'api_key', self::IDENTIFIER, 5, $workspace, $embedded));
    }

    /**
     * @return iterable<string, array{int, bool, list<array{uid: int, live: int, value: string}>}>
     */
    public static function translationsInAWorkspace(): iterable
    {
        yield 'live' => [0, false, [
            ['uid' => 11, 'live' => 0, 'value' => self::IDENTIFIER],
            ['uid' => 12, 'live' => 0, 'value' => self::IDENTIFIER],
        ]];
        yield 'in the workspace' => [1, false, [['uid' => 21, 'live' => 12, 'value' => self::IDENTIFIER]]];
        yield 'in another workspace' => [2, false, []];
    }

    #[Test]
    public function noTranslationIsLookedUpWithoutARecordOrAPointerToIt(): void
    {
        unset($GLOBALS['TCA'][self::PLAIN]['ctrl']['transOrigPointerField']);
        $this->rows[self::TABLE] = [$this->holder(12)];
        $this->rows[self::PLAIN] = [['uid' => 12, 'api_key' => self::IDENTIFIER]];

        self::assertSame([], $this->subject->translationsHolding(self::TABLE, 'api_key', self::IDENTIFIER, 0, 0, false));
        self::assertSame([], $this->subject->translationsHolding(self::PLAIN, 'api_key', self::IDENTIFIER, 5, 0, false));
    }

    #[Test]
    public function aTranslationHoldsASecretInsideItsFlexForm(): void
    {
        $this->rows[self::TABLE] = [
            $this->holder(14, ['l10n_parent' => 5, 'api_key' => '<data/>']),
            $this->holder(15, ['l10n_parent' => 5, 'api_key' => self::XML]),
        ];

        self::assertSame(
            [['uid' => 15, 'live' => 0, 'value' => self::XML]],
            $this->subject->translationsHolding(self::TABLE, 'api_key', self::IDENTIFIER, 5, 0, true),
        );
    }

    /**
     * It has no column for a version or a source, so none is asked for.
     */
    #[Test]
    public function aTableWithoutVersionsHasTheTranslationsOfItsRecord(): void
    {
        $this->rows[self::PLAIN] = [['uid' => 12, 'l10n_parent' => 5, 'api_key' => self::IDENTIFIER]];

        self::assertSame(
            [['uid' => 12, 'live' => 0, 'value' => self::IDENTIFIER]],
            $this->subject->translationsHolding(self::PLAIN, 'api_key', self::IDENTIFIER, 5, 1, false),
        );
    }

    /**
     * @param array<string, mixed> $record
     */
    #[Test]
    #[DataProvider('incompleteRecords')]
    public function aDeleteIsJudgedByTheNumbersTheRecordHolds(array $record, bool $expected): void
    {
        $dataHandler                     = $this->createMock(DataHandler::class);
        $dataHandler->BE_USER            = $this->createMockBackendUser();
        $dataHandler->BE_USER->workspace = 1;

        self::assertSame($expected, $this->subject->deleteMakesAPlaceholder(self::TABLE, ['uid' => 8] + $record, $dataHandler));
    }

    /**
     * @return iterable<string, array{array<string, mixed>, bool}>
     */
    public static function incompleteRecords(): iterable
    {
        // Core deletes the live record of a modified version from 14.3.11 on.
        $deletesLiveRecord = version_compare((new Typo3Version())->getVersion(), '14.3.11', '>=');

        yield 'a live row with text numbers' => [['t3ver_wsid' => '0'], true];
        yield 'a row without a workspace' => [[], true];
        yield 'a modified version with text numbers' => [['t3ver_wsid' => '1', 't3ver_oid' => '7', 't3ver_state' => '0'], $deletesLiveRecord];
        yield 'a version without a state' => [['t3ver_wsid' => 1, 't3ver_oid' => 7], $deletesLiveRecord];
        yield 'a version without a live record' => [['t3ver_wsid' => 1, 't3ver_state' => 0], false];
    }

    /**
     * Core discards the children with the version, whichever column holds them.
     */
    #[Test]
    public function everyInlineColumnOfATableIsFollowed(): void
    {
        $GLOBALS['TCA'][self::PARENT]['columns'] = [
            'title'    => ['config' => ['type' => 'input']],
            'broken'   => ['config' => ['type' => 'inline', 'foreign_table' => ['x'], 'foreign_field' => 'parent']],
            'children' => $this->inline(self::TABLE),
            'nested'   => $this->inline(self::PARENT),
        ];

        self::assertSame([self::TABLE, self::PARENT], array_column($this->subject->cascadingInlineRelations(self::PARENT), 'table'));
    }

    #[Test]
    public function theChildrenOfADiscardedVersionAreTheWorkspaceRowsOfItsRecord(): void
    {
        $GLOBALS['TCA'][self::PARENT]['columns'] = ['children' => $this->inline(self::TABLE, ['foreign_table_field' => 'parenttable', 'foreign_match_fields' => ['kind' => 'a']])];
        $child                                   = ['parent' => 7, 'parenttable' => self::PARENT, 'kind' => 'a', 't3ver_wsid' => 2];
        $this->rows[self::TABLE]                 = [
            ['uid' => 30, 't3ver_wsid' => 0] + $child,
            ['uid' => 35, 'deleted' => 1] + $child,
            ['uid' => '31', 't3ver_wsid' => '2'] + $child,
            ['uid' => 32, 'parent' => 70] + $child,
            ['uid' => 33, 't3ver_wsid' => 1] + $child,
            ['uid' => 34, 'parent' => 8] + $child,
            ['uid' => 36, 'parenttable' => 'tx_other'] + $child,
            ['uid' => 37, 'kind' => 'b'] + $child,
        ];

        self::assertSame(
            [[self::TABLE, '31'], [self::TABLE, 32], [self::TABLE, 35]],
            $this->discarded(['uid' => '70', 't3ver_oid' => '7'], 2),
        );
    }

    /**
     * A record that exists in the workspace only is named by its own uid.
     */
    #[Test]
    public function aNewRecordOfTheWorkspaceHasTheChildrenThatNameIt(): void
    {
        $GLOBALS['TCA'][self::PARENT]['columns'] = ['children' => $this->inline(self::TABLE)];
        $this->rows[self::TABLE]                 = [
            ['uid' => 31, 'parent' => 70, 't3ver_wsid' => 2],
            ['uid' => 32, 'parent' => 0, 't3ver_wsid' => 2],
        ];

        self::assertSame([[self::TABLE, 31]], $this->discarded(['uid' => 70, 't3ver_oid' => 0], 2));
    }

    /**
     * Two tables count their uids on their own, so the same uid in another
     * table is another row.
     */
    #[Test]
    public function grandchildrenAreFoundAndNoRowIsVisitedTwice(): void
    {
        $GLOBALS['TCA'][self::PARENT]['columns'] = ['children' => $this->inline(self::TABLE), 'again' => $this->inline(self::TABLE)];
        $GLOBALS['TCA'][self::TABLE]['columns']  = ['nested' => $this->inline(self::PARENT)];
        $this->rows[self::TABLE]                 = [
            ['uid' => 70, 'parent' => 70, 't3ver_wsid' => 2],
            ['uid' => 71, 'parent' => 70, 't3ver_wsid' => 2],
        ];
        $this->rows[self::PARENT] = [
            ['uid' => 70, 'parent' => 71, 't3ver_wsid' => 2],
            ['uid' => 80, 'parent' => 71, 't3ver_wsid' => 2],
        ];

        self::assertSame(
            [[self::TABLE, 70], [self::TABLE, 71], [self::PARENT, 80]],
            $this->discarded(['uid' => 70], 2),
        );
    }

    #[Test]
    public function aVersionWithoutAUidHasNoChildren(): void
    {
        $GLOBALS['TCA'][self::PARENT]['columns'] = ['children' => $this->inline(self::TABLE)];
        $this->rows[self::TABLE]                 = [['uid' => 31, 'parent' => 0, 't3ver_wsid' => 2]];

        self::assertSame([], $this->discarded([], 2));
    }

    /**
     * @param array<string, mixed> $version
     *
     * @return list<array{string, mixed}> table and uid of each row
     */
    private function discarded(array $version, int $workspace): array
    {
        $found = [];
        foreach ($this->subject->discardedInlineChildren(self::PARENT, $version, $workspace) as $child) {
            $found[] = [$child['table'], $child['row']['uid'] ?? null];
        }

        return $found;
    }

    /**
     * @param array<string, mixed> $config
     *
     * @return array{config: array<string, mixed>}
     */
    private function inline(string $table, array $config = []): array
    {
        return ['config' => $config + ['type' => 'inline', 'foreign_table' => $table, 'foreign_field' => 'parent']];
    }

    /**
     * @param array<string, mixed> $columns
     *
     * @return array<string, mixed>
     */
    private function holder(int|string $uid, array $columns = []): array
    {
        return $columns + [
            'uid'         => $uid,
            't3ver_oid'   => 0,
            't3ver_wsid'  => 0,
            'l10n_parent' => 0,
            'l10n_source' => 0,
            'deleted'     => 0,
            'api_key'     => self::IDENTIFIER,
        ];
    }
}
