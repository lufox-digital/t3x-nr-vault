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
use PHPUnit\Framework\MockObject\MockObject;
use TYPO3\CMS\Core\Database\ConnectionPool;
use TYPO3\CMS\Core\DataHandling\DataHandler;
use TYPO3\CMS\Core\Information\Typo3Version;

#[CoversClass(WorkspaceVersionLookup::class)]
#[AllowMockObjectsWithoutExpectations]
final class WorkspaceVersionLookupTest extends TestCase
{
    private const VERSIONED = 'tx_versioned';

    private const PLAIN = 'tx_plain';

    private ConnectionPool&MockObject $connectionPool;

    private WorkspaceVersionLookup $subject;

    protected function setUp(): void
    {
        parent::setUp();

        $GLOBALS['TCA'][self::VERSIONED]['ctrl'] = ['versioningWS' => true];
        $GLOBALS['TCA'][self::PLAIN]['ctrl']     = [];

        $this->connectionPool = $this->createMock(ConnectionPool::class);
        $this->subject        = new WorkspaceVersionLookup($this->connectionPool);
    }

    #[Test]
    public function aWriteGoesToTheWorkspaceOnlyForAWorkspaceAwareTable(): void
    {
        $dataHandler = $this->dataHandlerIn(3);

        self::assertSame(3, $this->subject->workspaceOfWrite(self::VERSIONED, $dataHandler));
        self::assertSame(0, $this->subject->workspaceOfWrite(self::PLAIN, $dataHandler));
    }

    #[Test]
    public function theLiveWorkspaceHasNoVersionAndNeedsNoQuery(): void
    {
        $this->connectionPool->expects(self::never())->method('getQueryBuilderForTable');

        self::assertNull($this->subject->versionOf(self::VERSIONED, 7, 0));
    }

    /**
     * @param array<string, mixed> $record
     */
    #[Test]
    #[DataProvider('deleteProvider')]
    public function aDeleteMakesAPlaceholderForALiveRowInAWorkspace(string $table, array $record, int $workspace, bool $expected): void
    {
        self::assertSame(
            $expected,
            $this->subject->deleteMakesAPlaceholder($table, $record, $this->dataHandlerIn($workspace)),
        );
    }

    /**
     * @return iterable<string, array{string, array<string, mixed>, int, bool}>
     */
    public static function deleteProvider(): iterable
    {
        // Core deletes the live record of a modified version from 14.3.11 on.
        $deletesLiveRecord = version_compare((new Typo3Version())->getVersion(), '14.3.11', '>=');

        yield 'live row in a workspace' => [self::VERSIONED, ['uid' => 7, 't3ver_wsid' => 0], 1, true];
        yield 'live row in the live workspace' => [self::VERSIONED, ['uid' => 7, 't3ver_wsid' => 0], 0, false];
        yield 'table without versions' => [self::PLAIN, ['uid' => 7], 1, false];
        yield 'modified version of the workspace' => [self::VERSIONED, ['uid' => 8, 't3ver_wsid' => 1, 't3ver_oid' => 7, 't3ver_state' => 0], 1, $deletesLiveRecord];
        yield 'placeholder of the workspace' => [self::VERSIONED, ['uid' => 8, 't3ver_wsid' => 1, 't3ver_oid' => 7, 't3ver_state' => 2], 1, false];
        yield 'workspace row without a live record' => [self::VERSIONED, ['uid' => 8, 't3ver_wsid' => 1, 't3ver_oid' => 0, 't3ver_state' => 0], 1, false];
        yield 'version of another workspace' => [self::VERSIONED, ['uid' => 8, 't3ver_wsid' => 2, 't3ver_oid' => 7, 't3ver_state' => 0], 1, false];
    }

    private function dataHandlerIn(int $workspace): DataHandler&MockObject
    {
        $dataHandler                     = $this->createMock(DataHandler::class);
        $dataHandler->BE_USER            = $this->createMockBackendUser();
        $dataHandler->BE_USER->workspace = $workspace;

        return $dataHandler;
    }
}
