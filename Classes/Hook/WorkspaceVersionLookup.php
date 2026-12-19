<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Hook;

use TYPO3\CMS\Core\Database\Connection;
use TYPO3\CMS\Core\Database\ConnectionPool;
use TYPO3\CMS\Core\DataHandling\DataHandler;
use TYPO3\CMS\Core\Information\Typo3Version;

use function is_array;
use function is_numeric;
use function is_string;
use function property_exists;

/**
 * What a DataHandler hook has to know about workspaces: which workspace a
 * write or a discard happens in, which version of a live record it meets, and
 * whether core keeps the live record behind a delete placeholder.
 */
final readonly class WorkspaceVersionLookup
{
    public function __construct(
        private ConnectionPool $connectionPool,
    ) {}

    /**
     * Only a table with `ctrl.versioningWS` has versions and the t3ver_*
     * columns; core calls the discard hook for any table.
     */
    public function isWorkspaceAware(string $table): bool
    {
        /** @var array<string, array{ctrl?: array{versioningWS?: mixed}}> $tca */
        $tca = $GLOBALS['TCA'] ?? [];

        return (bool) ($tca[$table]['ctrl']['versioningWS'] ?? false);
    }

    /**
     * The workspace the DataHandler's user works in right now. Core switches
     * it while it discards the versions of a deleted live record, so it is
     * read when the discard happens, not when the command starts.
     */
    public function workspaceOf(DataHandler $dataHandler): int
    {
        /** @phpstan-ignore isset.initializedProperty */
        return isset($dataHandler->BE_USER) ? $dataHandler->BE_USER->workspace : 0;
    }

    /**
     * The workspace a write of this table goes to: the DataHandler user's
     * workspace for a workspace-aware table, 0 when core writes the live row.
     */
    public function workspaceOfWrite(string $table, DataHandler $dataHandler): int
    {
        return $this->bypassesWorkspace($dataHandler) || !$this->isWorkspaceAware($table) ? 0 : $this->workspaceOf($dataHandler);
    }

    /**
     * The version of a live record in a workspace, or null in the live
     * workspace or when there is none. Soft-deleted versions are included, as
     * a discard has to reach them; $currentOnly leaves them out and, where
     * several remain, takes the one with the highest uid.
     *
     * @return array<string, mixed>|null
     */
    public function versionOf(string $table, int $liveUid, int $workspace, bool $currentOnly = false): ?array
    {
        if ($workspace <= 0) {
            return null;
        }

        $queryBuilder = $this->connectionPool->getQueryBuilderForTable($table);
        $queryBuilder->getRestrictions()->removeAll();

        $queryBuilder
            ->select('*')
            ->from($table)
            ->where(
                $queryBuilder->expr()->eq('t3ver_oid', $queryBuilder->createNamedParameter($liveUid, Connection::PARAM_INT)),
                $queryBuilder->expr()->eq('t3ver_wsid', $queryBuilder->createNamedParameter($workspace, Connection::PARAM_INT)),
            );
        if ($currentOnly) {
            /** @var array<string, array{ctrl?: array{delete?: string}}> $tca */
            $tca         = $GLOBALS['TCA'] ?? [];
            $deleteField = $tca[$table]['ctrl']['delete'] ?? '';
            if ($deleteField !== '') {
                $queryBuilder->andWhere($queryBuilder->expr()->eq($deleteField, $queryBuilder->createNamedParameter(0, Connection::PARAM_INT)));
            }

            $queryBuilder->orderBy('uid', 'DESC')->setMaxResults(1);
        }

        $row = $queryBuilder->executeQuery()->fetchAssociative();

        return is_array($row) ? $row : null;
    }

    /**
     * The workspace versions of $table that hold this identifier as the whole
     * value of $column: every version core creates copies its live row, so it
     * shares the live identifier until its own field is written. Soft-deleted
     * versions are included. A table without workspace support has none. A
     * failing lookup throws.
     *
     * Only versions of the given live records count, never a version of
     * another record that happens to hold the identifier. A translation
     * created inside a workspace has no live original (`t3ver_oid` 0) and
     * counts through its translation pointer.
     *
     * @param list<int> $liveUids the live records whose versions are meant
     *
     * @return list<array{uid: int, workspace: int, live: int}> the version, its workspace and its live uid
     */
    public function versionsHolding(string $table, string $column, string $identifier, array $liveUids): array
    {
        if (!$this->isWorkspaceAware($table) || $liveUids === []) {
            return [];
        }

        $queryBuilder = $this->connectionPool->getQueryBuilderForTable($table);
        $queryBuilder->getRestrictions()->removeAll();

        /** @var array<string, array{ctrl?: array{transOrigPointerField?: string}}> $tca */
        $tca      = $GLOBALS['TCA'] ?? [];
        $pointer  = $tca[$table]['ctrl']['transOrigPointerField'] ?? '';
        $ofRecord = [$queryBuilder->expr()->in('t3ver_oid', $queryBuilder->createNamedParameter($liveUids, Connection::PARAM_INT_ARRAY))];
        if (is_string($pointer) && $pointer !== '') {
            $ofRecord[] = $queryBuilder->expr()->in($pointer, $queryBuilder->createNamedParameter($liveUids, Connection::PARAM_INT_ARRAY));
        }

        $rows = $queryBuilder
            ->select('uid', 't3ver_wsid', 't3ver_oid')
            ->from($table)
            ->where(
                $queryBuilder->expr()->gt('t3ver_wsid', $queryBuilder->createNamedParameter(0, Connection::PARAM_INT)),
                $queryBuilder->expr()->eq($column, $queryBuilder->createNamedParameter($identifier)),
                $queryBuilder->expr()->or(...$ofRecord),
            )
            ->orderBy('uid')
            ->executeQuery()
            ->fetchAllAssociative();

        $versions = [];
        foreach ($rows as $row) {
            $versions[] = [
                'uid'       => is_numeric($row['uid'] ?? null) ? (int) $row['uid'] : 0,
                'workspace' => is_numeric($row['t3ver_wsid'] ?? null) ? (int) $row['t3ver_wsid'] : 0,
                'live'      => is_numeric($row['t3ver_oid'] ?? null) ? (int) $row['t3ver_oid'] : 0,
            ];
        }

        return $versions;
    }

    /**
     * Does a delete command for this row, in the DataHandler user's
     * workspace, make core keep the live record behind a delete placeholder?
     * The rule follows `DataHandler::deleteAction()`: a live row always does;
     * a modified version of the user's workspace does from TYPO3 14.3.11 on,
     * which deletes its live record instead. Any other workspace row, and on
     * 13.4 and 14.3 before 14.3.11 every workspace row, is discarded: its own
     * secrets go with it, behind the same preflight as a live delete.
     *
     * @param array<string, mixed> $record
     */
    public function deleteMakesAPlaceholder(string $table, array $record, DataHandler $dataHandler): bool
    {
        $workspace = $this->workspaceOf($dataHandler);
        if ($workspace <= 0 || !$this->isWorkspaceAware($table)) {
            return false;
        }

        $recordWorkspace = $record['t3ver_wsid'] ?? 0;
        if (!is_numeric($recordWorkspace) || (int) $recordWorkspace === 0) {
            return true;
        }

        $liveUid      = $record['t3ver_oid'] ?? 0;
        $versionState = $record['t3ver_state'] ?? 0;

        return version_compare((new Typo3Version())->getVersion(), '14.3.11', '>=')
            && (int) $recordWorkspace === $workspace
            && is_numeric($liveUid) && (int) $liveUid > 0
            && is_numeric($versionState) && (int) $versionState === 0;
    }

    /**
     * TYPO3 13.4's `bypassWorkspaceRestrictions` makes core write the live row
     * for a user in a workspace; TYPO3 14 removed the property.
     */
    private function bypassesWorkspace(DataHandler $dataHandler): bool
    {
        // Analysed against 13.4 the property exists and is internal; against
        // 14 it does not exist. Both readings are expected here.
        /** @phpstan-ignore function.alreadyNarrowedType */
        return property_exists($dataHandler, 'bypassWorkspaceRestrictions')
            /** @phpstan-ignore property.internal */
            && $dataHandler->bypassWorkspaceRestrictions === true;
    }
}
