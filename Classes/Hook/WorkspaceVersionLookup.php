<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Hook;

use TYPO3\CMS\Core\Database\Connection;
use TYPO3\CMS\Core\Database\ConnectionPool;
use TYPO3\CMS\Core\Database\Query\Restriction\EndTimeRestriction;
use TYPO3\CMS\Core\Database\Query\Restriction\HiddenRestriction;
use TYPO3\CMS\Core\Database\Query\Restriction\StartTimeRestriction;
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
     * Does core still hold this row? A discard and a publish remove the
     * version row, so a row that is left is one core refused to touch. Only a
     * soft-deleted row counts as gone: a version that is hidden or outside its
     * start and end time is there. A failing lookup throws.
     */
    public function rowExists(string $table, int $uid): bool
    {
        $queryBuilder = $this->connectionPool->getQueryBuilderForTable($table);
        $restrictions = $queryBuilder->getRestrictions();
        foreach ([HiddenRestriction::class, StartTimeRestriction::class, EndTimeRestriction::class] as $restriction) {
            $restrictions->removeByType($restriction);
        }

        return $queryBuilder
            ->select('uid')
            ->from($table)
            ->where($queryBuilder->expr()->eq('uid', $queryBuilder->createNamedParameter($uid, Connection::PARAM_INT)))
            ->executeQuery()
            ->fetchAssociative() !== false;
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
     * value of $column, or with $embedded inside the XML of a FlexForm: every version core creates copies its live row, so it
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
     * @return list<array{uid: int, workspace: int, live: int, value: string}> the version, its workspace, its live uid and what the column holds
     */
    public function versionsHolding(string $table, string $column, string $identifier, array $liveUids, bool $embedded = false): array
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
            ->select('uid', 't3ver_wsid', 't3ver_oid', $column)
            ->from($table)
            ->where(
                $queryBuilder->expr()->gt('t3ver_wsid', $queryBuilder->createNamedParameter(0, Connection::PARAM_INT)),
                $embedded
                    ? $queryBuilder->expr()->like($column, $queryBuilder->createNamedParameter('%' . $queryBuilder->escapeLikeWildcards($identifier) . '%'))
                    : $queryBuilder->expr()->eq($column, $queryBuilder->createNamedParameter($identifier)),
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
                'value'     => is_string($row[$column] ?? null) ? $row[$column] : '',
            ];
        }

        return $versions;
    }

    /**
     * The translations of a record, and those that name it as their source, that
     * hold this identifier in one workspace, 0 for the live rows: as the whole value of $column, or with $embedded
     * inside the XML of a FlexForm. Soft-deleted rows are included, as one can
     * come back from the recycler. A failing lookup throws.
     *
     * @return list<array{uid: int, live: int, value: string}> the row, the live record of a version (else 0), and what the column holds
     */
    public function translationsHolding(string $table, string $column, string $identifier, int $parentUid, int $workspace, bool $embedded): array
    {
        /** @var array<string, array{ctrl?: array{transOrigPointerField?: string, translationSource?: string}}> $tca */
        $tca     = $GLOBALS['TCA'] ?? [];
        $pointer = $tca[$table]['ctrl']['transOrigPointerField'] ?? '';
        $source  = $tca[$table]['ctrl']['translationSource'] ?? '';
        if ($pointer === '' || $parentUid <= 0) {
            return [];
        }

        $aware        = $this->isWorkspaceAware($table);
        $queryBuilder = $this->connectionPool->getQueryBuilderForTable($table);
        $queryBuilder->getRestrictions()->removeAll();
        $queryBuilder
            ->select('uid', $column, ...($aware ? ['t3ver_oid'] : []))
            ->from($table)
            ->where(
                $queryBuilder->expr()->or(
                    $queryBuilder->expr()->eq($pointer, $queryBuilder->createNamedParameter($parentUid, Connection::PARAM_INT)),
                    $source === '' ? null : $queryBuilder->expr()->eq($source, $queryBuilder->createNamedParameter($parentUid, Connection::PARAM_INT)),
                ),
                $embedded
                    ? $queryBuilder->expr()->like($column, $queryBuilder->createNamedParameter('%' . $queryBuilder->escapeLikeWildcards($identifier) . '%'))
                    : $queryBuilder->expr()->eq($column, $queryBuilder->createNamedParameter($identifier)),
            )
            ->orderBy('uid');
        if ($aware) {
            $queryBuilder->andWhere($queryBuilder->expr()->eq('t3ver_wsid', $queryBuilder->createNamedParameter($workspace, Connection::PARAM_INT)));
        }

        $translations = [];
        foreach ($queryBuilder->executeQuery()->fetchAllAssociative() as $row) {
            $translations[] = [
                'uid'   => is_numeric($row['uid'] ?? null) ? (int) $row['uid'] : 0,
                'live'  => is_numeric($row['t3ver_oid'] ?? null) ? (int) $row['t3ver_oid'] : 0,
                'value' => is_string($row[$column] ?? null) ? $row[$column] : '',
            ];
        }

        return $translations;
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
     * The workspace versions core discards together with a discarded version
     * through its inline relations: the rows of the workspace among the
     * children that `foreign_field` points to the version's live record (or
     * the version itself), and theirs in turn. `foreign_table_field` and
     * `foreign_match_fields` are applied. A relation with
     * `behaviour.enableCascadingDelete` off is not followed.
     *
     * Only the relations of the table's own TCA columns are read. Inline
     * relations inside a FlexForm and relations without `foreign_field` are
     * not followed, and neither is a localization overlay.
     *
     * @param array<string, mixed> $version the discarded version row
     *
     * @return iterable<array{table: string, row: array<string, mixed>}>
     */
    public function discardedInlineChildren(string $table, array $version, int $workspace): iterable
    {
        $seen = [];

        yield from $this->walkInlineChildren($table, $version, $workspace, $seen);
    }

    /**
     * The inline relations of the table's own TCA columns that a discard of
     * its workspace version follows: a `foreign_field` relation to a
     * workspace-aware table whose `behaviour.enableCascadingDelete` is not
     * switched off, with its `foreign_table_field` and
     * `foreign_match_fields`.
     *
     * @return list<array{table: string, field: string, tableField: string, match: array<string, string>}>
     */
    public function cascadingInlineRelations(string $table): array
    {
        /** @var array<string, array{columns?: array<string, array{config?: array<string, mixed>}>}> $tca */
        $tca       = $GLOBALS['TCA'] ?? [];
        $relations = [];
        foreach ($tca[$table]['columns'] ?? [] as $column) {
            $config       = $column['config'] ?? [];
            $foreignTable = $config['foreign_table'] ?? '';
            $foreignField = $config['foreign_field'] ?? '';
            $behaviour    = $config['behaviour'] ?? [];
            if (($config['type'] ?? '') !== 'inline'
                || !is_string($foreignTable) || !is_string($foreignField) || $foreignField === ''
                || !$this->isWorkspaceAware($foreignTable)
                || (is_array($behaviour) && isset($behaviour['enableCascadingDelete']) && (bool) $behaviour['enableCascadingDelete'] === false)
            ) {
                continue;
            }

            $tableField = $config['foreign_table_field'] ?? '';
            $matchRaw   = $config['foreign_match_fields'] ?? [];
            $match      = [];
            foreach (is_array($matchRaw) ? $matchRaw : [] as $matchField => $matchValue) {
                if (is_string($matchField) && (is_string($matchValue) || is_numeric($matchValue))) {
                    $match[$matchField] = (string) $matchValue;
                }
            }

            $relations[] = ['table' => $foreignTable, 'field' => $foreignField, 'tableField' => is_string($tableField) ? $tableField : '', 'match' => $match];
        }

        return $relations;
    }

    /**
     * @param array<string, mixed> $version
     * @param array<string, true>  $seen    "table:uid" of the versions already visited, shared by the whole walk so that converging relations visit a row once
     *
     * @return iterable<array{table: string, row: array<string, mixed>}>
     */
    private function walkInlineChildren(string $table, array $version, int $workspace, array &$seen): iterable
    {
        $uid = $version['uid'] ?? null;
        if (!is_numeric($uid) || isset($seen[$table . ':' . $uid])) {
            return;
        }

        $seen[$table . ':' . $uid] = true;
        $liveUid                   = is_numeric($version['t3ver_oid'] ?? null) && (int) $version['t3ver_oid'] > 0 ? (int) $version['t3ver_oid'] : (int) $uid;

        foreach ($this->cascadingInlineRelations($table) as $relation) {
            $foreignTable = $relation['table'];
            $foreignField = $relation['field'];
            $queryBuilder = $this->connectionPool->getQueryBuilderForTable($foreignTable);
            $queryBuilder->getRestrictions()->removeAll();
            $queryBuilder
                ->select('*')
                ->from($foreignTable)
                ->where($queryBuilder->expr()->in($foreignField, $queryBuilder->createNamedParameter([$liveUid, (int) $uid], Connection::PARAM_INT_ARRAY)));
            if ($relation['tableField'] !== '') {
                $queryBuilder->andWhere($queryBuilder->expr()->eq($relation['tableField'], $queryBuilder->createNamedParameter($table)));
            }

            foreach ($relation['match'] as $matchField => $matchValue) {
                $queryBuilder->andWhere($queryBuilder->expr()->eq($matchField, $queryBuilder->createNamedParameter($matchValue)));
            }

            foreach ($queryBuilder->orderBy('uid')->executeQuery()->fetchAllAssociative() as $child) {
                $childWorkspace = $child['t3ver_wsid'] ?? 0;
                $childUid       = $child['uid'] ?? null;
                if (!is_numeric($childWorkspace) || !is_numeric($childUid)) {
                    continue;
                }

                // A live child has no version row here, or its version row is
                // listed itself, and core discards that one.
                if ((int) $childWorkspace !== $workspace || isset($seen[$foreignTable . ':' . $childUid])) {
                    continue;
                }

                yield ['table' => $foreignTable, 'row' => $child];

                yield from $this->walkInlineChildren($foreignTable, $child, $workspace, $seen);
            }
        }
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
