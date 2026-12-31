<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Utility;

use Closure;
use TYPO3\CMS\Core\Database\Connection;
use TYPO3\CMS\Core\Database\ConnectionPool;
use TYPO3\CMS\Core\Database\Query\QueryBuilder;
use TYPO3\CMS\Core\DataHandling\DataHandler;

use function is_array;
use function is_string;

/**
 * Which records share a vault secret with which.
 *
 * A column the TCA marks `l10n_mode = exclude` is not translatable: TYPO3 keeps
 * every translation's value identical to the default-language record's. For a
 * vault reference that makes the SECRET shared — the translation must hold the
 * same identifier, because a clone would fork the credential and rotating one
 * side would silently leave the other on the old secret.
 *
 * Both DataHandler hooks need the same answers to act on that: is this column
 * shared, is this record a translation, does another live record still
 * reference this secret, and does any row at all hold it. They are resolved
 * here once, so the rule cannot drift between the TCA path
 * ({@see \Netresearch\NrVault\Hook\DataHandlerHook}) and the FlexForm path
 * ({@see \Netresearch\NrVault\Hook\FlexFormVaultHook}).
 */
final readonly class TranslationSharedSecretResolver
{
    public function __construct(
        private ConnectionPool $connectionPool,
        private VaultFieldResolver $vaultFieldResolver,
        // A version prepared for its publish names the live secret in the
        // table, but may get back what it held.
        private ?PreparedValuesInterface $preparedValues = null,
    ) {}

    /**
     * Whether translations share this column's value with the default-language
     * record.
     */
    public function isSharedColumn(string $table, string $column): bool
    {
        return $this->vaultFieldResolver->isTranslationSharedColumn($table, $column);
    }

    /**
     * The uid of the default-language record a write belongs to, or 0 when the
     * record is not a translation.
     *
     * A record being localized carries the pointer in the same field array; an
     * ordinary update of an existing translation does not, so it is read from
     * the persisted row.
     *
     * @param array<string, mixed> $fieldArray
     */
    public function resolveParentUid(string $table, string|int $id, array $fieldArray): int
    {
        $parentField = $this->vaultFieldResolver->getTranslationParentField($table);
        if ($parentField === null) {
            return 0;
        }

        if (isset($fieldArray[$parentField])) {
            return RecordId::uidOfPointer($fieldArray[$parentField]);
        }

        if (RecordId::isNew($id)) {
            return 0;
        }

        $stored = $this->readColumn($table, (int) $id, $parentField);

        return is_numeric($stored) ? (int) $stored : 0;
    }

    /**
     * The uids of the parent and the source of a record: of the submitted
     * pointers where there are any, else of the stored ones.
     *
     * @param array<string, mixed> $fieldArray
     *
     * @return list<int>
     */
    public function parentAndSource(string $table, string|int $id, array $fieldArray): array
    {
        /** @var array<string, array{ctrl?: array{transOrigPointerField?: string, translationSource?: string}}> $tca */
        $tca  = $GLOBALS['TCA'] ?? [];
        $uids = [];
        foreach ([$tca[$table]['ctrl']['transOrigPointerField'] ?? '', $tca[$table]['ctrl']['translationSource'] ?? ''] as $pointer) {
            if ($pointer !== '') {
                $uids[] = RecordId::uidOfPointer($fieldArray[$pointer] ?? $this->readColumn($table, RecordId::uidOf($id), $pointer));
            }
        }

        return array_values(array_filter($uids, static fn (int $uid): bool => $uid > 0));
    }

    /**
     * Whether the persisted record is a translation of another one.
     */
    public function isTranslation(string $table, int $uid): bool
    {
        return $this->resolveParentUid($table, $uid, []) > 0;
    }

    /**
     * Read a single column of a record, bypassing every restriction.
     */
    public function readColumn(string $table, int $uid, string $column): ?string
    {
        if ($uid <= 0) {
            return null;
        }

        $queryBuilder = $this->connectionPool->getQueryBuilderForTable($table);
        $queryBuilder->getRestrictions()->removeAll();

        /** @var mixed $value */
        $value = $queryBuilder
            ->select($column)
            ->from($table)
            ->where($queryBuilder->expr()->eq('uid', $queryBuilder->createNamedParameter($uid, Connection::PARAM_INT)))
            ->executeQuery()
            ->fetchOne();

        return is_string($value) || is_numeric($value) ? (string) $value : null;
    }

    /**
     * Whether a live record other than $uid holds this identifier as the whole
     * value of $column — the shape a TCA vault field stores it in.
     */
    public function isValueReferencedElsewhere(
        string $table,
        string $column,
        string $identifier,
        int $uid,
    ): bool {
        if ($this->preparedValues?->holds($table, $column, $identifier, [$uid]) === true) {
            return true;
        }

        $queryBuilder = $this->liveRecordsOtherThan($table, $uid);
        $queryBuilder->andWhere(
            $queryBuilder->expr()->eq($column, $queryBuilder->createNamedParameter($identifier)),
        );

        return $this->hasRow($queryBuilder);
    }

    /**
     * Whether a record that is not soft-deleted holds this identifier and does
     * not share it by its relation to $uid: neither the record and its parent,
     * nor the translations and the versions of these. A former translation
     * keeps the identifier of the parent it had, for example.
     *
     * The parent counts only when the submitted pointer names it too: a save
     * that ends the relation, or starts another one, shares nothing.
     *
     * @param array<string, mixed> $fieldArray
     * @param bool                 $embedded   the column is a FlexForm, whose XML holds the identifier
     */
    public function isHeldByUnrelatedRecord(string $table, string $column, string $identifier, int $uid, array $fieldArray, bool $embedded = false): bool
    {
        $parentField = $this->vaultFieldResolver->getTranslationParentField($table);
        if ($parentField === null || $uid <= 0) {
            return false;
        }

        /** @var array<string, array{ctrl?: array{versioningWS?: mixed}}> $tca */
        $tca     = $GLOBALS['TCA'] ?? [];
        $aware   = (bool) ($tca[$table]['ctrl']['versioningWS'] ?? false);
        $default = $this->resolveParentUid($table, $uid, []);
        if ($default <= 0 || $default !== $this->resolveParentUid($table, $uid, $fieldArray)) {
            $live    = $aware ? $this->readColumn($table, $uid, 't3ver_oid') : null;
            $default = is_numeric($live) && (int) $live > 0 ? (int) $live : $uid;
        }

        $queryBuilder = $this->liveRecordsOtherThan($table, $uid);
        $queryBuilder->andWhere($embedded
            ? $queryBuilder->expr()->like($column, $queryBuilder->createNamedParameter('%' . $queryBuilder->escapeLikeWildcards($identifier) . '%'))
            : $queryBuilder->expr()->eq($column, $queryBuilder->createNamedParameter($identifier)));
        foreach (['uid', $parentField, ...($aware ? ['t3ver_oid'] : [])] as $relation) {
            $queryBuilder->andWhere($queryBuilder->expr()->neq($relation, $queryBuilder->createNamedParameter($default, Connection::PARAM_INT)));
        }

        return $this->hasRow($queryBuilder);
    }

    /**
     * Would a change of this secret by $uid reach a record that does not take
     * the change over? That is an unrelated record that holds it, or the
     * parent or source of a synchronised column whose state is one of its own.
     * The change of a followed record, which core hands on unchanged, is meant
     * for the secret the two share.
     *
     * @param array<string, mixed> $fieldArray the submitted values, $column among them as the form sent it
     * @param Closure(int): bool   $holds      whether the parent or source holds the secret, or did when the run started
     * @param bool                 $embedded   the column is a FlexForm, whose XML holds the identifier
     */
    public function isSharedWithUnchangedRecord(string $table, string $column, string $identifier, int $uid, array $fieldArray, ?DataHandler $dataHandler, Closure $holds, bool $embedded = false): bool
    {
        if ($this->isHeldByUnrelatedRecord($table, $column, $identifier, $uid, $fieldArray, $embedded)) {
            return true;
        }

        if (!$this->vaultFieldResolver->isSynchronisedColumn($table, $column)) {
            return false;
        }

        /** @phpstan-ignore property.internal */
        $records  = $dataHandler?->datamap[$table] ?? null;
        $isShared = false;
        foreach ($this->parentAndSource($table, $uid, []) as $followedUid) {
            $record = is_array($records) ? $records[$followedUid] ?? null : null;
            if (is_array($record) && ($record[$column] ?? null) === $fieldArray[$column]) {
                return false;
            }

            $isShared = $isShared || $holds($followedUid);
        }

        return $isShared;
    }

    /**
     * Does any row of the table, soft-deleted rows and workspace versions
     * included, hold this identifier as the whole value of $column — the shape
     * a TCA vault field stores it in?
     *
     * A soft-deleted row counts: a cascade (a page, inline children,
     * translations) and the publish of a delete placeholder discard the
     * versions of a record they only soft-delete, and that record can come
     * back from the recycler. A record deleted by its own delete command loses
     * its secret through RecordDeleteCleanup once core has deleted it, unless
     * another row that is not soft-deleted, such as one of its versions, held
     * it when the delete started.
     *
     * @param list<int> $excluding uids of the table that do not count, such as the rows the same discard removes
     */
    public function isValueHeldByAnyRow(string $table, string $column, string $identifier, array $excluding = []): bool
    {
        if ($this->preparedValues?->holds($table, $column, $identifier, $excluding) === true) {
            return true;
        }

        $queryBuilder = $this->connectionPool->getQueryBuilderForTable($table);
        $queryBuilder->getRestrictions()->removeAll();
        $queryBuilder
            ->count('uid')
            ->from($table)
            ->where($queryBuilder->expr()->eq($column, $queryBuilder->createNamedParameter($identifier)));
        if ($excluding !== []) {
            $queryBuilder->andWhere(
                $queryBuilder->expr()->notIn('uid', $queryBuilder->createNamedParameter($excluding, Connection::PARAM_INT_ARRAY)),
            );
        }

        $count = $queryBuilder->executeQuery()->fetchOne();

        return !is_numeric($count) || (int) $count > 0;
    }

    /**
     * Does any row of the table, soft-deleted rows and workspace versions
     * included, carry this identifier somewhere inside $column — the shape a
     * FlexForm field stores it in, where no equality comparison finds it? A
     * lookup that returns no count counts as held, so a secret is never
     * deleted on it.
     */
    public function isIdentifierEmbeddedInAnyRow(string $table, string $column, string $identifier): bool
    {
        if ($this->preparedValues?->holds($table, $column, $identifier) === true) {
            return true;
        }

        $queryBuilder = $this->connectionPool->getQueryBuilderForTable($table);
        $queryBuilder->getRestrictions()->removeAll();
        $queryBuilder
            ->count('uid')
            ->from($table)
            ->where($queryBuilder->expr()->like($column, $queryBuilder->createNamedParameter('%' . $queryBuilder->escapeLikeWildcards($identifier) . '%')));

        $count = $queryBuilder->executeQuery()->fetchOne();

        return !is_numeric($count) || (int) $count > 0;
    }

    /**
     * Whether the record exists and is not soft-deleted. A lookup that
     * returns no count counts as live, so a secret is never deleted on it.
     */
    public function isRecordLive(string $table, int $uid): bool
    {
        $deleteField  = $this->deleteField($table);
        $queryBuilder = $this->connectionPool->getQueryBuilderForTable($table);
        $queryBuilder->getRestrictions()->removeAll();
        $queryBuilder
            ->count('uid')
            ->from($table)
            ->where(
                $queryBuilder->expr()->eq('uid', $queryBuilder->createNamedParameter($uid, Connection::PARAM_INT)),
            );

        if ($deleteField !== null) {
            $queryBuilder->andWhere(
                $queryBuilder->expr()->eq($deleteField, $queryBuilder->createNamedParameter(0, Connection::PARAM_INT)),
            );
        }

        /** @var mixed $count */
        $count = $queryBuilder->executeQuery()->fetchOne();

        return !is_numeric($count) || (int) $count > 0;
    }

    /**
     * Whether a live record other than $uid carries this identifier somewhere
     * inside $column — the shape a FlexForm field stores it in, where the
     * identifier sits in a `vDEF` node of the serialised XML and no equality
     * comparison can find it.
     */
    public function isIdentifierEmbeddedElsewhere(
        string $table,
        string $column,
        string $identifier,
        int $uid,
    ): bool {
        if ($this->preparedValues?->holds($table, $column, $identifier, [$uid]) === true) {
            return true;
        }

        $queryBuilder = $this->liveRecordsOtherThan($table, $uid);
        $pattern      = '%' . $queryBuilder->escapeLikeWildcards($identifier) . '%';
        $queryBuilder->andWhere(
            $queryBuilder->expr()->like($column, $queryBuilder->createNamedParameter($pattern)),
        );

        return $this->hasRow($queryBuilder);
    }

    /**
     * A counting query over every record of $table that is neither $uid nor
     * soft-deleted.
     */
    private function liveRecordsOtherThan(string $table, int $uid): QueryBuilder
    {
        $deleteField  = $this->deleteField($table);
        $queryBuilder = $this->connectionPool->getQueryBuilderForTable($table);
        $queryBuilder->getRestrictions()->removeAll();
        $queryBuilder
            ->count('uid')
            ->from($table)
            ->where(
                $queryBuilder->expr()->neq('uid', $queryBuilder->createNamedParameter($uid, Connection::PARAM_INT)),
            );

        if ($deleteField !== null) {
            $queryBuilder->andWhere(
                $queryBuilder->expr()->eq($deleteField, $queryBuilder->createNamedParameter(0, Connection::PARAM_INT)),
            );
        }

        return $queryBuilder;
    }

    /**
     * The soft-delete column of $table, or null for a table core deletes rows of.
     */
    private function deleteField(string $table): ?string
    {
        /** @var array<string, array{ctrl?: array{delete?: string}}> $tca */
        $tca         = $GLOBALS['TCA'] ?? [];
        $deleteField = $tca[$table]['ctrl']['delete'] ?? null;

        return is_string($deleteField) && $deleteField !== '' ? $deleteField : null;
    }

    private function hasRow(QueryBuilder $queryBuilder): bool
    {
        /** @var mixed $count */
        $count = $queryBuilder->executeQuery()->fetchOne();

        return is_numeric($count) && (int) $count > 0;
    }
}
