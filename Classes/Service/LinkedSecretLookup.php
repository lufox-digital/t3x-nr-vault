<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Service;

use Netresearch\NrVault\Domain\Dto\SecretRecordLink;
use TYPO3\CMS\Core\Database\ConnectionPool;

use function is_array;
use function is_string;

/**
 * The identifiers of the secrets that belong to a column, by the record link
 * in their metadata (see SecretRecordLink). An identifier made from a pattern
 * has no format to recognise it by, unlike a UUID.
 *
 * Which row a link names does not matter: a translation that shares the value
 * of its parent, a copied record and a workspace version hold the identifier
 * of another row. Every secret counts, whoever may read it, disabled and
 * soft-deleted ones included. The links come from the local secret table. The
 * caller compares a column value with the result: the value may be a
 * plaintext credential and must not be sent to a query or a vault adapter.
 *
 * @internal
 */
final readonly class LinkedSecretLookup
{
    private const SECRET_TABLE = 'tx_nrvault_secret';

    public function __construct(
        private ConnectionPool $connectionPool,
    ) {}

    /**
     * @return array<string, true> the identifiers as keys
     */
    public function identifiersOfColumn(string $table, string $column): array
    {
        $queryBuilder = $this->connectionPool->getQueryBuilderForTable(self::SECRET_TABLE);
        $queryBuilder->getRestrictions()->removeAll();
        $rows = $queryBuilder
            ->select('identifier', 'metadata')
            ->from(self::SECRET_TABLE)
            ->where(
                $queryBuilder->expr()->like(
                    'metadata',
                    $queryBuilder->createNamedParameter('%' . $queryBuilder->escapeLikeWildcards($table) . '%'),
                ),
            )
            ->executeQuery()
            ->fetchAllAssociative();

        $identifiers = [];
        foreach ($rows as $row) {
            $identifier = $row['identifier'] ?? null;
            $metadata   = is_string($row['metadata'] ?? null) ? json_decode($row['metadata'], true) : null;
            if (!is_string($identifier) || !is_array($metadata)) {
                continue;
            }

            /** @var array<string, mixed> $metadata */
            $reference = SecretRecordLink::referenceFrom($metadata);
            if ($reference?->table === $table && $reference->field === $column) {
                $identifiers[$identifier] = true;
            }
        }

        return $identifiers;
    }
}
