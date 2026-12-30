<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Service;

use Netresearch\NrVault\Domain\Dto\SecretRecordLink;
use Netresearch\NrVault\Hook\RecordLinkFactoryInterface;
use SensitiveParameter;
use TYPO3\CMS\Core\Database\ConnectionPool;

use function in_array;
use function is_array;
use function is_string;

/**
 * Tells whether a column value is the identifier of a secret that belongs to
 * the row holding it, by the record link in the secret's metadata (see
 * SecretRecordLink). An identifier made from a pattern has no format to
 * recognise it by, unlike a UUID.
 *
 * Every secret counts, whoever may read it, disabled and soft-deleted ones
 * included: their identifiers are no plaintext either. The links come from
 * the local secret table. The column value may be a plaintext credential, so
 * it is compared here and never sent to a query or a vault adapter.
 *
 * @internal
 */
final readonly class LinkedSecretLookup
{
    private const SECRET_TABLE = 'tx_nrvault_secret';

    public function __construct(
        private ConnectionPool $connectionPool,
        private RecordLinkFactoryInterface $recordLinkFactory,
    ) {}

    /**
     * The secrets linked to a column.
     *
     * @return array<string, list<int>> identifier => uids of the linked records
     */
    public function linksOfColumn(string $table, string $column): array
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

        $links = [];
        foreach ($rows as $row) {
            $identifier = $row['identifier'] ?? null;
            $metadata   = is_string($row['metadata'] ?? null) ? json_decode($row['metadata'], true) : null;
            if (!is_string($identifier) || !is_array($metadata)) {
                continue;
            }

            /** @var array<string, mixed> $metadata */
            $reference = SecretRecordLink::referenceFrom($metadata);
            if ($reference?->table === $table && $reference->field === $column) {
                $links[$identifier][] = $reference->uid;
            }
        }

        return $links;
    }

    /**
     * Is the value the identifier of a secret linked to this row? A workspace
     * version is linked through its live uid.
     *
     * @param array<string, list<int>> $links the links of the column, from linksOfColumn()
     */
    public function isLinkedToRow(array $links, string $table, int $uid, #[SensitiveParameter] string $value): bool
    {
        $linkedUids = $links[$value] ?? [];

        return $linkedUids !== []
            && (in_array($uid, $linkedUids, true) || in_array($this->recordLinkFactory->liveUid($table, $uid), $linkedUids, true));
    }
}
