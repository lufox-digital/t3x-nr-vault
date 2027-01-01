<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Service\Doctor\Check;

use Doctrine\DBAL\Exception as DbalException;
use Netresearch\NrVault\Audit\AuditAction;
use Netresearch\NrVault\Configuration\SecurityProfile;
use Netresearch\NrVault\Service\Doctor\DocsLink;
use Netresearch\NrVault\Service\Doctor\DoctorContext;
use Netresearch\NrVault\Service\Doctor\Finding;
use Netresearch\NrVault\Service\Doctor\ReadinessCheckInterface;
use Netresearch\NrVault\Utility\SecretMetadataJson;
use TYPO3\CMS\Core\Database\ConnectionPool;

use function array_slice;
use function count;
use function implode;
use function is_string;
use function sprintf;

/**
 * Do the vault's tables still agree with each other?
 *
 * Every other check reads one table, or none. This one reads three and compares
 * them, because the failure it exists for cannot be seen in any single table: a
 * restore that brought back some of them and not the others. The vault then
 * starts, the master key works, every configuration check passes — and
 * `vault:doctor` said "ready" while the secrets were gone or every legitimate
 * user was locked out. That is the one state where a green report does active
 * harm, because it is the report an operator reads immediately after a restore.
 *
 * Two comparisons, chosen because both are zero on a fresh installation and
 * non-zero only when rows are genuinely missing:
 *
 * - **Secrets the audit log remembers.** A delete is a soft delete: the row
 *   stays with `deleted = 1`, and only a later deleted secret with the same
 *   identifier replaces it. So an identifier the log records as created, with no
 *   row of any kind behind it, is a row that was lost rather than deleted. Retention
 *   pruning cannot produce a false alarm here — it removes the create row too.
 * - **Access rows pointing at nothing.** An `uid_local` in either permission
 *   table with no secret behind it means the two were restored from different
 *   moments. The mirror case, a secret whose permission rows are gone, is not
 *   detectable the same way: `vault:store` writes the relation table without the
 *   counter column DataHandler maintains, so a secret with no rows is
 *   indistinguishable from one that grants nothing. It is called out in the
 *   remediation instead, because the documented restore procedure is what
 *   prevents it.
 *
 * A third check reads the metadata of each secret: text that the vault cannot
 * read counts as empty, so the link to the record that uses the secret is lost.
 *
 * No identifier appears in a finding. The JSON report travels into CI logs, and
 * an identifier names a credential; the counts are what an operator acts on. The
 * records to repair are named by their uid.
 */
final readonly class InventoryConsistencyCheck implements ReadinessCheckInterface
{
    private const SECRET_TABLE = 'tx_nrvault_secret';

    private const AUDIT_TABLE = 'tx_nrvault_audit_log';

    /**
     * The two permission tiers, read tier first.
     *
     * @var list<string>
     */
    private const PERMISSION_TABLES = [
        'tx_nrvault_secret_begroups_mm',
        'tx_nrvault_secret_writegroups_mm',
    ];

    /** How many records a finding names. */
    private const MAX_LISTED_UIDS = 20;

    public function __construct(
        private ConnectionPool $connectionPool,
    ) {}

    public function getId(): string
    {
        return 'inventory';
    }

    public function appliesTo(SecurityProfile $profile): bool
    {
        return true;
    }

    /**
     * @return list<Finding>
     */
    public function run(DoctorContext $context): array
    {
        return [
            $this->checkSecretsTheAuditLogRemembers(),
            $this->checkPermissionRowsPointingAtNothing(),
            $this->checkUnreadableMetadata(),
        ];
    }

    private function checkSecretsTheAuditLogRemembers(): Finding
    {
        $id = 'inventory.missing_secrets';

        try {
            $missing = $this->countCreatedButAbsent();
        } catch (DbalException $throwable) {
            return $this->unreadable($id, 'the audit log against the secret table', $throwable);
        }

        if ($missing === 0) {
            return Finding::pass(
                id: $id,
                summary: 'Every secret the audit log records as created is still stored.',
                details: ['missingCount' => 0],
            );
        }

        return Finding::critical(
            id: $id,
            summary: sprintf(
                '%d secret(s) the audit log records as created have no row in the secret table.',
                $missing,
            ),
            risk: 'A delete leaves a row in place with deleted = 1 for every identifier, so '
                . 'these rows did not go away through use. The likely cause is a restore that brought '
                . 'back the audit log without the secret table, or a table dropped between the two. '
                . 'Every consumer reading one of those identifiers now fails, and the plaintext exists '
                . 'nowhere else.',
            remediation: 'Do not write to the vault until this is resolved — a fresh store under the same '
                . 'identifier makes the loss permanent. Restore the secret table from the same dump as '
                . 'the audit log, then run vault:doctor again; the count must be zero. The restore '
                . 'procedure lists every table that has to travel together.',
            docsUrl: DocsLink::BACKUP_AND_RESTORE,
            details: ['missingCount' => $missing],
        );
    }

    private function checkPermissionRowsPointingAtNothing(): Finding
    {
        $id = 'inventory.orphan_permissions';

        try {
            $orphans = 0;
            foreach (self::PERMISSION_TABLES as $table) {
                $orphans += $this->countOrphanPermissionRows($table);
            }
        } catch (DbalException $throwable) {
            return $this->unreadable($id, 'the permission tables against the secret table', $throwable);
        }

        if ($orphans === 0) {
            return Finding::pass(
                id: $id,
                summary: 'Every access-permission row belongs to a stored secret.',
                details: ['orphanCount' => 0],
            );
        }

        return Finding::warning(
            id: $id,
            summary: sprintf('%d access-permission row(s) point at a secret that does not exist.', $orphans),
            risk: 'The permission tables and the secret table were restored from different moments. The '
                . 'rows themselves grant nothing, but the mismatch says the two halves do not belong '
                . 'together — and the opposite half of the same mistake, secrets whose permission rows '
                . 'are missing, cannot be detected from the data and locks every legitimate user out of '
                . 'them.',
            remediation: 'Restore tx_nrvault_secret and both tx_nrvault_secret_*_mm tables from the same '
                . 'dump. Check afterwards that the users who should reach a secret still do — a missing '
                . 'permission row looks exactly like a secret nobody was granted.',
            docsUrl: DocsLink::BACKUP_AND_RESTORE,
            details: ['orphanCount' => $orphans],
        );
    }

    private function checkUnreadableMetadata(): Finding
    {
        $id = 'inventory.unreadable_metadata';

        try {
            $uids = $this->uidsWithUnreadableMetadata();
        } catch (DbalException $throwable) {
            return $this->unreadable($id, 'the metadata of the secrets with the form the vault reads', $throwable);
        }

        if ($uids === []) {
            return Finding::pass(
                id: $id,
                summary: 'The metadata of every stored secret can be read.',
                details: ['unreadableCount' => 0],
            );
        }

        $listed = implode(', ', array_slice($uids, 0, self::MAX_LISTED_UIDS));
        $more   = count($uids) - self::MAX_LISTED_UIDS;

        return Finding::warning(
            id: $id,
            summary: sprintf(
                '%d secret record(s) hold metadata that the vault cannot read: uid %s%s.',
                count($uids),
                $listed,
                $more > 0 ? sprintf(' and %d more', $more) : '',
            ),
            risk: 'Metadata that is neither a JSON object nor a JSON list reads as empty, and an entry such as 1e999 cannot be '
                . 'written back. The link to the record that uses the secret can be part of it, so the '
                . 'orphan cleanup does not see such a secret.',
            remediation: 'Open the records (table tx_nrvault_secret) by their uid in the backend and correct '
                . 'the field "Custom Metadata" to a JSON object, then run vault:doctor again.',
            docsUrl: DocsLink::COMMANDS,
            details: ['unreadableCount' => count($uids), 'uids' => $listed],
        );
    }

    /**
     * @return list<int>
     */
    private function uidsWithUnreadableMetadata(): array
    {
        $queryBuilder = $this->connectionPool->getQueryBuilderForTable(self::SECRET_TABLE);
        $queryBuilder->getRestrictions()->removeAll();

        $rows = $queryBuilder
            ->select('uid', 'metadata')
            ->from(self::SECRET_TABLE)
            ->where($queryBuilder->expr()->eq('deleted', 0))
            ->orderBy('uid')
            ->executeQuery()
            ->iterateAssociative();

        $uids = [];
        foreach ($rows as $row) {
            if (is_string($row['metadata']) && !SecretMetadataJson::isReadable($row['metadata'])) {
                $uids[] = is_numeric($row['uid']) ? (int) $row['uid'] : 0;
            }
        }

        return $uids;
    }

    /**
     * Identifiers with a create entry and no row of any kind behind them.
     *
     * The deleted restriction is removed on purpose: a soft-deleted secret is
     * still a row, and the question here is whether the row exists at all.
     */
    private function countCreatedButAbsent(): int
    {
        $queryBuilder = $this->connectionPool->getQueryBuilderForTable(self::AUDIT_TABLE);
        $queryBuilder->getRestrictions()->removeAll();

        // `count()` quotes its whole argument as one identifier, so
        // `count('DISTINCT audit.secret_identifier')` asks every platform for a
        // column by that name and gets "no such column" — which this check then
        // reports as a comparison it could not run. `selectLiteral()` with the
        // identifier quoted on its own is the QueryBuilder's way to say
        // COUNT(DISTINCT …), and the distinctness is load-bearing: the question
        // is how many identifiers lost their row, not how many audit rows name
        // one.
        $count = $queryBuilder
            ->selectLiteral(
                'COUNT(DISTINCT ' . $queryBuilder->quoteIdentifier('audit.secret_identifier') . ')',
            )
            ->from(self::AUDIT_TABLE, 'audit')
            ->leftJoin(
                'audit',
                self::SECRET_TABLE,
                'secret',
                $queryBuilder->expr()->eq('secret.identifier', $queryBuilder->quoteIdentifier('audit.secret_identifier')),
            )
            ->where(
                $queryBuilder->expr()->eq(
                    'audit.action',
                    $queryBuilder->createNamedParameter(AuditAction::Create->value),
                ),
                $queryBuilder->expr()->neq(
                    'audit.secret_identifier',
                    $queryBuilder->createNamedParameter(''),
                ),
                $queryBuilder->expr()->isNull('secret.uid'),
            )
            ->executeQuery()
            ->fetchOne();

        return is_numeric($count) ? (int) $count : 0;
    }

    private function countOrphanPermissionRows(string $mmTable): int
    {
        $queryBuilder = $this->connectionPool->getQueryBuilderForTable($mmTable);
        $queryBuilder->getRestrictions()->removeAll();

        $count = $queryBuilder
            ->count('mm.uid_local')
            ->from($mmTable, 'mm')
            ->leftJoin(
                'mm',
                self::SECRET_TABLE,
                'secret',
                $queryBuilder->expr()->eq('secret.uid', $queryBuilder->quoteIdentifier('mm.uid_local')),
            )
            ->where($queryBuilder->expr()->isNull('secret.uid'))
            ->executeQuery()
            ->fetchOne();

        return is_numeric($count) ? (int) $count : 0;
    }

    /**
     * A comparison that could not be made is reported, never passed over.
     *
     * The whole point of this check is that a green report must not be the
     * default answer after a restore. A missing table or a refused query is
     * itself a reason to look, so it is a finding rather than a silent pass.
     *
     * Only a database failure lands here. Anything else -- a TypeError, an
     * Error, a bug in this class -- is left to propagate into
     * `VaultDoctorService::runContained()`, which files it as the critical
     * `check.crashed` and makes the command exit 2. Catching it here would
     * quietly demote a broken check to a warning, which is the opposite of
     * what this class is for.
     */
    private function unreadable(string $id, string $what, DbalException $throwable): Finding
    {
        return Finding::warning(
            id: $id,
            summary: sprintf('Could not compare %s.', $what),
            risk: 'This check exists to catch a half-restored database, so a comparison that cannot run '
                . 'is not evidence that the inventory is intact. A missing table is itself one of the '
                . 'states it looks for.',
            remediation: 'Check that every vault table exists and that the database user may read it, '
                . 'then run vault:doctor again.',
            docsUrl: DocsLink::BACKUP_AND_RESTORE,
            details: ['error' => $throwable->getMessage()],
        );
    }
}
