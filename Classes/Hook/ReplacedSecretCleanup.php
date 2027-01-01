<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Hook;

use Netresearch\NrVault\Exception\SecretNotFoundException;
use Netresearch\NrVault\Service\VaultServiceInterface;
use Netresearch\NrVault\Utility\TranslationSharedSecretResolver;
use Throwable;
use TYPO3\CMS\Core\DataHandling\DataHandler;
use WeakMap;

/**
 * Deletes the secrets that a retype replaced: the editor cleared a vault field
 * and typed a new value, which is stored under a new identifier (#673).
 *
 * Both vault hooks {@see collect()} an identifier only when the record itself
 * stored it before the write and the new secret is stored, and {@see settle()}
 * in processDatamap_afterAllOperations(). Core writes a default record before
 * the translations that share its secret, so who still holds an identifier is
 * known only after the whole data map run.
 */
final class ReplacedSecretCleanup
{
    /** @var WeakMap<DataHandler, list<array{table: string, uid: int, field: string, identifier: string, embedded: bool}>> */
    private WeakMap $candidates;

    public function __construct(
        private readonly VaultServiceInterface $vaultService,
        private readonly TranslationSharedSecretResolver $translationSharedSecretResolver,
        private readonly VaultFailureReporter $failureReporter,
    ) {
        $this->candidates = new WeakMap();
    }

    /**
     * @param string $identifier the identifier the record stored, never one that was only submitted
     * @param bool   $embedded   the identifier sits inside a FlexForm column's XML
     *                           rather than being the column's whole value
     */
    public function collect(
        DataHandler $dataHandler,
        string $table,
        int $uid,
        string $fieldName,
        string $identifier,
        bool $embedded,
    ): void {
        $this->candidates[$dataHandler] ??= [];
        $this->candidates[$dataHandler][] = [
            'table'      => $table,
            'uid'        => $uid,
            'field'      => $fieldName,
            'identifier' => $identifier,
            'embedded'   => $embedded,
        ];
    }

    /**
     * Drop what a data map run that threw left behind; those secrets are kept.
     */
    public function reset(DataHandler $dataHandler): void
    {
        unset($this->candidates[$dataHandler]);
    }

    /**
     * Delete the collected secrets that no row of their table holds any more.
     * Every row counts: a translation, a workspace version, a soft-deleted
     * record that an undelete can bring back, and the record itself when its
     * write did not land. A failure keeps the secret and is logged on the
     * DataHandler; the new value is stored by then and stays.
     */
    public function settle(DataHandler $dataHandler): void
    {
        $candidates = $this->candidates[$dataHandler] ?? [];
        unset($this->candidates[$dataHandler]);

        foreach ($candidates as $candidate) {
            ['table' => $table, 'field' => $fieldName, 'identifier' => $identifier] = $candidate;

            try {
                $held = $candidate['embedded']
                    ? $this->translationSharedSecretResolver->isIdentifierEmbeddedInAnyRow($table, $fieldName, $identifier)
                    : $this->translationSharedSecretResolver->isValueHeldByAnyRow($table, $fieldName, $identifier);
                if (!$held) {
                    $this->failureReporter->runChange(fn () => $this->vaultService->delete($identifier, 'Replaced or cleared, and held by no record any more'), $dataHandler, $table, $candidate['uid'], $fieldName);
                }
            } catch (SecretNotFoundException) {
                // Already gone, for example with a translation that shared it.
            } catch (Throwable $e) {
                $this->logFailure($dataHandler, $e, $table, $candidate['uid'], $fieldName, $identifier);
            }
        }
    }

    private function logFailure(DataHandler $dataHandler, Throwable $e, string $table, int $uid, string $fieldName, string $identifier): void
    {
        try {
            $userMessage = $this->failureReporter->report($e, [
                'table'      => $table,
                'field'      => $fieldName,
                'uid'        => $uid,
                'identifier' => $identifier,
                'operation'  => 'replace',
            ]);

            /** @phpstan-ignore method.internal */
            $dataHandler->log(
                $table,
                $uid,
                2,
                null,
                1,
                'The change of vault field "' . $fieldName . '" was saved, but deleting the secret it held before failed. Check whether it is still in the vault: ' . $userMessage,
            );
        } catch (Throwable) {
            // Reporting must not stop the remaining secrets.
        }
    }
}
