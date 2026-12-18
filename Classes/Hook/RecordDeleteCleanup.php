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

use function spl_object_id;

/**
 * Deletes the vault secrets of a deleted record once core has deleted it.
 *
 * Both vault hooks check a record's secrets when its delete starts and
 * {@see collect()} the ones the record takes with it. Core runs its own
 * delete checks (record and page permissions, {@see DataHandler::canDeletePage()})
 * only after that, so nothing is deleted then. {@see DataHandlerHook} calls
 * {@see settle()} in processCmdmap_postProcess() of the same DataHandler,
 * which deletes the secrets of every collected record core has removed or
 * soft-deleted. A record core kept keeps its secrets (#596).
 */
final class RecordDeleteCleanup
{
    /** @var array<int, array<string, array<int, list<array{field: string, identifier: string, embedded: bool}>>>> spl_object_id() of the DataHandler => table => record uid => secrets */
    private array $candidates = [];

    public function __construct(
        private readonly VaultServiceInterface $vaultService,
        private readonly TranslationSharedSecretResolver $translationSharedSecretResolver,
        private readonly VaultFailureReporter $failureReporter,
    ) {}

    /**
     * Note a secret the record takes with it if core deletes the record.
     *
     * A delete core runs while no DataHandler command map is processed (a
     * direct deleteAction() call, as core's `cleanup:versions` command
     * makes) is collected but never settled: its secret stays.
     *
     * @param bool $embedded The identifier sits inside a FlexForm column's XML
     *                       rather than being the column's whole value
     */
    public function collect(
        DataHandler $dataHandler,
        string $table,
        int $uid,
        string $fieldName,
        string $identifier,
        bool $embedded,
    ): void {
        $this->candidates[spl_object_id($dataHandler)][$table][$uid][] = [
            'field'      => $fieldName,
            'identifier' => $identifier,
            'embedded'   => $embedded,
        ];
    }

    /**
     * Drop what a command that threw left behind for this DataHandler; those
     * secrets are kept.
     */
    public function reset(DataHandler $dataHandler): void
    {
        unset($this->candidates[spl_object_id($dataHandler)]);
    }

    /**
     * Delete the collected secrets of every record core removed or
     * soft-deleted, unless another live record still holds them. A record
     * that is still live keeps its secrets. Every failure is reported and
     * logged on the DataHandler, and the next secret is still handled: the
     * record is gone, so stopping would only leave more secrets behind.
     */
    public function settle(DataHandler $dataHandler): void
    {
        $handlerId  = spl_object_id($dataHandler);
        $candidates = $this->candidates[$handlerId] ?? [];
        unset($this->candidates[$handlerId]);

        foreach ($candidates as $table => $records) {
            foreach ($records as $uid => $secrets) {
                if ($this->isKept($dataHandler, $table, $uid, $secrets[0]['field'], $secrets[0]['identifier'])) {
                    continue;
                }

                foreach ($secrets as $secret) {
                    $this->deleteUnlessHeld($dataHandler, $table, $uid, $secret);
                }
            }
        }
    }

    /**
     * Whether core kept the record, or that could not be checked.
     */
    private function isKept(DataHandler $dataHandler, string $table, int $uid, string $fieldName, string $identifier): bool
    {
        try {
            return $this->translationSharedSecretResolver->isRecordLive($table, $uid);
        } catch (Throwable $e) {
            // A lookup that fails proves nothing: the secrets are kept.
            $this->logFailure($dataHandler, $e, $table, $uid, $fieldName, $identifier, 'kept, the record could not be checked');

            return true;
        }
    }

    /**
     * @param array{field: string, identifier: string, embedded: bool} $secret
     */
    private function deleteUnlessHeld(DataHandler $dataHandler, string $table, int $uid, array $secret): void
    {
        ['field' => $fieldName, 'identifier' => $identifier] = $secret;

        try {
            $held = $secret['embedded']
                ? $this->translationSharedSecretResolver->isIdentifierEmbeddedElsewhere($table, $fieldName, $identifier, $uid)
                : $this->translationSharedSecretResolver->isValueReferencedElsewhere($table, $fieldName, $identifier, $uid);
            if ($held) {
                return;
            }

            $this->vaultService->delete($identifier, 'Record deleted');
        } catch (SecretNotFoundException) {
            return;
        } catch (Throwable $e) {
            $this->logFailure($dataHandler, $e, $table, $uid, $fieldName, $identifier, 'could not be deleted');
        }
    }

    private function logFailure(
        DataHandler $dataHandler,
        Throwable $e,
        string $table,
        int $uid,
        string $fieldName,
        string $identifier,
        string $outcome,
    ): void {
        try {
            $userMessage = $this->failureReporter->report($e, [
                'table'      => $table,
                'field'      => $fieldName,
                'uid'        => $uid,
                'identifier' => $identifier,
                'operation'  => 'delete',
            ]);

            /** @phpstan-ignore method.internal */
            $dataHandler->log(
                $table,
                $uid,
                3,
                null,
                1,
                'Vault secret of field "' . $fieldName . '" of the deleted record ' . $outcome . ': ' . $userMessage,
            );
        } catch (Throwable) {
            // Reporting must not stop the remaining secrets or the steps that
            // follow in processCmdmap_postProcess().
        }
    }
}
