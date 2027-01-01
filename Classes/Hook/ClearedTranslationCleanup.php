<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Hook;

use Closure;
use Netresearch\NrVault\Exception\SecretNotFoundException;
use Netresearch\NrVault\Service\VaultServiceInterface;
use Netresearch\NrVault\Utility\TranslationSharedSecretResolver;
use Throwable;
use TYPO3\CMS\Core\Database\Connection;
use TYPO3\CMS\Core\Database\ConnectionPool;
use TYPO3\CMS\Core\DataHandling\DataHandler;
use TYPO3\CMS\Core\Type\ContextualFeedbackSeverity;
use WeakMap;

use function sprintf;

/**
 * Empties the field of translations that hold a secret which a clear of their
 * parent deleted (#708).
 *
 * Core hands the clear on to the translations that follow the parent. One that
 * has a state of its own can still hold the secret of the parent. Both vault
 * hooks {@see collect()} a clear once its secret is gone, and {@see settle()}
 * in processDatamap_afterAllOperations(): only then has core written every
 * translation that is part of the same data map. The live workspace and each
 * other workspace are kept apart: a clear reaches the translations of its own.
 */
final class ClearedTranslationCleanup
{
    /** @var WeakMap<DataHandler, list<array{table: string, field: string, identifier: string, parent: int, workspace: int, embedded: bool, staged: array{live: string, record: Closure(int, int): void}|null}>> */
    private WeakMap $clears;

    public function __construct(
        private readonly ConnectionPool $connectionPool,
        private readonly VaultServiceInterface $vaultService,
        private readonly TranslationSharedSecretResolver $translationSharedSecretResolver,
        private readonly WorkspaceVersionLookup $workspaceVersionLookup,
        private readonly PendingSecretPersister $pendingSecretPersister,
        private readonly VaultFailureReporter $failureReporter,
    ) {
        $this->clears = new WeakMap();
    }

    /**
     * @param int                                                       $parent   the live uid of the cleared record, its own uid where it exists in a workspace only
     * @param bool                                                      $embedded the identifier sits inside a FlexForm column's XML
     * @param array{live: string, record: Closure(int, int): void}|null $staged   for a clear staged over a live secret: its identifier, and what
     *                                                                            records the clear of a translation (live uid, version uid)
     */
    public function collect(DataHandler $dataHandler, string $table, string $field, string $identifier, int $parent, int $workspace, bool $embedded, ?array $staged = null): void
    {
        $this->clears[$dataHandler] ??= [];
        $this->clears[$dataHandler][] = [
            'table'      => $table,
            'field'      => $field,
            'identifier' => $identifier,
            'parent'     => $parent,
            'workspace'  => $workspace,
            'embedded'   => $embedded,
            'staged'     => $staged,
        ];
    }

    /**
     * Drop what a data map run that threw left behind.
     */
    public function reset(DataHandler $dataHandler): void
    {
        unset($this->clears[$dataHandler]);
    }

    public function settle(DataHandler $dataHandler): void
    {
        $clears = $this->clears[$dataHandler] ?? [];
        unset($this->clears[$dataHandler]);

        foreach ($clears as $clear) {
            $emptied = 0;

            try {
                foreach ($this->workspaceVersionLookup->translationsHolding($clear['table'], $clear['field'], $clear['identifier'], $clear['parent'], $clear['workspace'], $clear['embedded']) as $translation) {
                    $keepsIt = $this->translationSharedSecretResolver->stateOf($clear['table'], $clear['field'], $translation['uid']) === 'custom'
                        && $this->translationSharedSecretResolver->isRecordLive($clear['table'], $translation['uid']);
                    $emptied += $keepsIt ? 0 : $this->emptyTranslation($clear, $translation);
                }

                if ($emptied > 0 && $clear['staged'] !== null && $clear['identifier'] !== $clear['staged']['live']) {
                    $this->deleteDraft($dataHandler, $clear);
                }
            } catch (Throwable $e) {
                $this->logFailure($dataHandler, $e, $clear['table'], $clear['parent'], $clear['field'], $clear['identifier']);
            }

            if ($emptied > 0) {
                $this->pendingSecretPersister->addFlashMessage(
                    sprintf($clear['staged'] === null
                        ? 'The secret of field "%s" was deleted. The field was also emptied in %d translation(s) that held it.'
                        : 'Field "%s" was cleared in the workspace. It was also emptied in %d translation(s) that held the same secret there.', $clear['field'], $emptied),
                    'Vault secret removed from translations',
                    ContextualFeedbackSeverity::WARNING,
                );
            }
        }
    }

    /**
     * Only a row that still holds the identifier changes, so a value written
     * meanwhile stays.
     *
     * @param array{table: string, field: string, identifier: string, parent: int, workspace: int, embedded: bool, staged: array{live: string, record: Closure(int, int): void}|null} $clear
     * @param array{uid: int, live: int, value: string}                                                                                                                               $translation
     */
    private function emptyTranslation(array $clear, array $translation): int
    {
        if ($clear['staged'] !== null && $translation['live'] > 0) {
            // The clear is published for the live secret the editor may
            // delete, never for another one the live translation holds.
            if ($this->translationSharedSecretResolver->readColumn($clear['table'], $translation['live'], $clear['field']) !== $clear['staged']['live']) {
                return 0;
            }
        }

        $value = $clear['embedded'] ? TranslationSharedSecretResolver::replaceEmbeddedIdentifier($translation['value'], $clear['identifier'], '') : '';
        if ($value === $translation['value']) {
            return 0;
        }

        // The clear is recorded only for a version that was emptied, and a
        // version is emptied only when that is recorded.
        return $this->connectionPool->getConnectionForTable($clear['table'])->transactional(static function (Connection $connection) use ($clear, $translation, $value): int {
            $emptied = $connection->update(
                $clear['table'],
                [$clear['field'] => $value],
                ['uid' => $translation['uid'], $clear['field'] => $translation['value']],
            );
            if ($emptied > 0 && $clear['staged'] !== null && $translation['live'] > 0) {
                $clear['staged']['record']($translation['live'], $translation['uid']);
            }

            return $emptied;
        });
    }

    /**
     * The draft of the parent, which stayed because a translation held it.
     *
     * @param array{table: string, field: string, identifier: string, parent: int, workspace: int, embedded: bool, staged: array{live: string, record: Closure(int, int): void}|null} $clear
     */
    private function deleteDraft(DataHandler $dataHandler, array $clear): void
    {
        if ($this->translationSharedSecretResolver->isValueHeldByAnyRow($clear['table'], $clear['field'], $clear['identifier'])) {
            return;
        }

        try {
            $this->failureReporter->runChange(fn () => $this->vaultService->delete($clear['identifier'], 'TCA field cleared'), $dataHandler, $clear['table'], $clear['parent'], $clear['field']);
        } catch (SecretNotFoundException) {
            // Deleted with the clear of the parent.
        }
    }

    private function logFailure(DataHandler $dataHandler, Throwable $e, string $table, int $uid, string $field, string $identifier): void
    {
        try {
            $userMessage = $this->failureReporter->report($e, [
                'table'      => $table,
                'field'      => $field,
                'uid'        => $uid,
                'identifier' => $identifier,
                'operation'  => 'clear_translations',
            ]);

            /** @phpstan-ignore method.internal */
            $dataHandler->log($table, $uid, 2, null, 1, 'Field "' . $field . '" was cleared, but not every translation that held the same secret could be emptied. Check the translations of this record: ' . $userMessage);
        } catch (Throwable) {
            // Reporting must not stop the remaining clears.
        }
    }
}
