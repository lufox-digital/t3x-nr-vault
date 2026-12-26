<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Hook;

use Netresearch\NrVault\Exception\MutationNotificationException;
use Netresearch\NrVault\Exception\SecretNotFoundException;
use Netresearch\NrVault\Service\VaultService;
use Netresearch\NrVault\Service\VaultServiceInterface;
use Throwable;
use TYPO3\CMS\Core\Database\Connection;
use TYPO3\CMS\Core\Database\ConnectionPool;
use TYPO3\CMS\Core\DataHandling\DataHandler;
use WeakMap;
use WeakReference;

use function in_array;
use function is_string;
use function sprintf;

/**
 * Deletes the vault secrets that lie on a page together with the page (#696).
 *
 * Core deletes the records of a page itself and calls no hook for them, so
 * without this hook no vault right is checked and nothing is audited. A page is
 * not deleted while the user may not delete one of the secrets on it or on a
 * page below it.
 *
 * Whether core deletes the page is known only when the command has ended: its
 * own checks run after the last hook. A secret deleted before that would be lost
 * with a page core keeps, and one that core deletes with the page is not
 * audited, and its value stays in an external store. Core offers no way to skip
 * a record. So the secrets lie at the root level while the command runs, where
 * they stay usable. Afterwards each gets its page back, and those of a deleted
 * page are deleted through the vault service.
 *
 * Core calls no hook when a command throws. The secrets are then settled at the
 * start of a later command map or when PHP ends. A process that is killed leaves
 * them at the root level.
 */
final class PageSecretsHook
{
    private const TABLE = 'tx_nrvault_secret';

    private const REFUSED = 'The page was not deleted: a vault secret lies on it or on one of its subpages, %s.';

    /** @var WeakMap<DataHandler, int> commands begun and not yet ended */
    private WeakMap $commandsInProgress;

    /** @var array<int, array{dataHandler: WeakReference<DataHandler>|null, identifier: string, page: int, pageWasDeleted: bool, commands: list<array{page: int, pageWasDeleted: bool}>}> secret uid => whose command took it (null once settling it failed), where it came from, and the pages the commands delete */
    private array $taken = [];

    /** @var array<int, true> uids of the secrets whose delete runs, around a nested settle() */
    private array $deleting = [];

    private bool $settlesAtShutdown = false;

    public function __construct(
        private readonly ConnectionPool $connectionPool,
        private readonly VaultServiceInterface $vaultService,
        private readonly VaultFailureReporter $failureReporter,
    ) {
        $this->commandsInProgress = new WeakMap();
    }

    /**
     * A command map of $dataHandler starts. A command of this DataHandler, or
     * of one that PHP has freed, that left secrets at the root threw; the
     * command of any other one may still run, around this one. A secret that
     * could not be settled once belongs to no running command.
     */
    public function processCmdmap_beforeStart(DataHandler $dataHandler): void // NOSONAR: TYPO3 DataHandler hook method name (fixed API contract)
    {
        unset($this->commandsInProgress[$dataHandler]);
        $this->settle([null, $dataHandler], $dataHandler);
    }

    public function processCmdmap_preProcess(string $command, string $table, string|int $id, mixed $value, DataHandler $dataHandler): void // NOSONAR: TYPO3 DataHandler hook method name (fixed API contract)
    {
        $this->commandsInProgress[$dataHandler] = ($this->commandsInProgress[$dataHandler] ?? 0) + 1;
    }

    /**
     * Core is about to delete a record: by a delete command, as a child of
     * another record, or by publishing a delete.
     *
     * @param array<string, mixed> $recordToDelete
     */
    public function processCmdmap_deleteAction(string $table, int $id, array $recordToDelete, bool &$recordWasDeleted, DataHandler $dataHandler): void // NOSONAR: TYPO3 DataHandler hook method name (fixed API contract)
    {
        // In a workspace core only marks the page; the live page and what lies
        // on it stay until the delete is published. With a translated page core
        // deletes only records of its language, and a secret has none.
        if ($table !== 'pages' || $recordWasDeleted || $dataHandler->BE_USER->workspace > 0 || $this->intOf($recordToDelete, 'l10n_parent') > 0) {
            return;
        }

        try {
            $secrets = $this->secretsBelow($id);
            if ($secrets === []) {
                return;
            }

            $refusal = match (true) {
                !isset($this->commandsInProgress[$dataHandler])             => 'and it can only be deleted with a command map of the DataHandler',
                !$dataHandler->BE_USER->check('tables_modify', self::TABLE) => 'and you may not change vault secrets',
                default                                                     => $this->refusalOfTheVault($secrets),
            };
            if ($refusal === '') {
                $this->takeToTheRoot($secrets, ['page' => $id, 'pageWasDeleted' => $this->isDeleted($this->pageRow($id))], $dataHandler);

                return;
            }
        } catch (Throwable $e) {
            $refusal = 'and it could not be checked: ' . $this->failureReporter->report($e, ['table' => $table, 'uid' => $id, 'operation' => 'page_delete']);
        }

        $recordWasDeleted = true;
        $this->logError($dataHandler, $table, $id, sprintf(self::REFUSED, rtrim($refusal, '.')));
    }

    public function processCmdmap_postProcess(string $command, string $table, string|int $id, mixed $value, DataHandler $dataHandler): void // NOSONAR: TYPO3 DataHandler hook method name (fixed API contract)
    {
        $remaining = ($this->commandsInProgress[$dataHandler] ?? 0) - 1;
        if ($remaining > 0) {
            $this->commandsInProgress[$dataHandler] = $remaining;

            return;
        }

        unset($this->commandsInProgress[$dataHandler]);
        $this->settle([$dataHandler], $dataHandler);
    }

    /**
     * The secrets that are not deleted and lie on the page or on any page below
     * it. The tree is walked up from each secret, because few pages hold one.
     *
     * @return array<int, array{identifier: string, page: int, pageWasDeleted: bool}>
     */
    private function secretsBelow(int $pageUid): array
    {
        $queryBuilder = $this->connectionPool->getQueryBuilderForTable(self::TABLE);
        $queryBuilder->getRestrictions()->removeAll();
        $rows = $queryBuilder
            ->select('uid', 'pid', 'identifier')
            ->from(self::TABLE)
            ->where(
                $queryBuilder->expr()->eq('deleted', $queryBuilder->createNamedParameter(0, Connection::PARAM_INT)),
                $queryBuilder->expr()->gt('pid', $queryBuilder->createNamedParameter(0, Connection::PARAM_INT)),
            )
            ->executeQuery()
            ->fetchAllAssociative();

        /** @var array<int, array<string, mixed>|null> $pages */
        $pages   = [];
        $secrets = [];
        foreach ($rows as $row) {
            $page    = $this->intOf($row, 'pid');
            $current = $page;
            $visited = [];
            while ($current > 0 && $current !== $pageUid && !isset($visited[$current])) {
                $visited[$current] = true;
                $pages[$current] ??= $this->pageRow($current);
                $current = $this->intOf($pages[$current] ?? [], 'pid');
            }

            if ($current !== $pageUid || !is_string($row['identifier'] ?? null)) {
                continue;
            }

            $pages[$page] ??= $this->pageRow($page);
            $secrets[$this->intOf($row, 'uid')] = [
                'identifier'     => $row['identifier'],
                'page'           => $page,
                'pageWasDeleted' => $this->isDeleted($pages[$page]),
            ];
        }

        return $secrets;
    }

    /**
     * @param array<int, array{identifier: string, page: int, pageWasDeleted: bool}> $secrets
     */
    private function refusalOfTheVault(array $secrets): string
    {
        foreach ($secrets as $secret) {
            try {
                $this->vaultService->assertDeletable($secret['identifier']);
            } catch (Throwable $e) {
                return 'and the vault refuses its delete: ' . $this->failureReporter->report($e, ['table' => self::TABLE, 'identifier' => $secret['identifier'], 'operation' => 'page_delete']);
            }
        }

        return '';
    }

    /**
     * @param array<int, array{identifier: string, page: int, pageWasDeleted: bool}> $secrets
     * @param array{page: int, pageWasDeleted: bool}                                 $command the page the command deletes
     */
    private function takeToTheRoot(array $secrets, array $command, DataHandler $dataHandler): void
    {
        $this->settleAtShutdown();
        $connection = $this->connectionPool->getConnectionForTable(self::TABLE);
        foreach ($secrets as $uid => $secret) {
            // A secret that is due from an earlier command goes when the page
            // of either command is gone.
            $due               = ($this->taken[$uid]['page'] ?? null) === $secret['page'] ? $this->taken[$uid] : ['commands' => []] + $secret;
            $due['commands'][] = $command;
            // Noted first: putting back a secret that was not taken matches no row.
            $this->taken[$uid] = ['dataHandler' => WeakReference::create($dataHandler)] + $due;
            $connection->update(self::TABLE, ['pid' => 0], ['uid' => $uid, 'pid' => $secret['page'], 'deleted' => 0]);
        }
    }

    /**
     * Put back what the ended commands of these DataHandlers took (null: of one
     * that PHP has freed, and what an earlier run left), and delete the secrets
     * of the pages that are gone. All are put back first, because a delete takes much
     * longer. One that cannot be put back or deleted stays noted for the next
     * time this runs.
     *
     * @param list<DataHandler|null>|null $owners null for all of them
     */
    private function settle(?array $owners, ?DataHandler $dataHandler): void
    {
        $putBack = [];
        foreach ($this->taken as $uid => $secret) {
            // A listener of a delete can start a command map that settles too.
            if (isset($this->deleting[$uid]) || ($owners !== null && !in_array($secret['dataHandler']?->get(), $owners, true))) {
                continue;
            }

            try {
                $connection = $this->connectionPool->getConnectionForTable(self::TABLE);
                if ($connection->update(self::TABLE, ['pid' => $secret['page']], ['uid' => $uid, 'pid' => 0]) === 0) {
                    $row = $this->rowOf(self::TABLE, $uid);
                    if ($this->isDeleted($row) || $this->intOf($row ?? [], 'pid') !== $secret['page']) {
                        // Somebody deleted it or moved it to another page meanwhile.
                        unset($this->taken[$uid]);
                        continue;
                    }
                }

                $putBack[$uid] = $secret;
            } catch (Throwable $e) {
                $this->reportUnsettled($e, $uid, $secret['identifier'], 'could not be put back on its page', $dataHandler);
            }
        }

        foreach ($putBack as $uid => $secret) {
            // A nested run settled it, or its delete runs around this one.
            if (!isset($this->taken[$uid]) || isset($this->deleting[$uid])) {
                continue;
            }

            $this->deleting[$uid] = true;

            try {
                // Another request can delete a subpage meanwhile, without a
                // check of the vault. Only the page of a command was checked.
                if ($this->isGone($secret) && $this->isAnyGone($secret['commands'])) {
                    $this->deleteWithItsPage($uid, $secret['identifier'], $dataHandler);
                }

                unset($this->taken[$uid]);
            } catch (SecretNotFoundException) {
                // Its owner deleted it meanwhile.
                unset($this->taken[$uid]);
            } catch (Throwable $e) {
                $this->reportUnsettled($e, $uid, $secret['identifier'], 'could not be deleted with its page', $dataHandler);
            } finally {
                unset($this->deleting[$uid]);
            }
        }
    }

    /**
     * A page that was in the recycler already is gone when its row is.
     *
     * @param array{page: int, pageWasDeleted: bool, ...} $noted
     */
    private function isGone(array $noted): bool
    {
        $page = $this->pageRow($noted['page']);

        return $noted['pageWasDeleted'] ? $page === null : $this->isDeleted($page);
    }

    /**
     * @param list<array{page: int, pageWasDeleted: bool}> $commands
     */
    private function isAnyGone(array $commands): bool
    {
        foreach ($commands as $command) {
            if ($this->isGone($command)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Nobody knows here whether a later try follows, and the one at the end of
     * the request reaches the vault log only. So each message says what is left
     * to do.
     */
    private function reportUnsettled(Throwable $e, int $uid, string $identifier, string $outcome, ?DataHandler $dataHandler): void
    {
        if (isset($this->taken[$uid])) {
            $this->taken[$uid]['dataHandler'] = null;
        }

        $reference = $this->failureReporter->report($e, ['table' => self::TABLE, 'uid' => $uid, 'identifier' => $identifier, 'operation' => 'page_delete']);
        $this->logError($dataHandler, self::TABLE, $uid, sprintf('The vault secret "%s" %s: %s This is tried again until the request ends. If the page is deleted and the secret is still there afterwards, delete it by hand.', $identifier, $outcome, $reference));
    }

    private function deleteWithItsPage(int $uid, string $identifier, ?DataHandler $dataHandler): void
    {
        $delete = function () use ($identifier, $uid): void {
            if ($this->vaultService instanceof VaultService) {
                $this->vaultService->delete($identifier, 'Page deleted', $uid);
            } else {
                $this->vaultService->delete($identifier, 'Page deleted');
            }
        };
        if ($dataHandler instanceof DataHandler) {
            $this->failureReporter->runChange($delete, $dataHandler, self::TABLE, $uid, 'identifier');

            return;
        }

        try {
            $delete();
        } catch (MutationNotificationException) {
            // Deleted; the vault service logged the listener's exception.
        }
    }

    /**
     * An exception nobody catches, a time or memory limit and exit() all run
     * the shutdown functions, and no command runs any more by then. The
     * reference is weak, so a hook that is gone is not kept alive for them.
     * A secret whose own delete they end is not tried again.
     */
    private function settleAtShutdown(): void
    {
        if ($this->settlesAtShutdown) {
            return;
        }

        $this->settlesAtShutdown = true;
        $self                    = WeakReference::create($this);
        register_shutdown_function(static function () use ($self): void {
            $self->get()?->settle(null, null);
        });
    }

    /**
     * @return array<string, mixed>|null
     */
    private function pageRow(int $uid): ?array
    {
        return $this->rowOf('pages', $uid);
    }

    /**
     * Also a row that is deleted, hidden or outside its start and end time.
     *
     * @return array<string, mixed>|null
     */
    private function rowOf(string $table, int $uid): ?array
    {
        $queryBuilder = $this->connectionPool->getQueryBuilderForTable($table);
        $queryBuilder->getRestrictions()->removeAll();
        $row = $queryBuilder
            ->select('uid', 'pid', 'deleted')
            ->from($table)
            ->where($queryBuilder->expr()->eq('uid', $queryBuilder->createNamedParameter($uid, Connection::PARAM_INT)))
            ->executeQuery()
            ->fetchAssociative();

        return $row === false ? null : $row;
    }

    /**
     * @param array<string, mixed>|null $page
     */
    private function isDeleted(?array $page): bool
    {
        return $page === null || $this->intOf($page, 'deleted') !== 0;
    }

    /**
     * @param array<string, mixed> $row
     */
    private function intOf(array $row, string $column): int
    {
        $value = $row[$column] ?? null;

        return is_numeric($value) ? (int) $value : 0;
    }

    /**
     * A message that cannot be logged must not keep the other secrets from
     * being put back.
     */
    private function logError(?DataHandler $dataHandler, string $table, int $uid, string $message): void
    {
        try {
            /** @phpstan-ignore method.internal */
            $dataHandler?->log($table, $uid, 3, null, 1, $message);
        } catch (Throwable) {
            // The failure itself is in the vault log.
        }
    }
}
