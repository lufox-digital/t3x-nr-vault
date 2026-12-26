<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

use Netresearch\NrVault\Hook\PageSecretsHook;
use TYPO3\CMS\Core\Authentication\BackendUserAuthentication;
use TYPO3\CMS\Core\Database\ConnectionPool;
use TYPO3\CMS\Core\DataHandling\DataHandler;
use TYPO3\TestingFramework\Core\Testbase;

/*
 * A request that ends while the secrets of a page lie at the root level. Run by
 * SecretsOnPagesTest with the autoload file, the test instance, the uid of the
 * page and what became of the page before the end: "kept", "deleted", or
 * "failed" where the vault could not delete the secret after the command.
 */
$arguments = $_SERVER['argv'] ?? null;
if (!is_array($arguments) || !is_string($arguments[1] ?? null) || !is_string($arguments[2] ?? null) || $arguments[2] === '' || !is_numeric($arguments[3] ?? null)) {
    throw new InvalidArgumentException('Expected the autoload file, the instance and the page.', 1798052512);
}

require_once $arguments[1];

$testbase = new Testbase();
$testbase->setTypo3TestingContext();
$container = $testbase->setUpBasicTypo3Bootstrap($arguments[2]);
restore_error_handler();
restore_exception_handler();
ini_set('display_errors', '1');

$user = (new ReflectionClass(BackendUserAuthentication::class))->newInstanceWithoutConstructor();
/** @phpstan-ignore property.internal */
$user->user           = ['uid' => 1, 'username' => 'admin', 'admin' => 1];
$user->workspace      = 0;
$GLOBALS['BE_USER']   = $user;
$dataHandler          = (new ReflectionClass(DataHandler::class))->newInstanceWithoutConstructor();
$dataHandler->BE_USER = $user;

$page = (int) $arguments[3];
$hook = $container->get(PageSecretsHook::class);
if (!$hook instanceof PageSecretsHook) {
    throw new UnexpectedValueException('The hook is not registered.', 1798052513);
}

$handled = false;
$hook->processCmdmap_preProcess('delete', 'pages', $page, 1, $dataHandler);
$hook->processCmdmap_deleteAction('pages', $page, ['uid' => $page], $handled, $dataHandler);
$connection = $container->get(ConnectionPool::class)->getConnectionForTable('tx_nrvault_secret');
echo $connection->count('uid', 'tx_nrvault_secret', ['identifier' => 'on_page', 'pid' => 0]) === 1 ? "at the root level\n" : "not taken\n";
if (($arguments[4] ?? '') !== 'kept') {
    $connection->update('pages', ['deleted' => 1], ['uid' => $page]);
}

if (($arguments[4] ?? '') === 'failed') {
    $connection->executeStatement('ALTER TABLE tx_nrvault_audit_log RENAME TO audit_away');
    $hook->processCmdmap_postProcess('delete', 'pages', $page, 1, $dataHandler);
    $connection->executeStatement('ALTER TABLE audit_away RENAME TO tx_nrvault_audit_log');
    if ($connection->count('uid', 'tx_nrvault_secret', ['identifier' => 'on_page', 'deleted' => 0]) !== 1) {
        throw new UnexpectedValueException('The vault deleted the secret.', 1798225202);
    }
}

throw new UnexpectedValueException('The delete failed', 1798052514);
