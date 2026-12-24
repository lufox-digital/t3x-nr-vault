<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

use Netresearch\NrVault\Domain\Repository\SecretRepository;
use Netresearch\NrVault\Hook\PreparedVersionRows;
use Psr\Log\NullLogger;
use TYPO3\CMS\Core\Database\ConnectionPool;
use TYPO3\CMS\Core\DataHandling\DataHandler;
use TYPO3\TestingFramework\Core\Testbase;

/*
 * A request that ends after a version row was prepared for its publish. Run by
 * FailedPublishTest with the path of its settings.
 */
$arguments = $_SERVER['argv'] ?? null;
if (!is_array($arguments) || !is_string($arguments[1] ?? null)) {
    throw new InvalidArgumentException('Expected the path of the settings.', 1798052502);
}

/** @var array{autoload: string, project: non-empty-string, database: array<string, mixed>, row: array{string, int, int, string, string, string}, end: string} $settings */
$settings = json_decode((string) file_get_contents($arguments[1]), true, 512, JSON_THROW_ON_ERROR);

require_once $settings['autoload'];

$testbase = new Testbase();
$testbase->setTypo3TestingContext();
$testbase->setUpBasicTypo3Bootstrap($settings['project']);
$configuration = $GLOBALS['TYPO3_CONF_VARS'] ?? null;
if (!is_array($configuration)) {
    throw new UnexpectedValueException('The TYPO3 configuration was not initialized.', 1798052503);
}

$GLOBALS['TYPO3_CONF_VARS'] = array_replace_recursive($configuration, ['DB' => $settings['database']]);
restore_error_handler();
restore_exception_handler();
ini_set('display_errors', '1');

$pool        = new ConnectionPool();
$rows        = new PreparedVersionRows($pool, new NullLogger(), new SecretRepository($pool));
$dataHandler = (new ReflectionClass(DataHandler::class))->newInstanceWithoutConstructor();

[$table, $versionUid, $workspace, $column, $held, $live] = $settings['row'];
$rows->write($dataHandler, $table, $versionUid, 0, $workspace, $column, $held, [$held], $live);
$prepared = $pool->getConnectionForTable($table)->select([$column], $table, ['uid' => $versionUid])->fetchOne();
echo 'prepared ' . (is_string($prepared) ? $prepared : '') . "\n";

if ($settings['end'] === 'memory') {
    ini_set('memory_limit', (string) (memory_get_usage(true) + 4 * 1024 * 1024));
    $filled = str_repeat('x', 256 * 1024 * 1024);
}

throw new UnexpectedValueException('The publish failed', 1798052504);
