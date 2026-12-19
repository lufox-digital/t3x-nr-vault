<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

use Netresearch\NrVault\TCA\VaultFieldHelper;

/*
 * Test-only copy of tx_nrvaulttest_synced without `versioningWS`: the table has
 * no t3ver_* columns, which a query selecting them cannot survive.
 */
$apiToken = VaultFieldHelper::getSecureFieldConfig('API token');
unset($apiToken['l10n_mode']);
$apiConfig              = is_array($apiToken['config'] ?? null) ? $apiToken['config'] : [];
$apiConfig['behaviour'] = ['allowLanguageSynchronization' => true];
$apiToken['config']     = $apiConfig;

return [
    'ctrl' => [
        'title'                 => 'Vault test synchronized translated record without workspace support',
        'label'                 => 'title',
        'crdate'                => 'crdate',
        'tstamp'                => 'tstamp',
        'delete'                => 'deleted',
        'languageField'         => 'sys_language_uid',
        'transOrigPointerField' => 'l10n_parent',
        'translationSource'     => 'l10n_source',
        'rootLevel'             => -1,
    ],
    'columns' => [
        'sys_language_uid' => [
            'label'  => 'Language',
            'config' => [
                'type' => 'language',
            ],
        ],
        'l10n_parent' => [
            'label'  => 'Translation parent',
            'config' => [
                'type'                => 'select',
                'renderType'          => 'selectSingle',
                'default'             => 0,
                'items'               => [['label' => '', 'value' => 0]],
                'foreign_table'       => 'tx_nrvaulttest_syncedplain',
                'foreign_table_where' => 'AND {#tx_nrvaulttest_syncedplain}.{#sys_language_uid} IN (-1,0)',
            ],
        ],
        'l10n_source' => [
            'config' => [
                'type' => 'passthrough',
            ],
        ],
        'l10n_state' => [
            'config' => [
                'type'    => 'none',
                'default' => null,
            ],
        ],
        'title' => [
            'label'  => 'Title',
            'config' => [
                'type' => 'input',
            ],
        ],
        'api_token' => $apiToken,
    ],
    'types' => [
        '0' => ['showitem' => 'title, api_token'],
    ],
];
