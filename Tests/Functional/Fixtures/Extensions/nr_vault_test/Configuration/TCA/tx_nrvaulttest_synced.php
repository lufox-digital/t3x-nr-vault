<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

use Netresearch\NrVault\TCA\VaultFieldHelper;

/*
 * Test-only language-aware record table whose vault field is translatable but
 * synchronized with the default-language record (`allowLanguageSynchronization`,
 * no `l10n_mode`): core pushes the default record's submitted value into every
 * translation that follows it (language state `parent`).
 */
$apiToken = VaultFieldHelper::getSecureFieldConfig('API token');
unset($apiToken['l10n_mode']);
$apiConfig              = is_array($apiToken['config'] ?? null) ? $apiToken['config'] : [];
$apiConfig['behaviour'] = ['allowLanguageSynchronization' => true];
$apiToken['config']     = $apiConfig;

return [
    'ctrl' => [
        'title'                 => 'Vault test synchronized translated record',
        'label'                 => 'title',
        'crdate'                => 'crdate',
        'tstamp'                => 'tstamp',
        'delete'                => 'deleted',
        'languageField'         => 'sys_language_uid',
        'transOrigPointerField' => 'l10n_parent',
        'translationSource'     => 'l10n_source',
        'rootLevel'             => -1,
        'versioningWS'          => true,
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
                'foreign_table'       => 'tx_nrvaulttest_synced',
                'foreign_table_where' => 'AND {#tx_nrvaulttest_synced}.{#sys_language_uid} IN (-1,0)',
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
