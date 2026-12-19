<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

use Netresearch\NrVault\TCA\VaultFieldHelper;

/*
 * Test-only workspace-aware inline child of tx_nrvaulttest_versioned with its
 * own vault secret field. Core discards it together with the version of its
 * parent, which reaches its secret without a command of its own (#615). It
 * is also the inline parent of its own table, to reach a grandchild.
 */
return [
    'ctrl' => [
        'title'        => 'Vault test versioned child',
        'label'        => 'title',
        'crdate'       => 'crdate',
        'tstamp'       => 'tstamp',
        'delete'       => 'deleted',
        'versioningWS' => true,
        'rootLevel'    => -1,
    ],
    'columns' => [
        'parent' => [
            'label'  => 'Parent',
            'config' => [
                'type' => 'passthrough',
            ],
        ],
        'keptparent' => [
            'label'  => 'Parent kept on a discard',
            'config' => [
                'type' => 'passthrough',
            ],
        ],
        'subparent' => [
            'label'  => 'Parent child',
            'config' => [
                'type' => 'passthrough',
            ],
        ],
        'subchildren' => [
            'label'  => 'Children of the child',
            'config' => [
                'type'          => 'inline',
                'foreign_table' => 'tx_nrvaulttest_versionedchild',
                'foreign_field' => 'subparent',
            ],
        ],
        'title' => [
            'label'  => 'Title',
            'config' => [
                'type' => 'input',
            ],
        ],
        'api_key' => VaultFieldHelper::getFieldConfig(['label' => 'API key']),
    ],
    'types' => [
        '0' => ['showitem' => 'title, api_key, subchildren'],
    ],
];
