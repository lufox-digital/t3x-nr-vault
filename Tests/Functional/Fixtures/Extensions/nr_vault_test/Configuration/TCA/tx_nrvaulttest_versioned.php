<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

use Netresearch\NrVault\TCA\VaultFieldHelper;

/*
 * Test-only workspace-aware record table with one vault field.
 *
 * `versioningWS` makes core add the t3ver_* columns, so a row can be a
 * workspace version (`t3ver_oid` > 0). The orphan cleanup tests use it to
 * check that a secret created on a version is linked to the live record and
 * survives publishing (#565). Its `children` field is an inline relation to
 * tx_nrvaulttest_versionedchild, so a discard of a version reaches the
 * children's secrets as well (#615).
 */
return [
    'ctrl' => [
        'title'         => 'Vault test versioned record',
        'label'         => 'title',
        'crdate'        => 'crdate',
        'tstamp'        => 'tstamp',
        'delete'        => 'deleted',
        'versioningWS'  => true,
        'rootLevel'     => -1,
        'enablecolumns' => [
            'disabled'  => 'hidden',
            'starttime' => 'starttime',
            'endtime'   => 'endtime',
        ],
    ],
    'columns' => [
        'title' => [
            'label'  => 'Title',
            'config' => [
                'type' => 'input',
            ],
        ],
        'api_key'  => VaultFieldHelper::getFieldConfig(['label' => 'API key']),
        'children' => [
            'label'  => 'Children',
            'config' => [
                'type'          => 'inline',
                'foreign_table' => 'tx_nrvaulttest_versionedchild',
                'foreign_field' => 'parent',
            ],
        ],
    ],
    'types' => [
        '0' => ['showitem' => 'title, api_key, children'],
    ],
];
