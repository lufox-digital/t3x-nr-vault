<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

use TYPO3\CMS\Core\Information\Typo3Version;

/*
 * Test-only workspace-aware record table with a FlexForm column that holds a
 * vault secret element (#604).
 */
$dataStructure = '<T3DataStructure>
    <sheets>
        <sDEF>
            <ROOT>
                <type>array</type>
                <el>
                    <apiKey>
                        <label>API Key</label>
                        <config>
                            <type>input</type>
                            <renderType>vaultSecret</renderType>
                        </config>
                    </apiKey>
                </el>
            </ROOT>
        </sDEF>
    </sheets>
</T3DataStructure>';

return [
    'ctrl' => [
        'title'         => 'Vault test versioned FlexForm record',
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
        'settings' => [
            'label'  => 'Settings',
            'config' => [
                'type' => 'flex',
                'ds'   => (new Typo3Version())->getMajorVersion() >= 14 ? $dataStructure : ['default' => $dataStructure],
            ],
        ],
    ],
    'types' => [
        '0' => ['showitem' => 'title, settings'],
    ],
];
