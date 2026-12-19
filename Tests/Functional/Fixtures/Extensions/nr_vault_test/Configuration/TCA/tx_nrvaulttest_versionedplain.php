<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

/*
 * Test-only workspace-aware record table without a vault field of its own,
 * whose inline children have one. A discard of its version reaches their
 * secrets (#615). `keptchildren` has cascading delete off, so core leaves
 * those children alone.
 */
return [
    'ctrl' => [
        'title'         => 'Vault test versioned record without vault field',
        'label'         => 'title',
        'crdate'        => 'crdate',
        'tstamp'        => 'tstamp',
        'delete'        => 'deleted',
        'versioningWS'  => true,
        'rootLevel'     => -1,
        'enablecolumns' => [
            'disabled' => 'hidden',
        ],
    ],
    'columns' => [
        'title' => [
            'label'  => 'Title',
            'config' => [
                'type' => 'input',
            ],
        ],
        'children' => [
            'label'  => 'Children',
            'config' => [
                'type'          => 'inline',
                'foreign_table' => 'tx_nrvaulttest_versionedchild',
                'foreign_field' => 'parent',
            ],
        ],
        'keptchildren' => [
            'label'  => 'Children kept on a discard',
            'config' => [
                'type'          => 'inline',
                'foreign_table' => 'tx_nrvaulttest_versionedchild',
                'foreign_field' => 'keptparent',
                'behaviour'     => ['enableCascadingDelete' => 0],
            ],
        ],
    ],
    'types' => [
        '0' => ['showitem' => 'title, children, keptchildren'],
    ],
];
