<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

use TYPO3\CMS\Core\Information\Typo3Version;

/*
 * Test-only record table with a FlexForm column that translations can follow
 * (allowLanguageSynchronization). The element "apiKey" is a vault field, for
 * records of the kind "plain" an ordinary element. A record can have children
 * of the same table.
 */
$structure = static fn (string $renderType): string => '<T3DataStructure><sheets><sDEF><ROOT><type>array</type><el>
    <apiKey><label>API key</label><config><type>input</type>' . $renderType . '</config></apiKey>
    <note><label>Note</label><config><type>input</type></config></note>
    <compact><label>Compact</label><config><type>input</type><eval>nospace</eval></config></compact>
</el></ROOT></sDEF></sheets></T3DataStructure>';
$vault = $structure('<renderType>vaultSecret</renderType>');
$plain = $structure('');
$isV14 = (new Typo3Version())->getMajorVersion() >= 14;

return [
    'ctrl' => [
        'title'                 => 'Vault test synchronised FlexForm record',
        'label'                 => 'title',
        'crdate'                => 'crdate',
        'tstamp'                => 'tstamp',
        'delete'                => 'deleted',
        'type'                  => 'kind',
        'languageField'         => 'sys_language_uid',
        'transOrigPointerField' => 'l10n_parent',
        'translationSource'     => 'l10n_source',
        'rootLevel'             => -1,
        'versioningWS'          => true,
    ],
    'columns' => [
        'sys_language_uid' => [
            'label'  => 'Language',
            'config' => ['type' => 'language'],
        ],
        'l10n_parent' => [
            'label'  => 'Translation parent',
            'config' => [
                'type'                => 'select',
                'renderType'          => 'selectSingle',
                'default'             => 0,
                'items'               => [['label' => '', 'value' => 0]],
                'foreign_table'       => 'tx_nrvaulttest_syncedflex',
                'foreign_table_where' => 'AND {#tx_nrvaulttest_syncedflex}.{#sys_language_uid} IN (-1,0)',
            ],
        ],
        'l10n_source' => ['config' => ['type' => 'passthrough']],
        'l10n_state'  => ['config' => ['type' => 'none', 'default' => null]],
        'title'       => [
            'label'  => 'Title',
            'config' => ['type' => 'input'],
        ],
        'kind' => [
            'label'  => 'Kind',
            'config' => [
                'type'       => 'select',
                'renderType' => 'selectSingle',
                'default'    => 'vault',
                'items'      => [['label' => 'Vault', 'value' => 'vault'], ['label' => 'Plain', 'value' => 'plain']],
            ],
        ],
        'settings' => [
            'label'  => 'Settings',
            'config' => [
                'type'      => 'flex',
                'ds'        => $isV14 ? $vault : ['default' => $vault, 'plain' => $plain],
                'behaviour' => ['allowLanguageSynchronization' => true],
            ] + ($isV14 ? [] : ['ds_pointerField' => 'kind']),
        ],
        'parent' => [
            'label'  => 'Parent',
            'config' => ['type' => 'passthrough'],
        ],
        'children' => [
            'label'  => 'Children',
            'config' => [
                'type'          => 'inline',
                'foreign_table' => 'tx_nrvaulttest_syncedflex',
                'foreign_field' => 'parent',
            ],
        ],
    ],
    'types' => [
        'vault' => ['showitem' => 'title, kind, settings, children'],
        'plain' => ['showitem' => 'title, kind, settings, children'] + ($isV14 ? ['columnsOverrides' => ['settings' => ['config' => ['ds' => $plain]]]] : []),
    ],
];
