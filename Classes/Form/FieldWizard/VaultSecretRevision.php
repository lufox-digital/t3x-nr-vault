<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Form\FieldWizard;

use TYPO3\CMS\Backend\Form\AbstractNode;
use TYPO3\CMS\Core\Utility\GeneralUtility;

/**
 * Puts the revision a secret had when its form was opened into the form, for
 * SecretTcaHook to compare. Every editable field carries it, because a form can
 * show a single field; the values are the same, so one of them counts.
 */
final class VaultSecretRevision extends AbstractNode
{
    /** No column and no TCA field: core ignores it, the hook takes it out. */
    public const FIELD = 'opened_revision';

    /**
     * @return array<string, mixed>
     */
    public function render(): array
    {
        /** @var array<string, mixed> $result */
        $result   = $this->initializeResultArray();
        $row      = is_array($this->data['databaseRow'] ?? null) ? $this->data['databaseRow'] : [];
        $uid      = $row['uid'] ?? null;
        $revision = $row['revision'] ?? null;
        if (is_numeric($uid) && is_numeric($revision)) {
            $result['html'] = '<input ' . GeneralUtility::implodeAttributes([
                'type'  => 'hidden',
                'name'  => 'data[tx_nrvault_secret][' . (int) $uid . '][' . self::FIELD . ']',
                'value' => (string) (int) $revision,
            ], true) . ' />';
        }

        return $result;
    }
}
