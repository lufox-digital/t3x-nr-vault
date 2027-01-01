<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

/*
 * Analysis only: the class LinkButtonFactory uses on TYPO3 14 and that TYPO3
 * 13.4 does not have, with the one method it calls. PHPStan runs once per
 * TYPO3 major in CI. The guard keeps the real class of TYPO3 14. This is
 * never loaded by TYPO3 or the PHPUnit bootstrap.
 */

namespace TYPO3\CMS\Backend\Template\Components;

use TYPO3\CMS\Backend\Template\Components\Buttons\LinkButton;

if (!class_exists(ComponentFactory::class)) {
    readonly class ComponentFactory
    {
        public function createLinkButton(): LinkButton
        {
            return new LinkButton();
        }
    }
}
