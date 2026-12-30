<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Controller;

use TYPO3\CMS\Backend\Template\Components\ButtonBar;
use TYPO3\CMS\Backend\Template\Components\Buttons\LinkButton;
use TYPO3\CMS\Backend\Template\Components\ComponentFactory;

/**
 * Creates the link buttons in the doc header of the vault modules.
 *
 * TYPO3 14 creates them with ComponentFactory and deprecates
 * ButtonBar::makeLinkButton(). TYPO3 13.4 has no ComponentFactory: the
 * container then passes null, and the button bar creates the button.
 */
final readonly class LinkButtonFactory
{
    public function __construct(
        private ?ComponentFactory $componentFactory = null,
    ) {}

    public function create(ButtonBar $buttonBar): LinkButton
    {
        if ($this->componentFactory instanceof ComponentFactory) {
            return $this->componentFactory->createLinkButton();
        }

        /** @phpstan-ignore method.deprecated (only reached on TYPO3 13.4, where the method is not deprecated) */
        return $buttonBar->makeLinkButton();
    }
}
