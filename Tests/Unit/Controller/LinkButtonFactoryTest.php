<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Unit\Controller;

use Netresearch\NrVault\Controller\LinkButtonFactory;
use Netresearch\NrVault\Tests\Unit\TestCase;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\RequiresMethod;
use PHPUnit\Framework\Attributes\Test;
use TYPO3\CMS\Backend\Template\Components\ButtonBar;
use TYPO3\CMS\Backend\Template\Components\Buttons\LinkButton;
use TYPO3\CMS\Backend\Template\Components\ComponentFactory;

#[CoversClass(LinkButtonFactory::class)]
final class LinkButtonFactoryTest extends TestCase
{
    /**
     * TYPO3 14: ButtonBar::makeLinkButton() is deprecated there.
     */
    #[Test]
    #[RequiresMethod(ComponentFactory::class, 'createLinkButton')]
    public function theComponentFactoryCreatesTheButtonWhereItExists(): void
    {
        $button           = new LinkButton();
        $componentFactory = self::createStub(ComponentFactory::class);
        $componentFactory->method('createLinkButton')->willReturn($button);
        $buttonBar = $this->createMock(ButtonBar::class);
        $buttonBar->expects(self::never())->method('makeLinkButton');

        self::assertSame($button, (new LinkButtonFactory($componentFactory))->create($buttonBar));
    }

    /**
     * TYPO3 13.4 has no ComponentFactory.
     */
    #[Test]
    public function theButtonBarCreatesTheButtonWithoutAComponentFactory(): void
    {
        $button    = new LinkButton();
        $buttonBar = self::createStub(ButtonBar::class);
        $buttonBar->method('makeLinkButton')->willReturn($button);

        self::assertSame($button, (new LinkButtonFactory())->create($buttonBar));
    }
}
