<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Functional\Controller;

use Closure;
use Netresearch\NrVault\Controller\AuditController;
use Netresearch\NrVault\Controller\MigrationController;
use Netresearch\NrVault\Controller\SecretsController;
use Netresearch\NrVault\Tests\Functional\AbstractVaultFunctionalTestCase;
use PHPUnit\Framework\Attributes\CoversNothing;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use TYPO3\CMS\Backend\Module\ModuleData;
use TYPO3\CMS\Backend\Module\ModuleInterface;
use TYPO3\CMS\Backend\Module\ModuleProvider;
use TYPO3\CMS\Backend\Routing\Router;
use TYPO3\CMS\Core\Authentication\BackendUserAuthentication;
use TYPO3\CMS\Core\Core\SystemEnvironmentBuilder;
use TYPO3\CMS\Core\Http\NormalizedParams;
use TYPO3\CMS\Core\Http\ServerRequest;
use TYPO3\CMS\Core\Localization\LanguageServiceFactory;

/**
 * The module views show their doc header buttons without the button API that
 * TYPO3 14 deprecates (#632). The views are rendered end to end.
 *
 * `CoversNothing` because the controllers are excluded from unit coverage in
 * Build/phpunit.xml; see OverviewControllerTest.
 */
#[CoversNothing]
final class DocHeaderLinkButtonTest extends AbstractVaultFunctionalTestCase
{
    protected ?string $backendUserFixture = __DIR__ . '/../Fixtures/Users/be_users.csv';

    /**
     * @param Closure(self, ServerRequestInterface): ResponseInterface $render
     * @param list<string>                                             $icons  the icon of each expected button
     */
    #[Test]
    #[DataProvider('viewProvider')]
    public function aModuleViewShowsItsButtonsWithoutADeprecation(string $routeName, Closure $render, array $icons): void
    {
        $request      = $this->request($routeName);
        $deprecations = [];
        set_error_handler(
            static function (int $level, string $message) use (&$deprecations): bool {
                $deprecations[] = $message;

                return true;
            },
            E_USER_DEPRECATED,
        );

        try {
            $response = $render($this, $request);
        } finally {
            restore_error_handler();
        }

        self::assertSame(200, $response->getStatusCode());
        $html = (string) $response->getBody();
        foreach ($icons as $icon) {
            self::assertStringContainsString('data-identifier="' . $icon . '"', $html);
        }

        self::assertSame([], array_values(array_filter(
            $deprecations,
            static fn (string $message): bool => str_contains($message, 'makeLinkButton'),
        )));
    }

    /**
     * @return iterable<string, array{string, Closure(self, ServerRequestInterface): ResponseInterface, list<string>}>
     */
    public static function viewProvider(): iterable
    {
        yield 'secret list' => [
            'admin_vault_secrets',
            static fn (self $test, ServerRequestInterface $request): ResponseInterface => $test->get(SecretsController::class)->listAction($request),
            ['actions-add'],
        ];
        yield 'audit list' => [
            'admin_vault_audit',
            static fn (self $test, ServerRequestInterface $request): ResponseInterface => $test->get(AuditController::class)->listAction($request),
            ['actions-check', 'actions-download', 'actions-document-export-csv'],
        ];
        yield 'audit chain verification' => [
            'admin_vault_audit.verifyChain',
            static fn (self $test, ServerRequestInterface $request): ResponseInterface => $test->get(AuditController::class)->verifyChainAction($request),
            ['actions-view-go-back'],
        ];
        yield 'migration scan' => [
            'admin_vault_migration',
            static fn (self $test, ServerRequestInterface $request): ResponseInterface => $test->get(MigrationController::class)->handleRequest($request->withQueryParams(['action' => 'scan'])),
            ['actions-view-go-back'],
        ];
    }

    private function request(string $routeName): ServerRequestInterface
    {
        $backendUser = $GLOBALS['BE_USER'];
        self::assertInstanceOf(BackendUserAuthentication::class, $backendUser);
        $GLOBALS['LANG'] = $this->get(LanguageServiceFactory::class)->createFromUserPreferences($backendUser);

        $route = $this->get(Router::class)->getRoute($routeName);
        self::assertNotNull($route);
        $module = $this->get(ModuleProvider::class)->getModule(explode('.', $routeName)[0], $backendUser);
        self::assertInstanceOf(ModuleInterface::class, $module);

        $request    = $this->plainRequest('https://localhost/typo3' . $route->getPath());
        $attributes = [
            /** @phpstan-ignore classConstant.internal */
            'applicationType' => SystemEnvironmentBuilder::REQUESTTYPE_BE,
            'route'           => $route,
            'module'          => $module,
            'moduleData'      => ModuleData::createFromModule($module, []),
        ];
        foreach ($attributes as $name => $value) {
            $request = $request->withAttribute($name, $value);
        }

        /** @phpstan-ignore staticMethod.internal */
        $request = $request->withAttribute('normalizedParams', NormalizedParams::createFromRequest($request));

        return $GLOBALS['TYPO3_REQUEST'] = $request;
    }

    private function plainRequest(string $uri): ServerRequestInterface
    {
        /** @phpstan-ignore new.internalClass, method.internalClass */
        return new ServerRequest($uri, 'GET');
    }
}
