<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Functional\Hook;

use Netresearch\NrVault\Hook\FlexFormVaultHook;
use Netresearch\NrVault\Service\VaultServiceInterface;
use Netresearch\NrVault\Tests\Functional\AbstractVaultFunctionalTestCase;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use TYPO3\CMS\Core\DataHandling\DataHandler;
use TYPO3\CMS\Core\Localization\LanguageServiceFactory;
use TYPO3\CMS\Core\Utility\ArrayUtility;
use TYPO3\CMS\Core\Utility\GeneralUtility;

/**
 * Two containers of one FlexForm section whose elements have the same names
 * and different types, saved by core with a real data structure.
 */
#[CoversClass(FlexFormVaultHook::class)]
final class FlexFormSectionElementTest extends AbstractVaultFunctionalTestCase
{
    private const TABLE = 'tx_nrvaulttest_flex';

    /** @var list<string> */
    protected array $testExtensionsToLoad = ['netresearch/nr-vault', __DIR__ . '/../Fixtures/Extensions/nr_vault_test'];

    protected ?string $backendUserFixture = __DIR__ . '/Fixtures/be_users.csv';

    protected bool $verifiesAuditChain = true;

    #[Test]
    public function everyElementIsSavedByTheTypeItHasInItsContainer(): void
    {
        $GLOBALS['LANG'] = $this->get(LanguageServiceFactory::class)->createFromUserPreferences(null);
        $dataHandler     = GeneralUtility::makeInstance(DataHandler::class);
        $dataHandler->start([self::TABLE => ['NEW1' => [
            'pid'      => 0,
            'title'    => 'Two containers',
            'settings' => ['data' => ['sDEF' => ['lDEF' => ['endpoints' => ['el' => [
                '1' => ['endpoint' => ['el' => ['token' => ['vDEF' => $this->typed('synthetic-token')], 'url' => ['vDEF' => 'https://example.org/']]]],
                '2' => ['webhook' => ['el' => ['token' => ['vDEF' => 'shown in the list'], 'url' => ['vDEF' => $this->typed('synthetic-url')]]]],
            ]]]]]],
        ]]], []);
        $dataHandler->process_datamap();

        /** @phpstan-ignore property.internal */
        self::assertSame([], $dataHandler->errorLog);
        $uid = $dataHandler->substNEWwithIDs['NEW1'] ?? 0;
        $row = $this->getConnectionPool()->getConnectionForTable(self::TABLE)->select(['settings'], self::TABLE, ['uid' => $uid])->fetchAssociative();
        self::assertIsArray($row);
        self::assertIsString($row['settings']);
        $flex = GeneralUtility::xml2arrayProcess($row['settings']);
        self::assertIsArray($flex);

        $vault = $this->get(VaultServiceInterface::class);
        self::assertSame('https://example.org/', self::stored($flex, '1/endpoint/el/url'));
        self::assertSame('shown in the list', self::stored($flex, '2/webhook/el/token'));
        self::assertSame('synthetic-token', $vault->retrieve(self::stored($flex, '1/endpoint/el/token')));
        self::assertSame('synthetic-url', $vault->retrieve(self::stored($flex, '2/webhook/el/url')));
        self::assertSame(2, $this->getConnectionPool()->getConnectionForTable('tx_nrvault_secret')->count('*', 'tx_nrvault_secret', []));
    }

    /**
     * @param array<array-key, mixed> $flex
     */
    private static function stored(array $flex, string $path): string
    {
        $value = ArrayUtility::getValueByPath($flex, 'data/sDEF/lDEF/endpoints/el/' . $path . '/vDEF');
        self::assertIsString($value);

        return $value;
    }

    /**
     * @return array<string, string>
     */
    private function typed(string $value): array
    {
        return ['value' => $value, '_vault_identifier' => '', '_vault_checksum' => ''];
    }
}
