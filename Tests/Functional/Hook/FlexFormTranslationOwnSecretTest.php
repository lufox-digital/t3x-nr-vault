<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Functional\Hook;

use Netresearch\NrVault\Hook\FlexFormVaultHook;
use Netresearch\NrVault\Hook\SharedSecretDecision;
use Netresearch\NrVault\Service\VaultServiceInterface;
use Netresearch\NrVault\Tests\Functional\AbstractVaultFunctionalTestCase;
use Netresearch\NrVault\Utility\TranslationSharedSecretResolver;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use TYPO3\CMS\Core\DataHandling\DataHandler;
use TYPO3\CMS\Core\Utility\GeneralUtility;

use function array_replace;
use function implode;
use function is_array;
use function is_scalar;
use function is_string;

/**
 * A translation whose FlexForm column has a state of its own holds the secrets
 * of its parent until it gets values of its own.
 */
#[CoversClass(FlexFormVaultHook::class)]
#[CoversClass(TranslationSharedSecretResolver::class)]
#[CoversClass(SharedSecretDecision::class)]
final class FlexFormTranslationOwnSecretTest extends AbstractVaultFunctionalTestCase
{
    private const TABLE = 'tx_nrvaulttest_syncedflex';

    private const VALUES = ['apiKey' => 'the key', 'otherKey' => 'the other key', 'token' => 'the token'];

    /** @var list<string> */
    protected array $testExtensionsToLoad = [
        'netresearch/nr-vault',
        __DIR__ . '/../Fixtures/Extensions/nr_vault_test',
    ];

    /** @var list<string> */
    protected array $coreExtensionsToLoad = ['backend', 'frontend', 'scheduler', 'workspaces'];

    protected ?string $backendUserFixture = __DIR__ . '/Fixtures/be_users_create_permission.csv';

    protected bool $verifiesAuditChain = true;

    /**
     * Only the element that changes leaves the parent: the others go on
     * sharing their secrets.
     */
    #[Test]
    #[DataProvider('changes')]
    public function aTranslationWithItsOwnStateGetsAValueOfItsOwn(string $element, string $value, string $checksum): void
    {
        $parent      = $this->recordWithSecrets();
        $shared      = $this->identifiersOf($parent);
        $translation = $this->translationOf($parent, 'custom');

        self::assertSame('', $this->process([self::TABLE => [$translation => ['settings' => $this->submitted($shared, [$element => [$value, $checksum]])]]]));

        self::assertSame($shared, $this->identifiersOf($parent));
        self::assertSame(self::VALUES, $this->valuesOf($parent));
        self::assertSame(array_replace(self::VALUES, [$element => $value]), $this->valuesOf($translation));
        $own = $this->identifiersOf($translation);
        self::assertNotSame($shared[$element], $own[$element]);
        unset($own[$element], $shared[$element]);
        self::assertSame($shared, $own);
    }

    /**
     * @return iterable<string, array{string, string, string}>
     */
    public static function changes(): iterable
    {
        foreach (['apiKey', 'otherKey', 'token'] as $element) {
            yield $element . ', a new value' => [$element, 'own', 'checksum'];
            yield $element . ', a clear' => [$element, '', ''];
        }
    }

    /**
     * Core hands the change of the parent on to a translation that follows it.
     */
    #[Test]
    public function aTranslationThatFollowsItsParentGoesOnSharingTheSecret(): void
    {
        $parent      = $this->recordWithSecrets();
        $shared      = $this->identifiersOf($parent);
        $translation = $this->translationOf($parent, 'parent');

        self::assertSame('', $this->process([self::TABLE => [$parent => ['settings' => $this->submitted($shared, ['token' => ['changed', 'checksum']])]]]));

        self::assertSame($shared, $this->identifiersOf($parent));
        self::assertSame($shared, $this->identifiersOf($translation));
        self::assertSame(array_replace(self::VALUES, ['token' => 'changed']), $this->valuesOf($translation));
    }

    /**
     * The parent is written first, so a clear has emptied its element by now.
     */
    #[Test]
    #[DataProvider('changesOfTheParent')]
    public function aSaveOfBothRecordsGivesEachItsValue(string $value, string $checksum): void
    {
        $parent      = $this->recordWithSecrets();
        $shared      = $this->identifiersOf($parent);
        $translation = $this->translationOf($parent, 'custom');

        self::assertSame('', $this->process([self::TABLE => [
            $parent      => ['settings' => $this->submitted($shared, ['apiKey' => [$value, $checksum]])],
            $translation => ['settings' => $this->submitted($shared, ['apiKey' => ['own', 'checksum']])],
        ]]));

        self::assertSame($value, $this->valuesOf($parent)['apiKey']);
        self::assertSame('own', $this->valuesOf($translation)['apiKey']);
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function changesOfTheParent(): iterable
    {
        yield 'a new value' => ['new', 'checksum'];
        yield 'a clear' => ['', ''];
    }

    /**
     * An existing secret changes in the live workspace only, for a translation
     * as for any other record.
     */
    #[Test]
    #[DataProvider('changes')]
    public function aWorkspaceLeavesASecretOfTheLiveRecordAlone(string $element, string $value, string $checksum): void
    {
        $this->addWorkspace();
        $parent      = $this->recordWithSecrets();
        $shared      = $this->identifiersOf($parent);
        $translation = $this->translationOf($parent, 'custom');
        $GLOBALS['BE_USER']->setWorkspace(1);

        $errors = $this->process([self::TABLE => [$translation => ['settings' => $this->submitted($shared, [$element => [$value, $checksum]])]]]);

        self::assertStringContainsString('can only be changed in the live workspace', $errors);
        self::assertSame($shared, $this->identifiersOf($this->versionOf($translation)));
        self::assertSame(self::VALUES, $this->valuesOf($parent));
    }

    /**
     * The versions of the parent and of the translation share secrets that no
     * live record holds.
     */
    #[Test]
    #[DataProvider('changes')]
    public function aVersionGetsAValueOfItsOwnForASecretOfTheWorkspace(string $element, string $value, string $checksum): void
    {
        $this->addWorkspace();
        $parent      = $this->insert(['title' => 'Parent']);
        $translation = $this->translationOf($parent, 'custom');
        $GLOBALS['BE_USER']->setWorkspace(1);
        self::assertSame('', $this->process([self::TABLE => [$parent => ['settings' => $this->flex(self::VALUES)], $translation => ['title' => 'Changed']]]));
        $shared     = $this->identifiersOf($this->versionOf($parent));
        $connection = $this->getConnectionPool()->getConnectionForTable(self::TABLE);
        $connection->update(self::TABLE, ['settings' => $this->xmlOf($this->versionOf($parent))], ['uid' => $this->versionOf($translation)]);

        self::assertSame('', $this->process([self::TABLE => [$translation => ['settings' => $this->submitted($shared, [$element => [$value, $checksum]])]]]));

        self::assertSame($shared, $this->identifiersOf($this->versionOf($parent)));
        self::assertSame(self::VALUES, $this->valuesOf($this->versionOf($parent)));
        self::assertSame($value, $this->valuesOf($this->versionOf($translation))[$element]);

        $commands = [];
        foreach ([$parent, $translation] as $uid) {
            $commands[self::TABLE][$uid] = ['version' => ['action' => 'publish', 'swapWith' => $this->versionOf($uid)]];
        }

        $GLOBALS['BE_USER']->setWorkspace(0);
        self::assertSame('', $this->process([], $commands));
        self::assertSame(self::VALUES, $this->valuesOf($parent));
        self::assertSame($value, $this->valuesOf($translation)[$element]);
    }

    private function addWorkspace(): void
    {
        $this->getConnectionPool()->getConnectionForTable('sys_workspace')->insert('sys_workspace', ['uid' => 1, 'pid' => 0, 'title' => 'Workspace']);
    }

    private function recordWithSecrets(): int
    {
        $uid = $this->insert(['title' => 'Parent']);
        self::assertSame('', $this->process([self::TABLE => [$uid => ['settings' => $this->flex(self::VALUES)]]]));
        self::assertSame(self::VALUES, $this->valuesOf($uid));

        return $uid;
    }

    private function translationOf(int $parent, string $state): int
    {
        return $this->insert(['title' => 'Translation', 'sys_language_uid' => 1, 'l10n_parent' => $parent, 'l10n_source' => $parent, 'l10n_state' => '{"settings":"' . $state . '"}', 'settings' => $this->xmlOf($parent)]);
    }

    /**
     * @param array<string, int|string> $values
     */
    private function insert(array $values): int
    {
        $connection = $this->getConnectionPool()->getConnectionForTable(self::TABLE);
        $connection->insert(self::TABLE, $values + ['pid' => 0, 'kind' => 'vault']);

        return (int) $connection->lastInsertId();
    }

    /**
     * What the form submits: every element, those of $changes with a value and
     * a checksum of their own.
     *
     * @param array<string, string>                $identifiers
     * @param array<string, array{string, string}> $changes
     *
     * @return array<string, mixed>
     */
    private function submitted(array $identifiers, array $changes): array
    {
        $elements = [];
        foreach ($identifiers as $element => $identifier) {
            [$value, $checksum] = $changes[$element] ?? ['', 'checksum'];
            $elements[$element] = ['value' => $value, '_vault_identifier' => $identifier, '_vault_checksum' => $checksum];
        }

        return $this->flex($elements);
    }

    /**
     * @param array<string, array<string, string>|string> $elements
     *
     * @return array<string, mixed>
     */
    private function flex(array $elements): array
    {
        return ['data' => ['sDEF' => ['lDEF' => [
            'apiKey'    => ['vDEF' => $elements['apiKey']],
            'otherKey'  => ['vDEF' => $elements['otherKey']],
            'endpoints' => ['el' => ['1' => ['endpoint' => ['el' => ['token' => ['vDEF' => $elements['token']]]]]]],
        ]]]];
    }

    private function xmlOf(int $uid): string
    {
        $xml = $this->getConnectionPool()->getConnectionForTable(self::TABLE)->select(['settings'], self::TABLE, ['uid' => $uid])->fetchOne();

        return is_string($xml) ? $xml : '';
    }

    /**
     * @return array<string, string> element => identifier
     */
    private function identifiersOf(int $uid): array
    {
        $flex = GeneralUtility::xml2arrayProcess($this->xmlOf($uid));
        self::assertIsArray($flex);
        $identifiers = [];
        foreach (['apiKey' => ['apiKey'], 'otherKey' => ['otherKey'], 'token' => ['endpoints', 'el', '1', 'endpoint', 'el', 'token']] as $element => $path) {
            $node = $flex;
            foreach (['data', 'sDEF', 'lDEF', ...$path, 'vDEF'] as $key) {
                $node = is_array($node) ? $node[$key] ?? null : null;
            }

            self::assertIsString($node);
            $identifiers[$element] = $node;
        }

        return $identifiers;
    }

    /**
     * @return array<string, string|null> element => value
     */
    private function valuesOf(int $uid): array
    {
        $values = [];
        foreach ($this->identifiersOf($uid) as $element => $identifier) {
            $values[$element] = $identifier === '' ? '' : $this->get(VaultServiceInterface::class)->retrieve($identifier);
        }

        return $values;
    }

    private function versionOf(int $liveUid): int
    {
        $uid = $this->getConnectionPool()->getConnectionForTable(self::TABLE)->select(['uid'], self::TABLE, ['t3ver_oid' => $liveUid, 't3ver_wsid' => 1])->fetchOne();
        self::assertIsNumeric($uid);

        return (int) $uid;
    }

    /**
     * @param array<string, mixed> $dataMap
     * @param array<string, mixed> $commandMap
     *
     * @return string the errors the editor sees
     */
    private function process(array $dataMap, array $commandMap = []): string
    {
        $dataHandler = GeneralUtility::makeInstance(DataHandler::class);
        $dataHandler->start($dataMap, $commandMap);
        $dataHandler->process_datamap();
        $dataHandler->process_cmdmap();
        $errors = [];
        /** @phpstan-ignore property.internal */
        foreach ($dataHandler->errorLog as $line) {
            $errors[] = is_scalar($line) ? (string) $line : '';
        }

        return implode("\n", $errors);
    }
}
