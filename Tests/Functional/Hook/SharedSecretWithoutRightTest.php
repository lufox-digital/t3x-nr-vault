<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Functional\Hook;

use Netresearch\NrVault\Hook\DataHandlerHook;
use Netresearch\NrVault\Hook\FlexFormVaultHook;
use Netresearch\NrVault\Hook\SharedSecretDecision;
use Netresearch\NrVault\Service\VaultServiceInterface;
use Netresearch\NrVault\Tests\Functional\AbstractVaultFunctionalTestCase;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use TYPO3\CMS\Core\DataHandling\DataHandler;
use TYPO3\CMS\Core\Schema\TcaSchemaFactory;
use TYPO3\CMS\Core\Utility\GeneralUtility;

use function implode;
use function is_numeric;
use function is_scalar;
use function is_string;
use function preg_match;

/**
 * An editor who may edit a record, but not change the secret it shares with
 * others, changes neither the secret nor what the other records hold.
 */
#[CoversClass(DataHandlerHook::class)]
#[CoversClass(FlexFormVaultHook::class)]
#[CoversClass(SharedSecretDecision::class)]
final class SharedSecretWithoutRightTest extends AbstractVaultFunctionalTestCase
{
    private const TCA = 'tx_nrvaulttest_synced';

    private const FLEX = 'tx_nrvaulttest_syncedflex';

    private const EDITOR = 4;

    /** @var list<string> */
    protected array $testExtensionsToLoad = [
        'netresearch/nr-vault',
        __DIR__ . '/../Fixtures/Extensions/nr_vault_test',
    ];

    /** @var list<string> */
    protected array $coreExtensionsToLoad = ['backend', 'frontend', 'scheduler', 'workspaces'];

    protected ?string $backendUserFixture = __DIR__ . '/Fixtures/be_users_create_permission.csv';

    protected bool $verifiesAuditChain = true;

    #[Test]
    #[DataProvider('changes')]
    public function theSharedSecretStaysAsItIs(string $table, string $case, string $action, string $right, bool $inWorkspace): void
    {
        if ($action === 'hard delete') {
            /** @var array<string, array{ctrl: array<string, mixed>}> $tca */
            $tca = $GLOBALS['TCA'];
            unset($tca[$table]['ctrl']['delete']);
            $GLOBALS['TCA'] = $tca;
            /** @phpstan-ignore method.internal */
            $this->get(TcaSchemaFactory::class)->rebuild($tca);
        }

        [$parent, $shared] = $this->parentWithSecret($table, $case === 'the parent' ? 1 : 0);
        $records           = ['parent' => $parent, 'edited' => $this->translationOf($table, $parent, $case === 'a followed record alone' ? 'parent' : 'custom')];
        $edited            = $records['edited'];
        if ($case === 'the parent') {
            $edited = $parent;
        } elseif ($case === 'a translation beside another one') {
            $records['other'] = $this->translationOf($table, $parent, 'custom');
            $this->getConnectionPool()->getConnectionForTable($table)->update($table, [$this->fieldOf($table) => ''], ['uid' => $parent]);
        } elseif ($case === 'a source') {
            $records['follower'] = $this->translationOf($table, $parent, 'source', $edited);
        }

        $changed = match ($case) {
            'a refused parent and its translation' => [$parent, $edited],
            'a followed record alone'              => [$parent],
            default                                => [$edited],
        };
        $this->allowEditor($table, $shared, $right);
        $before     = $this->secretRow($shared);
        $heldBefore = array_map(fn (int $uid): string => $this->identifierOf($table, $uid), $records);

        $this->setUpBackendUser(self::EDITOR);
        $GLOBALS['BE_USER']->setWorkspace($inWorkspace ? 1 : 0);
        $value     = $action === 'a new value' ? 'changed' : '';
        $submitted = ['value' => $value, '_vault_identifier' => $shared, '_vault_checksum' => $value === '' ? '' : 'checksum'];
        $dataMap   = [];
        $commands  = [];
        foreach ($changed as $uid) {
            if (str_ends_with($action, 'delete')) {
                $commands[$table][$uid] = ['delete' => 1];
            } else {
                $dataMap[$table][$uid] = [$this->fieldOf($table) => $table === self::FLEX ? $this->flex($submitted) : $submitted];
            }
        }

        $this->process($dataMap, $commands);
        if ($inWorkspace) {
            $this->publish($table, $records);
        }

        $this->setUpBackendUser(1);
        $after = $this->secretRow($shared);
        self::assertSame($before, $after);
        foreach ($heldBefore as $name => $held) {
            if ($name === 'follower' && !str_ends_with($action, 'delete')) {
                self::assertSame($this->identifierOf($table, $edited), $this->identifierOf($table, $records[$name] ?? 0), 'The follower holds what its source holds');
            } elseif (in_array($name, ['parent', 'other', 'follower'], true) && $case !== 'the parent') {
                self::assertSame($held, $this->identifierOf($table, $records[$name] ?? 0), $name);
            }
        }
    }

    /**
     * @return iterable<string, array{string, string, string, string, bool}>
     */
    public static function changes(): iterable
    {
        foreach ([self::TCA, self::FLEX] as $table) {
            foreach (['the parent', 'a translation', 'a translation beside another one', 'a source', 'a refused parent and its translation', 'a followed record alone'] as $case) {
                foreach (['a new value', 'a clear', 'a delete', 'hard delete'] as $action) {
                    yield implode(', ', [$table, $case, $action, 'no right']) => [$table, $case, $action, 'no right to change secrets', false];
                    yield implode(', ', [$table, $case, $action, 'another group']) => [$table, $case, $action, 'a secret of another group', false];
                    yield implode(', ', [$table, $case, $action, 'another group, in a workspace']) => [$table, $case, $action, 'a secret of another group', true];
                }
            }
        }
    }

    private function allowEditor(string $table, string $shared, string $right): void
    {
        $operations = 'tx_nrvault:secret.create,tx_nrvault:secret.rotate,tx_nrvault:secret.delete';
        $pool       = $this->getConnectionPool();
        $pool->getConnectionForTable('be_groups')->update('be_groups', ['tables_modify' => $table, 'non_exclude_fields' => $table . ':' . $this->fieldOf($table), 'custom_options' => $right === 'no right to change secrets' ? '' : $operations], ['uid' => 31]);
        $pool->getConnectionForTable('be_users')->update('be_users', ['workspace_perms' => 1], ['uid' => self::EDITOR]);
        $pool->getConnectionForTable('sys_workspace')->insert('sys_workspace', ['uid' => 1, 'pid' => 0, 'title' => 'Workspace', 'adminusers' => 'be_users_' . self::EDITOR]);
        $pool->getConnectionForTable('tx_nrvault_secret')->update('tx_nrvault_secret', $right === 'a secret of another group' ? ['owner_uid' => 1, 'write_groups' => '30', 'allowed_groups' => '30'] : ['owner_uid' => self::EDITOR], ['identifier' => $shared]);
    }

    /**
     * @return array<string, mixed>
     */
    private function secretRow(string $identifier): array
    {
        $row = $this->getConnectionPool()->getConnectionForTable('tx_nrvault_secret')->select(['version', 'revision', 'deleted', 'encrypted_value', 'value_checksum'], 'tx_nrvault_secret', ['identifier' => $identifier])->fetchAssociative();
        self::assertIsArray($row);

        return $row;
    }

    private function fieldOf(string $table): string
    {
        return $table === self::FLEX ? 'settings' : 'api_token';
    }

    /**
     * @return array{int, string} uid and identifier
     */
    private function parentWithSecret(string $table, int $page): array
    {
        $uid = $this->insert($table, ['title' => 'Parent', 'pid' => $page]);
        self::assertSame('', $this->process([$table => [$uid => [$this->fieldOf($table) => $table === self::FLEX ? $this->flex('the value') : 'the value']]]));
        $identifier = $this->identifierOf($table, $uid);
        self::assertSame('the value', $this->get(VaultServiceInterface::class)->retrieve($identifier));

        return [$uid, $identifier];
    }

    /**
     * A translation on a page the editor may edit, with what the parent holds.
     */
    private function translationOf(string $table, int $parent, string $state, int $source = 0): int
    {
        $field = $this->fieldOf($table);
        $value = $this->getConnectionPool()->getConnectionForTable($table)->select([$field], $table, ['uid' => $parent])->fetchOne();
        self::assertIsString($value);

        return $this->insert($table, [
            'pid'              => 1,
            'title'            => 'Translation',
            'sys_language_uid' => $source === 0 ? 1 : 2,
            'l10n_parent'      => $parent,
            'l10n_source'      => $source === 0 ? $parent : $source,
            'l10n_state'       => '{"' . $field . '":"' . $state . '"}',
            $field             => $value,
        ]);
    }

    /**
     * @param array<string, int|string> $values
     */
    private function insert(string $table, array $values): int
    {
        $connection = $this->getConnectionPool()->getConnectionForTable($table);
        $connection->insert($table, $values + ($table === self::FLEX ? ['kind' => 'vault'] : []));

        return (int) $connection->lastInsertId();
    }

    /**
     * @param array<string, string>|string $value
     *
     * @return array<string, mixed>
     */
    private function flex(array|string $value): array
    {
        return ['data' => ['sDEF' => ['lDEF' => ['apiKey' => ['vDEF' => $value]]]]];
    }

    private function identifierOf(string $table, int $uid): string
    {
        // Also of a record in the recycler.
        $queryBuilder = $this->getConnectionPool()->getQueryBuilderForTable($table);
        $queryBuilder->getRestrictions()->removeAll();
        $value = $queryBuilder->select($this->fieldOf($table))->from($table)->where($queryBuilder->expr()->eq('uid', $uid))->executeQuery()->fetchOne();
        if (!is_string($value)) {
            return 'no record';
        }

        return preg_match('/[0-9a-f]{8}-[0-9a-f-]{27}/', $value, $match) === 1 ? $match[0] : '';
    }

    /**
     * @param array<string, int> $records
     */
    private function publish(string $table, array $records): void
    {
        $commands = [];
        foreach ($records as $uid) {
            $version = $this->getConnectionPool()->getConnectionForTable($table)->select(['uid'], $table, ['t3ver_oid' => $uid, 't3ver_wsid' => 1])->fetchOne();
            if (is_numeric($version)) {
                $commands[$table][$uid] = ['version' => ['action' => 'publish', 'swapWith' => (int) $version]];
            }
        }

        $this->process([], $commands);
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
