<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Functional\Hook;

use Netresearch\NrVault\Hook\NewRecordUidHook;
use Netresearch\NrVault\Service\VaultServiceInterface;
use Netresearch\NrVault\Tests\Functional\AbstractVaultFunctionalTestCase;
use Netresearch\NrVault\Utility\RecordId;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use TYPO3\CMS\Core\DataHandling\DataHandler;
use TYPO3\CMS\Core\Utility\GeneralUtility;

use function is_scalar;
use function is_string;

/**
 * The hooks and core have to mean the same record: an id that core takes for a
 * new record, and that contains the uid of an existing one (#706), and the uid
 * of a record core has created, or has not created (#704).
 */
#[CoversClass(RecordId::class)]
#[CoversClass(NewRecordUidHook::class)]
final class RecordIdTest extends AbstractVaultFunctionalTestCase
{
    private const SECRET = 'tx_nrvault_secret';

    private const TCA_TABLE = 'tx_nrvaulttest_record';

    private const FLEX_TABLE = 'tx_nrvaulttest_flex';

    /** The vault field is shared by translations. */
    private const TRANSLATED_TABLE = 'tx_nrvaulttest_versionedl10n';

    private const EDITOR = 4;

    private const GROUP = 31;

    /** @var list<string> */
    protected array $testExtensionsToLoad = [
        'netresearch/nr-vault',
        __DIR__ . '/../Fixtures/Extensions/nr_vault_test',
    ];

    protected ?string $backendUserFixture = __DIR__ . '/Fixtures/be_users_create_permission.csv';

    protected bool $verifiesAuditChain = true;

    protected ?int $backendUserUid = null;

    protected function setUp(): void
    {
        parent::setUp();

        $this->getConnectionPool()->getConnectionForTable('be_groups')->update('be_groups', [
            'tables_modify'      => implode(',', [self::SECRET, self::TCA_TABLE, self::FLEX_TABLE, self::TRANSLATED_TABLE]),
            'non_exclude_fields' => self::TCA_TABLE . ':api_key,' . self::FLEX_TABLE . ':settings,' . self::TRANSLATED_TABLE . ':api_token',
        ], ['uid' => self::GROUP]);
        $this->getConnectionPool()->getConnectionForTable('be_users')->update('be_users', ['workspace_perms' => 1], ['uid' => self::EDITOR]);
        $this->setUpBackendUser(1);
    }

    /**
     * The editor may change the secret, but not replace its value or delete it.
     */
    #[Test]
    #[DataProvider('ids')]
    public function anIdOfANewRecordLeavesTheExistingSecretAlone(string $id): void
    {
        $uid    = $this->foreignSecret();
        $before = $this->stateOf('kept');
        $this->setUpBackendUser(self::EDITOR);

        // Another identifier, and the one that exists: core cannot insert that.
        $errors    = $this->save(self::SECRET, sprintf($id, $uid), ['identifier' => 'other', 'secret_input' => 'another value']);
        $duplicate = $this->save(self::SECRET, sprintf($id, $uid), ['identifier' => 'kept', 'secret_input' => 'another value']);

        self::assertSame('', $errors);
        $this->setUpBackendUser(1);
        self::assertSame('another value', $this->get(VaultServiceInterface::class)->retrieve('other'));
        self::assertSame([['owner_uid' => self::EDITOR]], $this->rowsOf(self::SECRET, ['owner_uid'], ['identifier' => 'other']));
        self::assertNotSame('', $duplicate);
        self::assertSame($before, $this->stateOf('kept'));
    }

    /**
     * Such an id creates a record, so it needs the right to create one.
     */
    #[Test]
    #[DataProvider('ids')]
    public function anIdOfANewRecordNeedsTheRightToCreate(string $id): void
    {
        $uid = $this->foreignSecret();
        $this->getConnectionPool()->getConnectionForTable('be_groups')->update('be_groups', ['custom_options' => ''], ['uid' => self::GROUP]);
        $this->setUpBackendUser(self::EDITOR);

        self::assertStringContainsString('secret.create', $this->save(self::SECRET, sprintf($id, $uid), ['identifier' => 'other', 'description' => 'New']));
        self::assertSame([], $this->rowsOf(self::SECRET, ['uid'], ['identifier' => 'other']));
    }

    /**
     * @param string $value '' for an untouched field, or a new value
     */
    #[Test]
    #[DataProvider('idsAndValues')]
    public function aNewRecordTakesNoSecretOfAnExistingOne(string $id, string $value): void
    {
        [$tcaUid, $tcaIdentifier]   = $this->recordWithSecret(self::TCA_TABLE);
        [$flexUid, $flexIdentifier] = $this->recordWithSecret(self::FLEX_TABLE);
        $before                     = [$this->stateOf($tcaIdentifier), $this->stateOf($flexIdentifier), $this->rowsOf(self::TCA_TABLE, ['*'], ['uid' => $tcaUid]), $this->rowsOf(self::FLEX_TABLE, ['*'], ['uid' => $flexUid])];
        $this->setUpBackendUser(self::EDITOR);

        $submitted = static fn (string $stored): array => ['value' => $value, '_vault_identifier' => $stored, '_vault_checksum' => 'checksum'];
        $errors    = $this->save(self::TCA_TABLE, sprintf($id, $tcaUid), ['title' => 'New', 'api_key' => $submitted($tcaIdentifier)])
            . $this->save(self::FLEX_TABLE, sprintf($id, $flexUid), ['title' => 'New', 'settings' => $this->flex($submitted($flexIdentifier))]);

        // An untouched TCA field is left out without a message.
        self::assertSame($value === '' ? 1 : 2, substr_count($errors, 'does not belong to this record'), $errors);
        self::assertSame([['api_key' => '']], $this->rowsOf(self::TCA_TABLE, ['api_key'], ['title' => 'New']));
        $new = $this->rowsOf(self::FLEX_TABLE, ['settings'], ['title' => 'New'])[0]['settings'] ?? null;
        self::assertIsString($new);
        self::assertStringNotContainsString($flexIdentifier, $new);
        self::assertSame($before, [$this->stateOf($tcaIdentifier), $this->stateOf($flexIdentifier), $this->rowsOf(self::TCA_TABLE, ['*'], ['uid' => $tcaUid]), $this->rowsOf(self::FLEX_TABLE, ['*'], ['uid' => $flexUid])]);
    }

    /**
     * A translation shares the secret of its parent. A new record is none,
     * whatever translation its id contains.
     */
    #[Test]
    #[DataProvider('ids')]
    public function aNewRecordTakesNoSecretOfTheParentOfATranslation(string $id): void
    {
        $parent     = $this->newUid(self::TRANSLATED_TABLE, ['title' => 'Foreign', 'api_token' => 'foreign value']);
        $identifier = $this->rowsOf(self::TRANSLATED_TABLE, ['api_token'], ['uid' => $parent])[0]['api_token'] ?? null;
        self::assertIsString($identifier);
        $connection = $this->getConnectionPool()->getConnectionForTable(self::TRANSLATED_TABLE);
        $connection->insert(self::TRANSLATED_TABLE, ['pid' => 0, 'title' => 'Foreign translation', 'sys_language_uid' => 1, 'l10n_parent' => $parent, 'api_token' => $identifier]);
        $translation = (int) $connection->lastInsertId();
        $before      = $this->stateOf($identifier);
        $this->setUpBackendUser(self::EDITOR);

        $errors = $this->save(self::TRANSLATED_TABLE, sprintf($id, $translation), ['title' => 'New', 'api_token' => 'own value']);

        self::assertSame('', $errors);
        $own = $this->rowsOf(self::TRANSLATED_TABLE, ['api_token'], ['title' => 'New'])[0]['api_token'] ?? null;
        self::assertIsString($own);
        self::assertNotSame($identifier, $own);
        $this->setUpBackendUser(1);
        self::assertSame('own value', $this->get(VaultServiceInterface::class)->retrieve($own));
        self::assertSame($before, $this->stateOf($identifier));
    }

    /**
     * Core cannot insert the record. Whatever the hooks undo then, it is
     * nothing that this run has not created.
     *
     * @param bool $mayWrite whether the user may change the existing secret
     */
    #[Test]
    #[DataProvider('failedInserts')]
    public function aFailedInsertTouchesNoExistingSecret(string $how, bool $mayWrite): void
    {
        $uid = $this->foreignSecret($mayWrite);
        $this->setUpBackendUser(self::EDITOR);
        $dataHandler = GeneralUtility::makeInstance(DataHandler::class);
        if ($how === 'after a run with the same id') {
            // Core still maps NEW1 to this record.
            $dataHandler->start([self::SECRET => ['NEW1' => ['pid' => 1, 'identifier' => 'first', 'secret_input' => 'first value']]], []);
            $dataHandler->process_datamap();
            self::assertSame('', $this->errorsOf($dataHandler));
        }

        $before = [$this->stateOf('kept'), $this->stateOf('first')];
        $dataHandler->start([self::SECRET => ['NEW1' => ['pid' => 1, 'identifier' => 'kept', 'secret_input' => 'another value'] + ($how === 'with the uid of the secret' ? ['uid' => $uid] : [])]], []);
        $dataHandler->process_datamap();

        self::assertNotSame('', $this->errorsOf($dataHandler));
        self::assertSame($before, [$this->stateOf('kept'), $this->stateOf('first')]);
        /** @phpstan-ignore property.internal */
        self::assertArrayNotHasKey('NEW1', $dataHandler->substNEWwithIDs, 'No record is reported');
    }

    /**
     * @return iterable<string, array{string, bool}>
     */
    public static function failedInserts(): iterable
    {
        foreach (['alone', 'after a run with the same id', 'with the uid of the secret'] as $how) {
            yield $how . ', a secret the user may change' => [$how, true];
            yield $how . ', a secret the user may not change' => [$how, false];
        }
    }

    /**
     * Core does not use the uid, but reports it on PostgreSQL (#704).
     *
     * @param bool $exists whether the uid belongs to a record already
     */
    #[Test]
    #[DataProvider('submittedUids')]
    public function aNewSecretWithASubmittedUidKeepsItsValue(int $user, bool $importing, bool $exists, bool $mayWrite): void
    {
        $uid    = $this->foreignSecret($mayWrite);
        $before = $this->stateOf('kept');
        $this->setUpBackendUser($user);

        $dataHandler = GeneralUtility::makeInstance(DataHandler::class);
        /** @phpstan-ignore property.internal */
        $dataHandler->isImporting = $importing;
        $dataHandler->start([self::SECRET => ['NEW1' => ['pid' => 1, 'uid' => $exists ? $uid : 500, 'identifier' => 'new', 'secret_input' => 'new value']]], []);
        $dataHandler->process_datamap();

        self::assertSame('', $this->errorsOf($dataHandler));
        self::assertSame($before, $this->stateOf('kept'));
        $this->setUpBackendUser(1);
        self::assertSame('new value', $this->get(VaultServiceInterface::class)->retrieve('new'));
        self::assertSame(['create' => 1], $this->stateOf('new')['audit']);
        /** @phpstan-ignore property.internal */
        self::assertSame([['uid' => $dataHandler->substNEWwithIDs['NEW1'] ?? null]], $this->rowsOf(self::SECRET, ['uid'], ['identifier' => 'new']));
    }

    /**
     * @return iterable<string, array{int, bool, bool, bool}>
     */
    public static function submittedUids(): iterable
    {
        foreach (['an editor' => self::EDITOR, 'an administrator' => 1] as $name => $user) {
            foreach (['' => false, ' who imports' => true] as $how => $importing) {
                yield $name . $how . ', a free uid' => [$user, $importing, false, true];
                yield $name . $how . ', the uid of a secret he may change' => [$user, $importing, true, true];
                yield $name . $how . ', the uid of a secret of somebody else' => [$user, $importing, true, false];
            }
        }
    }

    /**
     * An import of an administrator forces the uid.
     */
    #[Test]
    public function aForcedUidIsKept(): void
    {
        $dataHandler = GeneralUtility::makeInstance(DataHandler::class);
        /** @phpstan-ignore property.internal */
        $dataHandler->suggestedInsertUids = [self::SECRET . ':500' => true];
        $dataHandler->start([self::SECRET => ['NEW1' => ['pid' => 1, 'uid' => 500, 'identifier' => 'new', 'secret_input' => 'new value']]], []);
        $dataHandler->process_datamap();

        self::assertSame('', $this->errorsOf($dataHandler));
        self::assertSame([['uid' => 500]], $this->rowsOf(self::SECRET, ['uid'], ['identifier' => 'new']));
        self::assertSame('new value', $this->get(VaultServiceInterface::class)->retrieve('new'));
    }

    /**
     * The same for a record with a vault field.
     */
    #[Test]
    #[DataProvider('tablesWithSecrets')]
    public function aNewRecordWithTheUidOfAnotherOneLeavesThatOneAlone(string $table): void
    {
        [$uid, $identifier] = $this->recordWithSecret($table);
        $before             = [$this->stateOf($identifier), $this->rowsOf($table, ['*'], ['uid' => $uid])];
        // Without the right to create a secret, the hook empties the field.
        foreach (['tx_nrvault:secret.create', ''] as $permission) {
            $this->getConnectionPool()->getConnectionForTable('be_groups')->update('be_groups', ['custom_options' => $permission], ['uid' => self::GROUP]);
            $this->setUpBackendUser(self::EDITOR);

            $errors = $this->save($table, 'NEW1', ['uid' => $uid, 'title' => 'New' . $permission] + $this->secretValues($table, 'new value'));

            self::assertSame($permission === '', $errors !== '', $errors);
            $column = $table === self::FLEX_TABLE ? 'settings' : 'api_key';
            $stored = $this->rowsOf($table, [$column], ['title' => 'New' . $permission])[0][$column] ?? null;
            self::assertIsString($stored);
            self::assertStringNotContainsString($identifier, $stored);
            self::assertSame($before, [$this->stateOf($identifier), $this->rowsOf($table, ['*'], ['uid' => $uid])]);
        }
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function tablesWithSecrets(): iterable
    {
        yield 'TCA field' => [self::TCA_TABLE];
        yield 'FlexForm' => [self::FLEX_TABLE];
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function ids(): iterable
    {
        yield 'a decimal' => ['%d.0'];
        yield 'an exponent' => ['%de0'];
        yield 'a leading zero' => ['0%d'];
        yield 'a space before' => [' %d'];
        yield 'a space behind' => ['%d '];
        yield 'a sign' => ['+%d'];
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function idsAndValues(): iterable
    {
        foreach (self::ids() as $name => [$id]) {
            yield $name . ', untouched' => [$id, ''];
            yield $name . ', a new value' => [$id, 'another value'];
        }
    }

    /**
     * A secret of the administrator on the page.
     *
     * @param bool $mayWrite whether the group of the editor may change it
     */
    private function foreignSecret(bool $mayWrite = true): int
    {
        return $this->newUid(self::SECRET, ['identifier' => 'kept', 'owner_uid' => '1', 'secret_input' => 'the value'] + ($mayWrite ? ['write_groups' => (string) self::GROUP] : []));
    }

    /**
     * Row, value, rights and audit log of a secret.
     *
     * @return array<string, mixed>
     */
    private function stateOf(string $identifier): array
    {
        $rows  = $this->rowsOf(self::SECRET, ['*'], ['identifier' => $identifier]);
        $uid   = $rows[0]['uid'] ?? 0;
        $audit = [];
        foreach ($this->rowsOf('tx_nrvault_audit_log', ['action'], ['secret_identifier' => $identifier, 'success' => 1]) as $entry) {
            if (is_string($entry['action'])) {
                $audit[$entry['action']] = ($audit[$entry['action']] ?? 0) + 1;
            }
        }

        unset($audit['read']);

        return [
            'rows'   => $rows,
            'groups' => [$this->rowsOf('tx_nrvault_secret_begroups_mm', ['uid_foreign'], ['uid_local' => $uid]), $this->rowsOf('tx_nrvault_secret_writegroups_mm', ['uid_foreign'], ['uid_local' => $uid])],
            'audit'  => $audit,
        ];
    }

    /**
     * A record of the administrator with a secret.
     *
     * @return array{int, string} its uid and the identifier it stores
     */
    private function recordWithSecret(string $table): array
    {
        $uid    = $this->newUid($table, ['title' => 'Foreign'] + $this->secretValues($table, 'foreign value'));
        $column = $table === self::FLEX_TABLE ? 'settings' : 'api_key';
        $stored = $this->rowsOf($table, [$column], ['uid' => $uid])[0][$column] ?? null;
        self::assertIsString($stored);
        self::assertSame(1, preg_match('/[0-9a-f]{8}-[0-9a-f-]{27}/', $stored, $match));

        return [$uid, $match[0]];
    }

    /**
     * @return array<string, mixed>
     */
    private function secretValues(string $table, string $value): array
    {
        return $table === self::FLEX_TABLE ? ['settings' => $this->flex($value)] : ['api_key' => $value];
    }

    /**
     * @param array<string, mixed>|string $element
     *
     * @return array<string, mixed>
     */
    private function flex(array|string $element): array
    {
        return ['data' => ['sDEF' => ['lDEF' => ['apiKey' => ['vDEF' => $element]]]]];
    }

    /**
     * @param array<string, mixed> $values
     */
    private function newUid(string $table, array $values): int
    {
        $dataHandler = GeneralUtility::makeInstance(DataHandler::class);
        $dataHandler->start([$table => ['NEW1' => ['pid' => 0] + $values]], []);
        $dataHandler->process_datamap();
        self::assertSame('', $this->errorsOf($dataHandler));
        /** @phpstan-ignore property.internal */
        $uid = $dataHandler->substNEWwithIDs['NEW1'] ?? null;
        self::assertIsNumeric($uid);

        return (int) $uid;
    }

    /**
     * @param array<string, mixed> $values
     */
    private function save(string $table, string $id, array $values): string
    {
        $dataHandler = GeneralUtility::makeInstance(DataHandler::class);
        // TYPO3 13.4 asks for the language of a new record.
        $dataHandler->start([$table => [$id => ['pid' => 1] + ($table === self::SECRET ? [] : ['sys_language_uid' => 0]) + $values]], []);
        $dataHandler->process_datamap();

        return $this->errorsOf($dataHandler);
    }

    private function errorsOf(DataHandler $dataHandler): string
    {
        $lines = [];
        /** @phpstan-ignore property.internal */
        foreach ($dataHandler->errorLog as $line) {
            if (is_scalar($line)) {
                $lines[] = (string) $line;
            }
        }

        return implode("\n", $lines);
    }

    /**
     * @param list<string>         $columns
     * @param array<string, mixed> $criteria
     *
     * @return list<array<string, mixed>>
     */
    private function rowsOf(string $table, array $columns, array $criteria): array
    {
        $queryBuilder = $this->getConnectionPool()->getQueryBuilderForTable($table);
        $queryBuilder->getRestrictions()->removeAll();
        $queryBuilder->select(...$columns)->from($table);
        foreach ($criteria as $column => $value) {
            $queryBuilder->andWhere($queryBuilder->expr()->eq($column, $queryBuilder->createNamedParameter($value)));
        }

        return $queryBuilder->executeQuery()->fetchAllAssociative();
    }
}
