<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Functional\Hook;

use Netresearch\NrVault\Hook\SecretTcaHook;
use Netresearch\NrVault\Tests\Functional\AbstractVaultFunctionalTestCase;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use TYPO3\CMS\Core\DataHandling\DataHandler;
use TYPO3\CMS\Core\Utility\GeneralUtility;

/**
 * The record form stores the metadata as it was typed. Text that the vault
 * cannot read back as named entries is refused with the whole save.
 */
#[CoversClass(SecretTcaHook::class)]
final class SecretTcaHookMetadataValidationTest extends AbstractVaultFunctionalTestCase
{
    private const LINK = '{"source":"tca_field","table":"pages","field":"x","uid":7}';

    private const MESSAGE = 'The field "Custom Metadata" must hold a JSON object';

    protected ?string $backendUserFixture = __DIR__ . '/Fixtures/be_users_create_permission.csv';

    protected ?int $backendUserUid = null;

    protected bool $verifiesAuditChain = true;

    /**
     * @return iterable<string, array{mixed}>
     */
    public static function refusedProvider(): iterable
    {
        yield 'broken JSON' => ['{"source":"tca_field"'];
        yield 'plain text' => ['note'];
        yield 'number' => ['42'];
        yield 'text' => ['"note"'];
        yield 'null' => ['null'];
        yield 'list' => ['["note"]'];
        yield 'number that cannot be written back' => ['{"weight":1e999}'];
        yield 'nested too deep' => [str_repeat('{"a":', 512) . '1' . str_repeat('}', 512)];
        yield 'no text' => [['note' => 'x']];
    }

    #[Test]
    #[DataProvider('refusedProvider')]
    public function anEditWithSuchMetadataIsRefused(mixed $metadata): void
    {
        $uid = $this->existingRecord(self::LINK);

        $errors = $this->save($uid, ['description' => 'new', 'metadata' => $metadata]);

        self::assertStringContainsString(self::MESSAGE, $errors);
        self::assertSame(['old', self::LINK], $this->record($uid));
    }

    #[Test]
    #[DataProvider('refusedProvider')]
    public function aNewRecordWithSuchMetadataIsRefused(mixed $metadata): void
    {
        $this->setUpBackendUser(4);

        $errors = $this->save('NEW1', ['pid' => 1, 'identifier' => 'form_secret', 'metadata' => $metadata]);

        self::assertStringContainsString(self::MESSAGE, $errors);
        self::assertSame(0, $this->getConnectionPool()->getConnectionForTable('tx_nrvault_secret')->count('*', 'tx_nrvault_secret', []));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function acceptedProvider(): iterable
    {
        yield 'object' => ['{"note":"new"}'];
        yield 'object with line breaks' => ["{\n  \"note\": {\"a\": [1, 2.5]}\n}"];
        yield 'empty object' => ['{}'];
        yield 'empty list, as the vault writes it' => ['[]'];
        yield 'empty' => [''];
    }

    #[Test]
    #[DataProvider('acceptedProvider')]
    public function otherMetadataIsSavedAsTyped(string $metadata): void
    {
        $uid = $this->existingRecord(self::LINK);

        self::assertSame('', $this->save($uid, ['description' => 'new', 'metadata' => $metadata]));
        self::assertSame(['new', $metadata], $this->record($uid));
    }

    /**
     * The form submits every field, so text that the record already holds must
     * not block an edit of the others.
     */
    #[Test]
    public function metadataThatTheRecordAlreadyHoldsDoesNotBlockOtherFields(): void
    {
        $uid = $this->existingRecord("{\"source\":\n\"tca_field\"");

        self::assertSame('', $this->save($uid, ['description' => 'new', 'metadata' => "{\"source\":\r\n\"tca_field\""]));
        self::assertSame('new', $this->record($uid)[0]);
    }

    /**
     * Without secret.manage_policy the field is dropped, whatever it holds, and
     * the rest of the edit is saved.
     */
    #[Test]
    public function metadataThatTheUserMayNotChangeDoesNotBlockOtherFields(): void
    {
        $uid = $this->existingRecord(self::LINK);
        $this->getConnectionPool()->getConnectionForTable('tx_nrvault_secret')
            ->update('tx_nrvault_secret', ['pid' => 1, 'owner_uid' => 4], ['uid' => $uid]);
        $this->setUpBackendUser(4);

        self::assertStringNotContainsString(self::MESSAGE, $this->save($uid, ['description' => 'new', 'metadata' => 'note']));
        self::assertSame(['new', self::LINK], $this->record($uid));
    }

    private function existingRecord(string $metadata): int
    {
        $this->setUpBackendUser(1);
        $connection = $this->getConnectionPool()->getConnectionForTable('tx_nrvault_secret');
        $connection->insert('tx_nrvault_secret', ['pid' => 0, 'identifier' => 'form_secret', 'description' => 'old', 'metadata' => $metadata]);

        return (int) $connection->lastInsertId();
    }

    /**
     * @param array<string, mixed> $fields
     */
    private function save(int|string $id, array $fields): string
    {
        $dataHandler = GeneralUtility::makeInstance(DataHandler::class);
        $dataHandler->start(['tx_nrvault_secret' => [$id => $fields]], []);
        $dataHandler->process_datamap();

        /** @phpstan-ignore property.internal */
        $errorLog = $dataHandler->errorLog;

        return implode("\n", array_filter($errorLog, is_string(...)));
    }

    /**
     * @return array{mixed, mixed} Description and metadata
     */
    private function record(int $uid): array
    {
        $row = $this->getConnectionPool()->getConnectionForTable('tx_nrvault_secret')
            ->select(['description', 'metadata'], 'tx_nrvault_secret', ['uid' => $uid])->fetchAssociative();
        self::assertIsArray($row);

        return [$row['description'], $row['metadata']];
    }
}
