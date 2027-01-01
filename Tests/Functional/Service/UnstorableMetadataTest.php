<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Functional\Service;

use Netresearch\NrVault\Adapter\VaultAdapterInterface;
use Netresearch\NrVault\Command\VaultStoreCommand;
use Netresearch\NrVault\Exception\ValidationException;
use Netresearch\NrVault\Service\VaultService;
use Netresearch\NrVault\Service\VaultServiceInterface;
use Netresearch\NrVault\Tests\Functional\AbstractVaultFunctionalTestCase;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use Symfony\Component\Console\Tester\CommandTester;

/**
 * Metadata that a later read would not return is refused, and the secret keeps
 * its value, its metadata and with it the link to its record.
 */
#[CoversClass(VaultService::class)]
final class UnstorableMetadataTest extends AbstractVaultFunctionalTestCase
{
    private const LINK = ['source' => 'tca_field', 'table' => 'pages', 'field' => 'x', 'uid' => 7];

    protected ?string $backendUserFixture = __DIR__ . '/Fixtures/be_users.csv';

    /** @var array<string, mixed> */
    protected array $extensionConfiguration = ['auditHmacEpoch' => 1];

    protected bool $verifiesAuditChain = true;

    /**
     * @return iterable<string, array{array<string, mixed>, non-empty-string}>
     */
    public static function unstorableProvider(): iterable
    {
        yield 'infinite number' => [['note' => 'x', 'weight' => INF], 'the entry "weight" cannot be stored as JSON'];
        yield 'not a number' => [['weight' => NAN], 'the entry "weight" cannot be stored as JSON'];
        yield 'text that is not UTF-8' => [['weight' => "caf\xe9"], 'the entry "weight" cannot be stored as JSON'];
        yield 'name that is not UTF-8' => [["caf\xe9" => 'x'], 'the name of an entry is not valid UTF-8'];
        yield 'nested deeper than PHP writes' => [['weight' => self::nested(600)], 'the entry "weight" cannot be stored as JSON'];
        yield 'nested deeper than PHP reads' => [['weight' => self::nested(511)], 'the entry "weight" cannot be stored as JSON'];
    }

    /**
     * @param array<string, mixed> $metadata
     * @param non-empty-string     $reason
     */
    #[Test]
    #[DataProvider('unstorableProvider')]
    public function aStoreIsRefusedAndTheSecretStaysAsItWas(array $metadata, string $reason): void
    {
        $service = $this->get(VaultServiceInterface::class);
        $service->store('linked_secret', 'first', ['metadata' => self::LINK]);
        $before = $this->state();

        foreach (['metadata', 'mergeMetadata'] as $option) {
            try {
                $service->store('linked_secret', 'second', [$option => $metadata]);
                $message = 'not refused';
            } catch (ValidationException $refused) {
                $message = $refused->getMessage();
            }

            self::assertSame('Invalid option "' . $option . '": ' . $reason, $message);
            self::assertSame($before, $this->state(), $option);
        }
    }

    /**
     * @param array<string, mixed> $metadata
     * @param non-empty-string     $reason
     */
    #[Test]
    #[DataProvider('unstorableProvider')]
    public function aCreateIsRefusedAndLeavesNoSecret(array $metadata, string $reason): void
    {
        try {
            $this->get(VaultServiceInterface::class)->create('linked_secret', 'first', ['metadata' => $metadata]);
            $message = 'not refused';
        } catch (ValidationException $refused) {
            $message = $refused->getMessage();
        }

        self::assertStringEndsWith($reason, $message);
        self::assertSame([[], 0], $this->state());
    }

    /**
     * @param array<string, mixed> $metadata
     * @param non-empty-string     $reason
     */
    #[Test]
    #[DataProvider('unstorableProvider')]
    public function aMetadataUpdateIsRefused(array $metadata, string $reason): void
    {
        $this->get(VaultServiceInterface::class)->store('linked_secret', 'first', ['metadata' => self::LINK]);
        $before = $this->state();

        try {
            $this->get(VaultAdapterInterface::class)->updateMetadata('linked_secret', $metadata);
            $message = 'not refused';
        } catch (ValidationException $refused) {
            $message = $refused->getMessage();
        }

        self::assertStringEndsWith($reason, $message);
        self::assertSame($before, $this->state());
    }

    /**
     * A write that does not change the metadata leaves the stored text as it
     * is, also a text that PHP reads and cannot write back.
     */
    #[Test]
    #[DataProvider('storedTextProvider')]
    public function aNewValueLeavesTheStoredMetadataAsItIs(string $stored): void
    {
        $service = $this->get(VaultServiceInterface::class);
        $service->store('linked_secret', 'first', ['metadata' => self::LINK]);
        $this->getConnectionPool()->getConnectionForTable('tx_nrvault_secret')
            ->update('tx_nrvault_secret', ['metadata' => $stored], ['identifier' => 'linked_secret']);

        $service->rotate('linked_secret', 'second');
        self::assertSame('second', $service->retrieve('linked_secret'));
        self::assertSame($stored, $this->state()[0][0]['metadata']);

        $service->store('linked_secret', 'third', ['description' => 'new']);
        self::assertSame('third', $service->retrieve('linked_secret'));
        self::assertSame($stored, $this->state()[0][0]['metadata']);
    }

    #[Test]
    public function aStoredEntryThatCannotBeWrittenBackCanBeReplaced(): void
    {
        $service = $this->get(VaultServiceInterface::class);
        $service->store('linked_secret', 'first', ['metadata' => self::LINK]);
        $this->getConnectionPool()->getConnectionForTable('tx_nrvault_secret')
            ->update('tx_nrvault_secret', ['metadata' => '{"source":"tca_field","weight":1e999}'], ['identifier' => 'linked_secret']);

        $service->store('linked_secret', 'second', ['mergeMetadata' => ['weight' => 5]]);
        self::assertSame('{"source":"tca_field","weight":5}', $this->state()[0][0]['metadata']);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function storedTextProvider(): iterable
    {
        yield 'infinite number' => ['{"source":"tca_field","weight":1e999}'];
        yield 'broken JSON' => ['{"source":"tca_field"'];
        yield 'no object' => ['42'];
        yield 'number with a fraction of zero' => ['{"weight": 1.0}'];
    }

    #[Test]
    public function theCommandReportsTheEntryAndNotItsValue(): void
    {
        $this->get(VaultServiceInterface::class)->store('linked_secret', 'first', ['metadata' => self::LINK]);
        $before = $this->state();
        $tester = new CommandTester($this->get(VaultStoreCommand::class));

        $exitCode = $tester->execute(['identifier' => 'linked_secret', '--value' => 'second', '--metadata' => ["note=caf\xe9"]]);

        $display = (string) preg_replace('/\s+/', ' ', $tester->getDisplay());
        self::assertSame(1, $exitCode);
        self::assertStringContainsString('the entry "note" cannot be stored as JSON', $display);
        self::assertStringNotContainsString('caf', $display);
        self::assertSame($before, $this->state());
    }

    #[Test]
    public function theDeepestMetadataThatCanBeReadIsStored(): void
    {
        $metadata = ['weight' => self::nested(510)] + self::LINK;
        $service  = $this->get(VaultServiceInterface::class);

        $service->store('linked_secret', 'first', ['metadata' => $metadata]);

        self::assertSame($metadata, $this->get(VaultAdapterInterface::class)->retrieve('linked_secret')?->getMetadata());
    }

    /**
     * @return array<string, mixed>
     */
    private static function nested(int $levels): array
    {
        $value = ['leaf' => 1];
        for ($level = 1; $level < $levels; ++$level) {
            $value = ['next' => $value];
        }

        return $value;
    }

    /**
     * @return array{list<array<string, mixed>>, int} The secrets and the number of audit entries
     */
    private function state(): array
    {
        $pool    = $this->getConnectionPool();
        $secrets = $pool->getConnectionForTable('tx_nrvault_secret')
            ->select(['identifier', 'metadata', 'encrypted_value', 'revision'], 'tx_nrvault_secret')->fetchAllAssociative();

        return [$secrets, $pool->getConnectionForTable('tx_nrvault_audit_log')->count('*', 'tx_nrvault_audit_log', [])];
    }
}
