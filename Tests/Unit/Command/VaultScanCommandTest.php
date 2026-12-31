<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Unit\Command;

use Netresearch\NrVault\Command\VaultScanCommand;
use Netresearch\NrVault\Service\Detection\ConfigSecretFinding;
use Netresearch\NrVault\Service\Detection\DatabaseSecretFinding;
use Netresearch\NrVault\Service\Detection\Severity;
use Netresearch\NrVault\Service\SecretDetectionServiceInterface;
use Netresearch\NrVault\Service\UncheckedColumnsInterface;
use Netresearch\NrVault\Tests\Unit\TestCase;
use PHPUnit\Framework\Attributes\AllowMockObjectsWithoutExpectations;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\MockObject\MockObject;
use Symfony\Component\Console\Application;
use Symfony\Component\Console\Tester\CommandTester;

#[CoversClass(VaultScanCommand::class)]
#[AllowMockObjectsWithoutExpectations]
final class VaultScanCommandTest extends TestCase
{
    private SecretDetectionServiceInterface&MockObject $detectionService;

    private CommandTester $commandTester;

    protected function setUp(): void
    {
        parent::setUp();

        $this->detectionService = $this->createMock(SecretDetectionServiceInterface::class);

        $command = new VaultScanCommand($this->detectionService);

        $application = new Application();
        $application->addCommand($command);

        $this->commandTester = new CommandTester($command);
    }

    #[Test]
    public function hasCorrectName(): void
    {
        $command = new VaultScanCommand($this->detectionService);

        self::assertSame('vault:scan', $command->getName());
    }

    #[Test]
    public function showsSuccessWhenNoSecretsFound(): void
    {
        $this->detectionService
            ->expects($this->once())
            ->method('scan')
            ->with([]);

        $this->detectionService
            ->method('getDetectedSecretsBySeverity')
            ->willReturn([]);

        $exitCode = $this->commandTester->execute([]);

        self::assertSame(0, $exitCode);
        self::assertStringContainsString('No potential plaintext secrets detected', $this->commandTester->getDisplay());
    }

    /**
     * A scan with a gap does not look clean: one sentence names what was not
     * checked, whether or not the scan found something.
     *
     * @param array<string, array<string, DatabaseSecretFinding>> $findings
     */
    #[Test]
    #[DataProvider('incompleteScanProvider')]
    public function namesWhatTheScanCouldNotCheck(array $findings, string $format): void
    {
        $service = self::createStubForIntersectionOfInterfaces([SecretDetectionServiceInterface::class, UncheckedColumnsInterface::class]);
        $service->method('getDetectedSecretsBySeverity')->willReturn($findings);
        $service->method('getUncheckedColumns')->willReturn(['tx_a', 'tx_b.api_key']);

        $tester   = new CommandTester(new VaultScanCommand($service));
        $exitCode = $tester->execute(['--format' => $format]);

        self::assertSame(0, $exitCode);
        $display = (string) preg_replace('/\s+/', ' ', $tester->getDisplay());
        self::assertStringContainsString('Not checked, because reading them failed: tx_a, tx_b.api_key.', $display);
        self::assertStringNotContainsString('[OK]', $display);
    }

    /**
     * @return iterable<string, array{array<string, array<string, DatabaseSecretFinding>>, string}>
     */
    public static function incompleteScanProvider(): iterable
    {
        $finding = new DatabaseSecretFinding('tx_c', 'token', 1, 1, Severity::High);

        yield 'nothing found' => [[], 'table'];
        yield 'nothing found, summary' => [[], 'summary'];
        yield 'something found' => [['high' => [$finding->getKey() => $finding]], 'table'];
        yield 'something found, JSON' => [['high' => [$finding->getKey() => $finding]], 'json'];
    }

    #[Test]
    public function scansWithExcludedTables(): void
    {
        $this->detectionService
            ->expects($this->once())
            ->method('scan')
            ->with(['tx_cache', 'tx_temp']);

        $this->detectionService
            ->method('getDetectedSecretsBySeverity')
            ->willReturn([]);

        $this->commandTester->execute([
            '--exclude' => 'tx_cache, tx_temp',
        ]);
    }

    #[Test]
    public function outputsTableFormat(): void
    {
        $finding = new DatabaseSecretFinding(
            table: 'be_users',
            column: 'api_key',
            recordCount: 10,
            plaintextCount: 5,
            severity: Severity::High,
            patterns: ['API Key'],
        );

        $this->detectionService
            ->method('scan');

        $this->detectionService
            ->method('getDetectedSecretsBySeverity')
            ->willReturn([
                'high' => [$finding->getKey() => $finding],
            ]);

        $exitCode = $this->commandTester->execute([]);

        self::assertSame(0, $exitCode);
        $display = $this->commandTester->getDisplay();
        self::assertStringContainsString('HIGH', $display);
        self::assertStringContainsString('be_users', $display);
    }

    #[Test]
    public function outputsJsonFormat(): void
    {
        $finding = new ConfigSecretFinding(
            path: 'MAIL/smtp_password',
            severity: Severity::Critical,
            isLocalConfiguration: true,
        );

        $this->detectionService
            ->method('scan');

        $this->detectionService
            ->method('getDetectedSecretsBySeverity')
            ->willReturn([
                'critical' => [$finding->getKey() => $finding],
            ]);

        $exitCode = $this->commandTester->execute([
            '--format' => 'json',
        ]);

        self::assertSame(0, $exitCode);
        $display = $this->commandTester->getDisplay();

        // Extract JSON from output (output includes title text before JSON)
        self::assertMatchesRegularExpression('/\{[^}]+\}/', $display);
        preg_match('/(\{.*\})/s', $display, $matches);
        self::assertArrayHasKey(1, $matches);

        $decoded = json_decode($matches[1], true);
        self::assertIsArray($decoded);
        self::assertArrayHasKey('critical', $decoded);
        self::assertIsArray($decoded['critical']);
        self::assertNotSame([], $decoded['critical']);

        // The key is "config:MAIL/smtp_password", check any entry has the path
        $finding = reset($decoded['critical']);
        self::assertSame('MAIL/smtp_password', $finding['path']);
    }

    /**
     * The standard output holds one JSON document and nothing else.
     *
     * @param array<string, array<string, DatabaseSecretFinding>> $findings
     * @param list<string>                                        $unchecked
     * @param array<string, mixed>                                $expected
     */
    #[Test]
    #[DataProvider('jsonDocumentProvider')]
    public function printsOneJsonDocument(array $findings, array $unchecked, array $expected, string $errorOutput): void
    {
        $service = self::createStubForIntersectionOfInterfaces([SecretDetectionServiceInterface::class, UncheckedColumnsInterface::class]);
        $service->method('getDetectedSecretsBySeverity')->willReturn($findings);
        $service->method('getUncheckedColumns')->willReturn($unchecked);

        $tester   = new CommandTester(new VaultScanCommand($service));
        $exitCode = $tester->execute(['--format' => 'json', '--severity' => 'high'], ['capture_stderr_separately' => true]);

        self::assertSame(0, $exitCode);
        self::assertSame($expected, json_decode($tester->getDisplay(), true, 512, JSON_THROW_ON_ERROR));
        self::assertSame($errorOutput, trim((string) preg_replace('/\s+/', ' ', $tester->getErrorOutput())));
    }

    /**
     * @return iterable<string, array{array<string, array<string, DatabaseSecretFinding>>, list<string>, array<string, mixed>, string}>
     */
    public static function jsonDocumentProvider(): iterable
    {
        $finding = new DatabaseSecretFinding('tx_c', 'token', 2, 1, Severity::High);
        $nothing = ['critical' => [], 'high' => [], 'medium' => [], 'low' => []];
        $found   = ['high' => [$finding->getKey() => $finding]] + $nothing;
        $high    = [$finding->getKey() => ['source' => 'database', 'table' => 'tx_c', 'column' => 'token', 'count' => 2, 'plaintextCount' => 1, 'severity' => 'high', 'patterns' => []]];
        $warning = '[WARNING] Not checked, because reading them failed: tx_a, tx_b.api_key. The log names the reason.';

        yield 'found' => [$found, [], ['high' => $high, 'critical' => [], 'unchecked' => []], ''];
        yield 'nothing found' => [$nothing, [], ['critical' => [], 'high' => [], 'unchecked' => []], ''];
        yield 'found, incomplete' => [$found, ['tx_a', 'tx_b.api_key'], ['high' => $high, 'critical' => [], 'unchecked' => ['tx_a', 'tx_b.api_key']], $warning];
        yield 'nothing found, incomplete' => [$nothing, ['tx_a', 'tx_b.api_key'], ['critical' => [], 'high' => [], 'unchecked' => ['tx_a', 'tx_b.api_key']], $warning];
    }

    #[Test]
    public function printsARefusedOptionPairAsJson(): void
    {
        $exitCode = $this->commandTester->execute(['--format' => 'json', '--database-only' => true, '--config-only' => true], ['capture_stderr_separately' => true]);

        self::assertSame(1, $exitCode);
        self::assertSame(['error' => 'Cannot use both --database-only and --config-only'], json_decode($this->commandTester->getDisplay(), true, 512, JSON_THROW_ON_ERROR));
        self::assertSame('', $this->commandTester->getErrorOutput());
    }

    #[Test]
    public function outputsSummaryFormat(): void
    {
        $finding = new DatabaseSecretFinding(
            table: 'tx_myext',
            column: 'secret',
            recordCount: 1,
            plaintextCount: 1,
            severity: Severity::Medium,
        );

        $this->detectionService
            ->method('scan');

        $this->detectionService
            ->method('getDetectedSecretsBySeverity')
            ->willReturn([
                'medium' => [$finding->getKey() => $finding],
            ]);

        $exitCode = $this->commandTester->execute([
            '--format' => 'summary',
        ]);

        self::assertSame(0, $exitCode);
        $display = $this->commandTester->getDisplay();
        self::assertStringContainsString('Summary', $display);
        self::assertStringContainsString('Medium', $display);
    }

    #[Test]
    public function filtersBySeverity(): void
    {
        $lowFinding = new DatabaseSecretFinding(
            table: 'tx_low',
            column: 'field',
            recordCount: 1,
            plaintextCount: 1,
            severity: Severity::Low,
        );

        $highFinding = new DatabaseSecretFinding(
            table: 'tx_high',
            column: 'password',
            recordCount: 1,
            plaintextCount: 1,
            severity: Severity::High,
        );

        $this->detectionService
            ->method('scan');

        $this->detectionService
            ->method('getDetectedSecretsBySeverity')
            ->willReturn([
                'high' => [$highFinding->getKey() => $highFinding],
                'low'  => [$lowFinding->getKey() => $lowFinding],
            ]);

        $exitCode = $this->commandTester->execute([
            '--severity' => 'high',
        ]);

        self::assertSame(0, $exitCode);
        $display = $this->commandTester->getDisplay();
        self::assertStringContainsString('tx_high', $display);
        self::assertStringNotContainsString('tx_low', $display);
    }

    #[Test]
    public function scansDatabaseOnly(): void
    {
        $this->detectionService
            ->expects($this->once())
            ->method('scanDatabaseTables')
            ->with([]);

        $this->detectionService
            ->expects($this->never())
            ->method('scanExtensionConfiguration');

        $this->detectionService
            ->method('getDetectedSecretsBySeverity')
            ->willReturn([]);

        $this->commandTester->execute([
            '--database-only' => true,
        ]);
    }

    #[Test]
    public function scansConfigOnly(): void
    {
        $this->detectionService
            ->expects($this->never())
            ->method('scanDatabaseTables');

        $this->detectionService
            ->expects($this->once())
            ->method('scanExtensionConfiguration');

        $this->detectionService
            ->expects($this->once())
            ->method('scanLocalConfiguration');

        $this->detectionService
            ->method('getDetectedSecretsBySeverity')
            ->willReturn([]);

        $this->commandTester->execute([
            '--config-only' => true,
        ]);
    }

    #[Test]
    public function failsWithBothDatabaseAndConfigOnlyOptions(): void
    {
        $exitCode = $this->commandTester->execute([
            '--database-only' => true,
            '--config-only'   => true,
        ]);

        self::assertSame(1, $exitCode);
        self::assertStringContainsString('Cannot use both', $this->commandTester->getDisplay());
    }

    #[Test]
    public function displaysWarningWhenSecretsFound(): void
    {
        $finding = new DatabaseSecretFinding(
            table: 'tx_myext',
            column: 'api_key',
            recordCount: 5,
            plaintextCount: 3,
            severity: Severity::High,
        );

        $this->detectionService
            ->method('scan');

        $this->detectionService
            ->method('getDetectedSecretsBySeverity')
            ->willReturn([
                'high' => [$finding->getKey() => $finding],
            ]);

        $exitCode = $this->commandTester->execute([]);

        self::assertSame(0, $exitCode);
        $display = $this->commandTester->getDisplay();
        self::assertStringContainsString('Found 1 potential plaintext secret', $display);
        self::assertStringContainsString('vault:migrate-field', $display);
    }
}
