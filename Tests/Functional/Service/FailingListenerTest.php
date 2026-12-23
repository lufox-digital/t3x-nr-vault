<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Functional\Service;

use Netresearch\NrVault\Audit\AuditLogServiceInterface;
use Netresearch\NrVault\Command\VaultCleanupOrphansCommand;
use Netresearch\NrVault\Command\VaultDeleteCommand;
use Netresearch\NrVault\Command\VaultMigrateFieldCommand;
use Netresearch\NrVault\Command\VaultRotateCommand;
use Netresearch\NrVault\Command\VaultSeedDemoCommand;
use Netresearch\NrVault\Command\VaultStoreCommand;
use Netresearch\NrVault\Controller\AjaxController;
use Netresearch\NrVault\Controller\SecretsController;
use Netresearch\NrVault\Domain\Dto\SecretRecordLink;
use Netresearch\NrVault\Event\SecretCreatedEvent;
use Netresearch\NrVault\Event\SecretDeletedEvent;
use Netresearch\NrVault\Event\SecretRotatedEvent;
use Netresearch\NrVault\Exception\VaultException;
use Netresearch\NrVault\Service\VaultService;
use Netresearch\NrVault\Service\VaultServiceInterface;
use Netresearch\NrVault\Task\OrphanCleanupTask;
use Netresearch\NrVault\Tests\Functional\AbstractVaultFunctionalTestCase;
use Netresearch\NrVault\Tests\Functional\Fixtures\EventListenerTrait;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Tester\CommandTester;
use TYPO3\CMS\Core\Http\ServerRequest;
use TYPO3\CMS\Core\Localization\LanguageServiceFactory;
use TYPO3\CMS\Core\Messaging\FlashMessageService;
use TYPO3\CMS\Core\Type\ContextualFeedbackSeverity;

/**
 * A listener that throws after the vault saved a change: commands, controllers
 * and tasks report the change as done and go on. The listener throws a
 * VaultException, the type these callers treat as a failed change.
 */
#[CoversClass(AjaxController::class)]
#[CoversClass(OrphanCleanupTask::class)]
#[CoversClass(SecretsController::class)]
#[CoversClass(VaultCleanupOrphansCommand::class)]
#[CoversClass(VaultDeleteCommand::class)]
#[CoversClass(VaultMigrateFieldCommand::class)]
#[CoversClass(VaultRotateCommand::class)]
#[CoversClass(VaultSeedDemoCommand::class)]
#[CoversClass(VaultService::class)]
#[CoversClass(VaultStoreCommand::class)]
final class FailingListenerTest extends AbstractVaultFunctionalTestCase
{
    use EventListenerTrait;

    private const RECORD_TABLE = 'tx_nrvaulttest_record';

    private const LISTENER_MESSAGE = 'Internal detail of a listener';

    /** @var list<string> */
    protected array $testExtensionsToLoad = [
        'netresearch/nr-vault',
        __DIR__ . '/../Fixtures/Extensions/nr_vault_test',
    ];

    /** @var list<string> */
    protected array $coreExtensionsToLoad = ['backend', 'scheduler'];

    protected ?string $backendUserFixture = __DIR__ . '/../Hook/Fixtures/be_users.csv';

    private VaultServiceInterface $vaultService;

    protected function setUp(): void
    {
        parent::setUp();

        $this->vaultService = $this->get(VaultServiceInterface::class);
        $GLOBALS['LANG']    = $this->get(LanguageServiceFactory::class)->createFromUserPreferences(null);
    }

    protected function tearDown(): void
    {
        try {
            self::assertTrue($this->get(AuditLogServiceInterface::class)->verifyHashChain()->isValid(), 'The audit chain must verify after the scenario');
        } finally {
            parent::tearDown();
        }
    }

    /**
     * An aborted run would leave plaintext in the rows it did not reach, and
     * in the row whose secret was created already.
     */
    #[Test]
    public function theFieldMigrationReachesEveryRow(): void
    {
        $connection = $this->getConnectionPool()->getConnectionForTable(self::RECORD_TABLE);
        foreach (['first-plaintext', 'second-plaintext'] as $value) {
            $connection->insert(self::RECORD_TABLE, ['pid' => 0, 'title' => 'Record', 'api_key' => $value]);
        }

        $this->failOn(SecretCreatedEvent::class);

        $display = $this->succeed(VaultMigrateFieldCommand::class, ['table' => self::RECORD_TABLE, 'field' => 'api_key'], ['yes']);

        $values = [];
        foreach ($connection->select(['api_key'], self::RECORD_TABLE, [], [], ['uid' => 'ASC'])->fetchFirstColumn() as $identifier) {
            self::assertIsString($identifier);
            $values[] = $this->vaultService->retrieve($identifier);
        }

        self::assertSame(['first-plaintext', 'second-plaintext'], $values, 'Every field names the secret that holds its value');
        self::assertStringContainsString('For 2 of them a listener failed', $display);
    }

    #[Test]
    public function theOrphanCleanupDeletesEveryOrphan(): void
    {
        $identifiers = [$this->orphan(), $this->orphan()];
        $this->failOn(SecretDeletedEvent::class);

        $display = $this->succeed(VaultCleanupOrphansCommand::class, ['--force' => true]);

        foreach ($identifiers as $identifier) {
            self::assertFalse($this->vaultService->exists($identifier));
        }

        self::assertStringContainsString('Successfully deleted 2', $display);
        self::assertStringContainsString('For 2 of them a listener failed', $display);
    }

    #[Test]
    public function theOrphanCleanupTaskSucceeds(): void
    {
        $identifier = $this->orphan();
        $this->failOn(SecretDeletedEvent::class);
        $task = new OrphanCleanupTask($this->getConnectionPool(), $this->vaultService);
        $task->setTaskParameters(['nr_vault_retention_days' => 0]);

        self::assertTrue($task->execute());
        self::assertFalse($this->vaultService->exists($identifier));
    }

    #[Test]
    public function storeRotateAndDeleteCommandsReportTheChangeAsDone(): void
    {
        $this->failOn(SecretCreatedEvent::class);
        $this->failOn(SecretRotatedEvent::class);
        $this->failOn(SecretDeletedEvent::class);

        $stored = $this->succeed(VaultStoreCommand::class, ['identifier' => 'listener_secret', '--value' => 'first-value']);
        self::assertSame('first-value', $this->vaultService->retrieve('listener_secret'));
        $rotated = $this->succeed(VaultRotateCommand::class, ['identifier' => 'listener_secret', '--value' => 'second-value']);
        self::assertSame('second-value', $this->vaultService->retrieve('listener_secret'));
        $deleted = $this->succeed(VaultDeleteCommand::class, ['identifier' => 'listener_secret', '--force' => true]);
        self::assertFalse($this->vaultService->exists('listener_secret'));

        foreach ([$stored, $rotated, $deleted] as $display) {
            self::assertStringContainsString('was saved, but a listener', $display);
            self::assertStringNotContainsString(self::LISTENER_MESSAGE, $display);
        }
    }

    #[Test]
    public function theDemoDataIsSeededCompletely(): void
    {
        $this->failOn(SecretCreatedEvent::class);
        $this->failOn(SecretDeletedEvent::class);

        $this->succeed(VaultSeedDemoCommand::class, []);
        $count = count($this->vaultService->list());
        $this->succeed(VaultSeedDemoCommand::class, ['--force' => true]);

        self::assertGreaterThan(1, $count);
        self::assertCount($count, $this->vaultService->list());
    }

    #[Test]
    public function theModuleReportsARotationAsDone(): void
    {
        $this->vaultService->store('listener_secret', 'first-value');
        $this->failOn(SecretRotatedEvent::class);
        /** @phpstan-ignore new.internalClass, method.internalClass */
        $request = new ServerRequest('https://example.com/ajax/vault/rotate', 'POST');
        /** @phpstan-ignore method.internalClass */
        $request = $request->withParsedBody(['identifier' => 'listener_secret', 'secret' => 'second-value']);

        $response = $this->get(AjaxController::class)->rotateAction($request);

        self::assertSame(200, $response->getStatusCode(), (string) $response->getBody());
        self::assertSame('second-value', $this->vaultService->retrieve('listener_secret'));
    }

    #[Test]
    public function theModuleReportsADeleteAsDoneWithAWarning(): void
    {
        $this->vaultService->store('listener_secret', 'first-value');
        $this->failOn(SecretDeletedEvent::class);
        /** @phpstan-ignore new.internalClass, method.internalClass */
        $request = new ServerRequest('https://example.com/module/admin/vault/secrets/delete', 'POST');
        /** @phpstan-ignore method.internalClass */
        $request = $request->withParsedBody(['identifier' => 'listener_secret']);

        $this->get(SecretsController::class)->deleteAction($request);

        self::assertFalse($this->vaultService->exists('listener_secret'));
        $severities = [];
        foreach ($this->get(FlashMessageService::class)->getMessageQueueByIdentifier()->getAllMessagesAndFlush() as $message) {
            /** @phpstan-ignore method.internal */
            $severities[] = $message->getSeverity();
            self::assertStringNotContainsString(self::LISTENER_MESSAGE, $message->getMessage());
        }

        self::assertSame([ContextualFeedbackSeverity::WARNING, ContextualFeedbackSeverity::OK], $severities);
    }

    /**
     * @param class-string $event
     */
    private function failOn(string $event): void
    {
        $this->listen($event, static function (): never {
            throw new VaultException(self::LISTENER_MESSAGE, 1798052491);
        });
    }

    private function orphan(): string
    {
        $identifier = $this->generateUuidV7();
        $this->vaultService->store($identifier, 'orphan-value', ['metadata' => SecretRecordLink::forField(SecretRecordLink::SOURCE_TCA_FIELD, 'be_users', 'username', 99999)]);
        $this->getConnectionPool()->getConnectionForTable('tx_nrvault_secret')->update('tx_nrvault_secret', ['crdate' => time() - 86400], ['identifier' => $identifier]);

        return $identifier;
    }

    /**
     * @param class-string<Command> $command
     * @param array<string, mixed>  $input
     * @param list<string>          $answers
     *
     * @return string the output on one line
     */
    private function succeed(string $command, array $input, array $answers = []): string
    {
        $tester = new CommandTester($this->get($command));
        $tester->setInputs($answers);
        $exitCode = $tester->execute($input);
        self::assertSame(Command::SUCCESS, $exitCode, $tester->getDisplay());

        return (string) preg_replace('/[\s!]+/', ' ', $tester->getDisplay());
    }
}
