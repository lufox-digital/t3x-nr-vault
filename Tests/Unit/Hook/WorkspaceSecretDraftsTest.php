<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Unit\Hook;

use Netresearch\NrVault\Audit\AuditLogServiceInterface;
use Netresearch\NrVault\Audit\VaultMutationTransaction;
use Netresearch\NrVault\Domain\Model\Secret;
use Netresearch\NrVault\Domain\Repository\SecretRepositoryInterface;
use Netresearch\NrVault\Exception\AuditWriteException;
use Netresearch\NrVault\Hook\WorkspaceSecretDrafts;
use Netresearch\NrVault\Security\AccessControlServiceInterface;
use Netresearch\NrVault\Security\WorkspacePublishScope;
use Netresearch\NrVault\Service\VaultServiceInterface;
use Netresearch\NrVault\Tests\Unit\TestCase;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use TYPO3\CMS\Core\Database\ConnectionPool;

/**
 * An installation that replaces the repository or the audit service has no
 * shared transaction, so an access copy that cannot be audited is taken back.
 */
#[CoversClass(WorkspaceSecretDrafts::class)]
final class WorkspaceSecretDraftsTest extends TestCase
{
    #[Test]
    public function withoutASharedTransactionAnUnauditedAccessCopyIsTakenBack(): void
    {
        $owners     = [];
        $repository = self::createStub(SecretRepositoryInterface::class);
        $repository->method('findByIdentifierIncludingDisabled')->willReturnCallback(
            static fn (string $identifier): Secret => new Secret(identifier: $identifier, ownerUid: $identifier === 'live' ? 5 : 1),
        );
        $repository->method('save')->willReturnCallback(static function (Secret $secret) use (&$owners): Secret {
            $owners[] = $secret->getOwnerUid();

            return $secret->withRevision($secret->getRevision() + 1);
        });
        $auditLog = self::createStub(AuditLogServiceInterface::class);
        $auditLog->method('log')->willThrowException(new AuditWriteException('audit down', 1798052402));
        $connectionPool = self::createStub(ConnectionPool::class);
        $subject        = new WorkspaceSecretDrafts(
            $connectionPool,
            self::createStub(VaultServiceInterface::class),
            new WorkspacePublishScope(),
            $repository,
            self::createStub(AccessControlServiceInterface::class),
            $auditLog,
            new VaultMutationTransaction($connectionPool),
        );
        $failure = null;

        try {
            $subject->copyAccess('live', 'draft');
        } catch (AuditWriteException $e) {
            $failure = $e;
        }

        self::assertInstanceOf(AuditWriteException::class, $failure);
        self::assertSame([5, 1], $owners);
    }
}
