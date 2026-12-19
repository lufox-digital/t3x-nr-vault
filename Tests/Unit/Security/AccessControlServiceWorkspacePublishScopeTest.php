<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Unit\Security;

use Netresearch\NrVault\Configuration\ExtensionConfigurationInterface;
use Netresearch\NrVault\Domain\Model\Secret;
use Netresearch\NrVault\Security\AccessControlService;
use Netresearch\NrVault\Security\TechnicalActor;
use Netresearch\NrVault\Security\TechnicalActorContextInterface;
use Netresearch\NrVault\Security\VaultPermission;
use Netresearch\NrVault\Security\WorkspacePublishScope;
use Netresearch\NrVault\Tests\Unit\TestCase;
use PHPUnit\Framework\Attributes\AllowMockObjectsWithoutExpectations;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use TYPO3\CMS\Core\Authentication\BackendUserAuthentication;
use TYPO3\CMS\Core\Core\SystemEnvironmentBuilder;
use TYPO3\CMS\Core\Http\ServerRequest;

/**
 * What a workspace publish scope grants (#614): the three operations a publish
 * performs, on the identifiers it names and on no other secret.
 */
#[CoversClass(AccessControlService::class)]
#[AllowMockObjectsWithoutExpectations]
final class AccessControlServiceWorkspacePublishScopeTest extends TestCase
{
    private WorkspacePublishScope $scope;

    private AccessControlService $subject;

    protected function setUp(): void
    {
        parent::setUp();

        $this->scope   = new WorkspacePublishScope();
        $this->subject = new AccessControlService(
            $this->createMock(ExtensionConfigurationInterface::class),
            null,
            null,
            null,
            $this->scope,
        );

        // A publishing user with no vault rights: not an admin, owner of nothing, in no group.
        $backendUser = $this->createMock(BackendUserAuthentication::class);
        /** @phpstan-ignore property.internal */
        $backendUser->user          = ['uid' => 42, 'username' => 'publisher', 'disable' => 0];
        $backendUser->userGroupsUID = [];
        $backendUser->method('isAdmin')->willReturn(false);
        $backendUser->method('isSystemMaintainer')->willReturn(false);
        $GLOBALS['BE_USER'] = $backendUser;
        unset($GLOBALS['TYPO3_REQUEST']);
    }

    protected function tearDown(): void
    {
        unset($GLOBALS['BE_USER']);
        parent::tearDown();
    }

    #[Test]
    public function aUserWithoutVaultRightsHasNoAccessOutsideTheScope(): void
    {
        $secret = $this->secret('live');

        self::assertFalse($this->subject->canRead($secret));
        self::assertFalse($this->subject->canWrite($secret));
        self::assertFalse($this->subject->canDelete($secret));
        self::assertFalse($this->subject->isGranted(VaultPermission::SecretRotate));
    }

    #[Test]
    public function aScopeGrantsTheNamedIdentifiersAllThreeTiers(): void
    {
        $result = $this->scope->run(['live', 'draft'], fn (): array => [
            $this->subject->canRead($this->secret('live')),
            $this->subject->canWrite($this->secret('live')),
            $this->subject->canDelete($this->secret('draft')),
        ]);

        self::assertSame([true, true, true], $result);
    }

    #[Test]
    public function aScopeGrantsOnlyTheOperationsAPublishPerforms(): void
    {
        $result = $this->scope->run(['live'], fn (): array => [
            $this->subject->isGranted(VaultPermission::SecretUse),
            $this->subject->isGranted(VaultPermission::SecretRotate),
            $this->subject->isGranted(VaultPermission::SecretDelete),
            $this->subject->isGranted(VaultPermission::SecretReveal),
            $this->subject->isGranted(VaultPermission::SecretCreate),
            $this->subject->isGranted(VaultPermission::SecretManagePolicy),
            $this->subject->isGranted(VaultPermission::AuditExport),
            $this->subject->isGranted(VaultPermission::MasterKeyRotate),
        ]);

        self::assertSame([true, true, true, false, false, false, false, false], $result);
    }

    #[Test]
    public function aScopeDoesNotReachAnotherSecret(): void
    {
        $result = $this->scope->run(['live', 'draft'], fn (): array => [
            $this->subject->canRead($this->secret('foreign')),
            $this->subject->canWrite($this->secret('foreign')),
            $this->subject->canDelete($this->secret('foreign')),
        ]);

        self::assertSame([false, false, false], $result);
    }

    #[Test]
    public function aScopeEndsWithItsCallable(): void
    {
        $this->scope->run(['live'], fn (): bool => $this->subject->canWrite($this->secret('live')));

        self::assertFalse($this->subject->canWrite($this->secret('live')));
        self::assertFalse($this->subject->isGranted(VaultPermission::SecretDelete));
    }

    #[Test]
    public function theActorStaysTheAmbientBackendUser(): void
    {
        $actor = $this->scope->run(['live'], fn (): array => [
            $this->subject->getCurrentActorUid(),
            $this->subject->getCurrentActorType(),
            $this->subject->getCurrentActorUsername(),
        ]);

        self::assertSame([42, 'backend', 'publisher'], $actor, 'The audit names the publishing user');
    }

    #[Test]
    public function aScopeDoesNotOpenWhatADisabledUserIsRefused(): void
    {
        $this->setUser(disable: 1);

        $result = $this->scope->run(['live'], fn (): array => [
            $this->subject->canRead($this->secret('live')),
            $this->subject->canWrite($this->secret('live')),
            $this->subject->canDelete($this->secret('live')),
            $this->subject->isGranted(VaultPermission::SecretRotate),
        ]);

        self::assertSame([false, false, false, false], $result);
    }

    #[Test]
    public function aScopeDoesNotOpenWhatATechnicalActorIsRefused(): void
    {
        $actor   = new TechnicalActor(uid: 9, username: 'worker', admin: false, groupIds: []);
        $context = self::createStub(TechnicalActorContextInterface::class);
        $context->method('getCurrentActor')->willReturn($actor);
        $subject = new AccessControlService($this->createMock(ExtensionConfigurationInterface::class), null, $context, null, $this->scope);

        $result = $this->scope->run(['live'], fn (): array => [
            $subject->canWrite($this->secret('live')),
            $subject->canDelete($this->secret('live')),
            $subject->isGranted(VaultPermission::SecretRotate),
        ]);

        self::assertSame([false, false, false], $result);
    }

    #[Test]
    public function aScopeDoesNotOpenWhatAFrontendRequestIsRefused(): void
    {
        /** @phpstan-ignore classConstant.internal */
        $applicationType = SystemEnvironmentBuilder::REQUESTTYPE_FE;
        /** @phpstan-ignore method.internalClass, method.internalClass, new.internalClass */
        $GLOBALS['TYPO3_REQUEST'] = (new ServerRequest('https://example.test/'))->withAttribute('applicationType', $applicationType);

        $result = $this->scope->run(['live'], fn (): array => [
            $this->subject->canWrite($this->secret('live')),
            $this->subject->canDelete($this->secret('live')),
            $this->subject->isGranted(VaultPermission::SecretDelete),
        ]);

        self::assertSame([false, false, false], $result);
    }

    private function setUser(int $disable): void
    {
        $backendUser = $this->createMock(BackendUserAuthentication::class);
        /** @phpstan-ignore property.internal */
        $backendUser->user          = ['uid' => 42, 'username' => 'publisher', 'disable' => $disable];
        $backendUser->userGroupsUID = [];
        $backendUser->method('isAdmin')->willReturn(false);
        $backendUser->method('isSystemMaintainer')->willReturn(false);
        $GLOBALS['BE_USER'] = $backendUser;
    }

    private function secret(string $identifier): Secret
    {
        return new Secret(identifier: $identifier, ownerUid: 7);
    }
}
