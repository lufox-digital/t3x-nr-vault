<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Functional\Http\OAuth;

use GuzzleHttp\Psr7\Response;
use Netresearch\NrVault\Audit\VaultMutationTransaction;
use Netresearch\NrVault\Exception\OAuthException;
use Netresearch\NrVault\Http\OAuth\OAuthConfig;
use Netresearch\NrVault\Http\OAuth\OAuthTokenManager;
use Netresearch\NrVault\Http\SecureHttpClientFactory;
use Netresearch\NrVault\Service\VaultService;
use Netresearch\NrVault\Service\VaultServiceInterface;
use Netresearch\NrVault\Tests\Functional\AbstractVaultFunctionalTestCase;
use Netresearch\NrVault\Tests\Unit\Fixtures\AlwaysPublicDnsResolver;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use Psr\Http\Client\ClientInterface;

/**
 * The server can replace the refresh token with every renewal. In a transaction
 * of the caller the vault cannot keep the new one, so the renewal is refused
 * before the request is sent.
 */
#[CoversClass(OAuthTokenManager::class)]
#[CoversClass(VaultMutationTransaction::class)]
#[CoversClass(VaultService::class)]
final class RefreshTokenInTransactionTest extends AbstractVaultFunctionalTestCase
{
    private const ENDPOINT = 'https://auth.example.com/token';

    protected ?string $backendUserFixture = __DIR__ . '/../../Service/Fixtures/be_users.csv';

    protected bool $verifiesAuditChain = true;

    private int $requests = 0;

    protected function setUp(): void
    {
        parent::setUp();
        $vault = $this->get(VaultServiceInterface::class);
        $vault->store('oauth_client', 'synthetic-client');
        $vault->store('oauth_client_secret', 'synthetic-client-secret');
        $vault->store('oauth_refresh', 'synthetic-refresh-0');
    }

    /**
     * @return iterable<string, array{int}>
     */
    public static function levelProvider(): iterable
    {
        yield 'transaction' => [1];
        yield 'nested transaction' => [2];
    }

    #[Test]
    #[DataProvider('levelProvider')]
    public function aRenewalInATransactionIsRefusedBeforeTheRequest(int $level): void
    {
        $manager    = $this->manager();
        $connection = $this->getConnectionPool()->getConnectionForTable('tx_nrvault_secret');
        $reads      = static fn (): array => $connection->select(['identifier', 'read_count'], 'tx_nrvault_secret', [], [], ['identifier' => 'ASC'])->fetchAllKeyValue();
        $before     = $reads();
        self::assertCount(3, $before);

        try {
            for ($i = 0; $i < $level; ++$i) {
                $connection->beginTransaction();
            }

            try {
                $manager->getAccessToken($this->refreshConfig());
                $message = 'not refused';
            } catch (OAuthException $refused) {
                $message = $refused->getMessage();
            }

            // A rollback takes the count of a read back.
            self::assertSame($before, $reads(), 'No credential is read');
        } finally {
            while ($connection->isTransactionActive()) {
                $connection->rollBack();
            }
        }

        self::assertStringContainsString('a database transaction is open', $message);
        self::assertSame(0, $this->requests);

        // Afterwards the renewal works, and the vault holds the new token.
        self::assertSame('synthetic-access-1', $manager->getAccessToken($this->refreshConfig()));
        self::assertSame('synthetic-refresh-1', $this->get(VaultServiceInterface::class)->retrieve('oauth_refresh'));
    }

    #[Test]
    public function aCachedTokenIsReturnedInATransaction(): void
    {
        $manager = $this->manager();
        $manager->getAccessToken($this->refreshConfig());
        $connection = $this->getConnectionPool()->getConnectionForTable('tx_nrvault_secret');
        $connection->beginTransaction();

        try {
            self::assertSame('synthetic-access-1', $manager->getAccessToken($this->refreshConfig()));
        } finally {
            $connection->rollBack();
        }

        self::assertSame(1, $this->requests);
    }

    /**
     * This grant gets no refresh token that could be lost.
     */
    #[Test]
    public function clientCredentialsWorkInATransaction(): void
    {
        $connection = $this->getConnectionPool()->getConnectionForTable('tx_nrvault_secret');
        $connection->beginTransaction();

        try {
            self::assertSame('synthetic-access-1', $this->manager()->getAccessToken(OAuthConfig::clientCredentials(
                tokenEndpoint: self::ENDPOINT,
                clientIdSecret: 'oauth_client',
                clientSecretSecret: 'oauth_client_secret',
            )));
        } finally {
            $connection->rollBack();
        }
    }

    private function refreshConfig(): OAuthConfig
    {
        return OAuthConfig::refreshToken(
            tokenEndpoint: self::ENDPOINT,
            clientIdSecret: 'oauth_client',
            clientSecretSecret: 'oauth_client_secret',
            refreshTokenSecret: 'oauth_refresh',
        );
    }

    private function manager(): OAuthTokenManager
    {
        $client = self::createStub(ClientInterface::class);
        $client->method('sendRequest')->willReturnCallback(function (): Response {
            ++$this->requests;

            return new Response(200, ['Content-Type' => 'application/json'], json_encode([
                'access_token'  => 'synthetic-access-' . $this->requests,
                'expires_in'    => 3600,
                'refresh_token' => 'synthetic-refresh-' . $this->requests,
            ], JSON_THROW_ON_ERROR));
        });

        return new OAuthTokenManager(
            $this->get(VaultServiceInterface::class),
            $client,
            new SecureHttpClientFactory(new AlwaysPublicDnsResolver()),
        );
    }
}
