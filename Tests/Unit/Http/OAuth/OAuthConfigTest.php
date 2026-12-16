<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Unit\Http\OAuth;

use Netresearch\NrVault\Exception\ValidationException;
use Netresearch\NrVault\Http\OAuth\OAuthConfig;
use Netresearch\NrVault\Tests\Unit\TestCase;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use ReflectionClass;

use function ip2long;
use function str_replace;

#[CoversClass(OAuthConfig::class)]
final class OAuthConfigTest extends TestCase
{
    private const TOKEN_ENDPOINT = 'https://auth.example.com/token';

    private const CLIENT_ID_SECRET = 'oauth/client-id';

    private const CLIENT_SECRET_SECRET = 'oauth/client-secret';

    private const REFRESH_TOKEN_SECRET = 'oauth/refresh-token';

    #[Test]
    public function constructorSetsAllProperties(): void
    {
        $config = new OAuthConfig(
            tokenEndpoint: self::TOKEN_ENDPOINT,
            clientIdSecret: self::CLIENT_ID_SECRET,
            clientSecretSecret: self::CLIENT_SECRET_SECRET,
            grantType: 'client_credentials',
            refreshTokenSecret: self::REFRESH_TOKEN_SECRET,
            scopes: ['read', 'write'],
            tokenExpiryBuffer: 120,
            additionalParams: ['audience' => 'https://api.example.com'],
        );

        self::assertSame(self::TOKEN_ENDPOINT, $config->tokenEndpoint);
        self::assertSame(self::CLIENT_ID_SECRET, $config->clientIdSecret);
        self::assertSame(self::CLIENT_SECRET_SECRET, $config->clientSecretSecret);
        self::assertSame('client_credentials', $config->grantType);
        self::assertSame(self::REFRESH_TOKEN_SECRET, $config->refreshTokenSecret);
        self::assertSame(['read', 'write'], $config->scopes);
        self::assertSame(120, $config->tokenExpiryBuffer);
        self::assertSame(['audience' => 'https://api.example.com'], $config->additionalParams);
    }

    #[Test]
    public function constructorHasCorrectDefaults(): void
    {
        $config = new OAuthConfig(
            tokenEndpoint: self::TOKEN_ENDPOINT,
            clientIdSecret: self::CLIENT_ID_SECRET,
            clientSecretSecret: self::CLIENT_SECRET_SECRET,
        );

        self::assertSame('client_credentials', $config->grantType);
        self::assertNull($config->refreshTokenSecret);
        self::assertSame([], $config->scopes);
        self::assertSame(60, $config->tokenExpiryBuffer);
        self::assertSame([], $config->additionalParams);
        self::assertFalse($config->allowInsecureLoopback);
    }

    /**
     * @return iterable<string, array{string, bool}>
     */
    public static function insecureTokenEndpointProvider(): iterable
    {
        $loopback = 'http://127.0.0.1/token';

        yield 'remote HTTP' => ['http://auth.example.com/token', false];
        yield 'remote HTTP with loopback opt-in' => ['http://auth.example.com/token', true];
        yield 'loopback HTTP without opt-in' => [$loopback, false];
        yield 'localhost alias with opt-in' => ['http://localhost/token', true];
        yield 'non-canonical IPv4 loopback with opt-in' => ['http://127.0.0.2/token', true];
        yield 'integer IPv4 loopback with opt-in' => [str_replace('127.0.0.1', (string) ip2long('127.0.0.1'), $loopback), true];
        yield 'non-HTTP scheme with opt-in' => ['ftp://127.0.0.1/token', true];
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function canonicalLoopbackTokenEndpointProvider(): iterable
    {
        yield 'IPv4' => ['http://127.0.0.1:8080/token'];
        yield 'IPv6' => ['http://[::1]:8080/token'];
    }

    #[Test]
    #[DataProvider('insecureTokenEndpointProvider')]
    public function constructorRejectsInsecureTokenEndpoint(string $tokenEndpoint, bool $allowInsecureLoopback): void
    {
        $this->expectException(ValidationException::class);
        $this->expectExceptionMessageMatches('/tokenEndpoint.*must use https.*canonical loopback/i');

        $config = new OAuthConfig(
            tokenEndpoint: $tokenEndpoint,
            clientIdSecret: self::CLIENT_ID_SECRET,
            clientSecretSecret: self::CLIENT_SECRET_SECRET,
            allowInsecureLoopback: $allowInsecureLoopback,
        );
        self::fail('Accepted an insecure endpoint for ' . $config->grantType);
    }

    #[Test]
    #[DataProvider('canonicalLoopbackTokenEndpointProvider')]
    public function constructorAllowsExplicitCanonicalLoopbackEndpoint(string $tokenEndpoint): void
    {
        $config = OAuthConfig::clientCredentials(
            tokenEndpoint: $tokenEndpoint,
            clientIdSecret: self::CLIENT_ID_SECRET,
            clientSecretSecret: self::CLIENT_SECRET_SECRET,
            allowInsecureLoopback: true,
        );

        self::assertSame($tokenEndpoint, $config->tokenEndpoint);
        self::assertTrue($config->allowInsecureLoopback);
    }

    #[Test]
    public function clientCredentialsCreatesCorrectConfig(): void
    {
        $config = OAuthConfig::clientCredentials(
            tokenEndpoint: self::TOKEN_ENDPOINT,
            clientIdSecret: self::CLIENT_ID_SECRET,
            clientSecretSecret: self::CLIENT_SECRET_SECRET,
            scopes: ['api.read'],
        );

        self::assertSame(self::TOKEN_ENDPOINT, $config->tokenEndpoint);
        self::assertSame(self::CLIENT_ID_SECRET, $config->clientIdSecret);
        self::assertSame(self::CLIENT_SECRET_SECRET, $config->clientSecretSecret);
        self::assertSame('client_credentials', $config->grantType);
        self::assertNull($config->refreshTokenSecret);
        self::assertSame(['api.read'], $config->scopes);
    }

    #[Test]
    public function refreshTokenCreatesCorrectConfig(): void
    {
        $config = OAuthConfig::refreshToken(
            tokenEndpoint: self::TOKEN_ENDPOINT,
            clientIdSecret: self::CLIENT_ID_SECRET,
            clientSecretSecret: self::CLIENT_SECRET_SECRET,
            refreshTokenSecret: self::REFRESH_TOKEN_SECRET,
            scopes: ['offline_access'],
        );

        self::assertSame(self::TOKEN_ENDPOINT, $config->tokenEndpoint);
        self::assertSame(self::CLIENT_ID_SECRET, $config->clientIdSecret);
        self::assertSame(self::CLIENT_SECRET_SECRET, $config->clientSecretSecret);
        self::assertSame('refresh_token', $config->grantType);
        self::assertSame(self::REFRESH_TOKEN_SECRET, $config->refreshTokenSecret);
        self::assertSame(['offline_access'], $config->scopes);
    }

    /**
     * Illegal-state guard: a `refresh_token` grant with no refresh-token secret
     * identifier must be rejected at construction time. Otherwise the token
     * manager silently downgrades to client_credentials, hiding a config error.
     */
    #[Test]
    public function constructorRejectsRefreshTokenGrantWithNullSecret(): void
    {
        $this->expectException(ValidationException::class);
        $this->expectExceptionMessageMatches('/refreshTokenSecret.*required for the refresh_token grant/i');

        // The assertion is unreachable when the guard works — it exists so the
        // construction result is consumed (Sonar S1848) and to fail loudly if not.
        $config = new OAuthConfig(
            tokenEndpoint: self::TOKEN_ENDPOINT,
            clientIdSecret: self::CLIENT_ID_SECRET,
            clientSecretSecret: self::CLIENT_SECRET_SECRET,
            grantType: 'refresh_token',
            // refreshTokenSecret omitted → null
        );
        self::assertInstanceOf(OAuthConfig::class, $config);
    }

    #[Test]
    public function constructorRejectsRefreshTokenGrantWithEmptySecret(): void
    {
        $this->expectException(ValidationException::class);
        $this->expectExceptionMessageMatches('/refreshTokenSecret.*required for the refresh_token grant/i');

        $config = new OAuthConfig(
            tokenEndpoint: self::TOKEN_ENDPOINT,
            clientIdSecret: self::CLIENT_ID_SECRET,
            clientSecretSecret: self::CLIENT_SECRET_SECRET,
            grantType: 'refresh_token',
            refreshTokenSecret: '',
        );
        self::assertInstanceOf(OAuthConfig::class, $config);
    }

    /**
     * Unknown grant types must fail fast rather than reaching the token manager
     * (which only branches on `client_credentials` / `refresh_token`).
     */
    #[Test]
    public function constructorRejectsUnsupportedGrantType(): void
    {
        $this->expectException(ValidationException::class);
        $this->expectExceptionMessageMatches('/grantType.*must be one of/i');

        $config = new OAuthConfig(
            tokenEndpoint: self::TOKEN_ENDPOINT,
            clientIdSecret: self::CLIENT_ID_SECRET,
            clientSecretSecret: self::CLIENT_SECRET_SECRET,
            grantType: 'password',
        );
        self::assertInstanceOf(OAuthConfig::class, $config);
    }

    #[Test]
    public function getScopesStringReturnsSpaceSeparatedScopes(): void
    {
        $config = new OAuthConfig(
            tokenEndpoint: self::TOKEN_ENDPOINT,
            clientIdSecret: self::CLIENT_ID_SECRET,
            clientSecretSecret: self::CLIENT_SECRET_SECRET,
            scopes: ['read', 'write', 'admin'],
        );

        self::assertSame('read write admin', $config->getScopesString());
    }

    #[Test]
    public function getScopesStringReturnsEmptyForNoScopes(): void
    {
        $config = new OAuthConfig(
            tokenEndpoint: self::TOKEN_ENDPOINT,
            clientIdSecret: self::CLIENT_ID_SECRET,
            clientSecretSecret: self::CLIENT_SECRET_SECRET,
            scopes: [],
        );

        self::assertSame('', $config->getScopesString());
    }

    #[Test]
    public function configIsReadonly(): void
    {
        $reflection = new ReflectionClass(OAuthConfig::class);

        self::assertTrue($reflection->isReadOnly());
    }
}
