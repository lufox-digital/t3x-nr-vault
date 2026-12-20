<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Unit\Utility;

use GuzzleHttp\Psr7\Response;
use InvalidArgumentException;
use LengthException;
use Netresearch\NrVault\Http\StreamingSink;
use Netresearch\NrVault\Tests\Unit\TestCase;
use Netresearch\NrVault\Utility\BoundedResponseBody;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\StreamInterface;

#[CoversClass(BoundedResponseBody::class)]
final class BoundedResponseBodyTest extends TestCase
{
    private const LENGTH_HEADER = 'Content-Length';

    #[Test]
    public function aZeroLimitIsRejectedBeforeAccessingTheResponse(): void
    {
        $response = $this->createMock(ResponseInterface::class);
        $response->expects(self::never())->method('getBody');

        $this->expectException(InvalidArgumentException::class);

        BoundedResponseBody::read($response, 0);
    }

    #[Test]
    public function aBodyAtTheLimitIsReturnedWhole(): void
    {
        $response = new Response(200, [self::LENGTH_HEADER => '10'], '0123456789');

        self::assertSame('0123456789', BoundedResponseBody::read($response, 10));
    }

    #[Test]
    public function aSeekableBodyIsReadFromTheBeginningAfterAnEarlierRead(): void
    {
        $response = new Response(200, [], 'payload');
        $response->getBody()->read(3);

        self::assertSame('payload', BoundedResponseBody::read($response, 7));
    }

    #[Test]
    public function aForwardOnlySinkIsReadWithoutSeeking(): void
    {
        $sink = new StreamingSink(5);
        $sink->write('token');

        self::assertSame('token', BoundedResponseBody::read(new Response(200, [], $sink), 5));
    }

    #[Test]
    public function aReadThatStallsBeforeEofCannotReturnAPartialBody(): void
    {
        $body = self::createStub(StreamInterface::class);
        $body->method('isSeekable')->willReturn(false);
        $body->method('eof')->willReturn(false);
        $body->method('read')->willReturn('{}', '');

        $this->expectException(LengthException::class);
        $this->expectExceptionMessageToContain('stalled');

        BoundedResponseBody::read(new Response(200, [], $body), 10);
    }

    #[Test]
    public function anOversizedContentLengthIsRejectedBeforeTheBodyIsRead(): void
    {
        $response = $this->createMock(ResponseInterface::class);
        $response
            ->expects(self::once())
            ->method('getHeaderLine')
            ->with(self::LENGTH_HEADER)
            ->willReturn('100000000000000000000');
        $response->expects(self::never())->method('getBody');

        $this->expectException(LengthException::class);
        $this->expectExceptionMessageToContain('10-byte limit');

        BoundedResponseBody::read($response, 10);
    }

    #[Test]
    public function anUnderstatedLengthCannotBypassStreamCounting(): void
    {
        $response = new Response(200, [self::LENGTH_HEADER => '1'], '01234567890');

        $this->expectException(LengthException::class);
        $this->expectExceptionMessageToContain('10-byte limit');

        BoundedResponseBody::read($response, 10);
    }
}
