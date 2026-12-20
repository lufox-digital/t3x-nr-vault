<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Utility;

use InvalidArgumentException;
use LengthException;
use Psr\Http\Message\ResponseInterface;

use function ltrim;
use function min;
use function preg_match;
use function sprintf;
use function strcmp;
use function strlen;
use function trim;

/**
 * Reads a small machine-protocol response without materialising unbounded data.
 *
 * A declared oversized body is rejected before its stream is touched. The
 * stream is still counted because Content-Length can be absent, dishonest or
 * describe compressed bytes while the PSR-7 stream exposes decoded bytes.
 */
final class BoundedResponseBody
{
    private const READ_CHUNK_BYTES = 8192;

    public static function read(ResponseInterface $response, int $maximumBytes): string
    {
        if ($maximumBytes < 1) {
            throw new InvalidArgumentException('The response body byte limit must be positive.', 2856148772);
        }

        self::assertContentLengthWithinLimit($response, $maximumBytes);

        // Match PSR-7 string conversion even if middleware has already read
        // part of the body. The cancellable transport has a forward-only sink.
        $body = $response->getBody();
        if ($body->isSeekable()) {
            $body->rewind();
        }

        $contents = '';

        do {
            $remaining = $maximumBytes - strlen($contents);
            $chunk     = $body->read(min(self::READ_CHUNK_BYTES, $remaining + 1));

            $atEnd = $body->eof();

            if ($chunk === '' && !$atEnd) {
                throw new LengthException('Response body stalled before the end of the stream.', 2905655030);
            }

            if (strlen($chunk) > $remaining) {
                throw self::tooLarge($maximumBytes);
            }

            $contents .= $chunk;
        } while (!$atEnd);

        return $contents;
    }

    private static function assertContentLengthWithinLimit(
        ResponseInterface $response,
        int $maximumBytes,
    ): void {
        $declaredLength = trim($response->getHeaderLine('Content-Length'));
        if ($declaredLength === '' || preg_match('/\A[0-9]+\z/', $declaredLength) !== 1) {
            return;
        }

        $declaredLength = ltrim($declaredLength, '0');
        $declaredLength = $declaredLength === '' ? '0' : $declaredLength;

        $limit = (string) $maximumBytes;

        if (
            strlen($declaredLength) > strlen($limit)
            || (strlen($declaredLength) === strlen($limit) && strcmp($declaredLength, $limit) > 0)
        ) {
            throw self::tooLarge($maximumBytes);
        }
    }

    private static function tooLarge(int $maximumBytes): LengthException
    {
        return new LengthException(sprintf('Response body exceeds the %d-byte limit.', $maximumBytes));
    }
}
