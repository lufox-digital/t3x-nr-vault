<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Utility;

use Netresearch\NrVault\Exception\ValidationException;
use stdClass;

use function is_array;
use function is_string;
use function sprintf;

/**
 * The JSON that the metadata column of a secret holds.
 *
 * Metadata that a later read would not return is refused: an empty column
 * would also lose the link to the record that uses the secret.
 *
 * @internal
 */
final class SecretMetadataJson
{
    /**
     * @param array<mixed> $metadata
     * @param string       $option   The option that the refusal names
     *
     * @throws ValidationException
     */
    public static function encode(array $metadata, string $option = 'metadata'): string
    {
        $json = self::readableJson($metadata);
        if ($json !== null) {
            return $json;
        }

        $reason = 'it cannot be stored as JSON';
        foreach ($metadata as $name => $value) {
            if (self::readableJson([$name => $value]) === null) {
                $reason = is_string(json_encode($name))
                    ? sprintf('the entry "%s" cannot be stored as JSON', $name)
                    : 'the name of an entry is not valid UTF-8';

                break;
            }
        }

        throw ValidationException::invalidOption($option, $reason);
    }

    /**
     * Does the vault read the column text completely, and can it write it back?
     * Any other text reads as empty metadata.
     */
    public static function isReadable(string $text): bool
    {
        $text = trim($text);
        if ($text === '') {
            return true;
        }

        $metadata = json_decode($text, true);

        return is_array($metadata) && self::readableJson($metadata) !== null;
    }

    /**
     * The stricter rule of the record form: a readable JSON object. The vault
     * writes "[]" for empty metadata, so the form takes that too.
     */
    public static function isReadableObject(string $text): bool
    {
        $text = trim($text);

        return self::isReadable($text) && ($text === '' || $text === '[]' || json_decode($text) instanceof stdClass);
    }

    /**
     * PHP writes one level of nesting more than it reads, so the JSON is read
     * back.
     *
     * @param array<mixed> $metadata
     */
    private static function readableJson(array $metadata): ?string
    {
        $json = json_encode($metadata);

        return is_string($json) && json_decode($json, true) !== null ? $json : null;
    }
}
