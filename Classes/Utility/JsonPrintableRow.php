<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Utility;

use function is_array;

/**
 * A row of a JSON list, made printable so that one row does not stop the list.
 *
 * @internal
 */
final class JsonPrintableRow
{
    /**
     * Text that is not UTF-8 gets the replacement character, as in the audit
     * export. Any other value that JSON cannot hold becomes null.
     *
     * @param array<string, mixed> $row
     *
     * @return array{array<string, mixed>, list<string>} The row and the names of the changed values
     */
    public static function from(array $row): array
    {
        $changed = [];
        foreach ($row as $name => $value) {
            if (self::readBack($value, 0) === null) {
                $row[$name] = self::readBack($value, JSON_INVALID_UTF8_SUBSTITUTE)[0] ?? null;
                $changed[]  = $name;
            }
        }

        return [$row, $changed];
    }

    /**
     * The value in an array of its own, or null when JSON cannot hold it below
     * the levels around it: at most an object, its list and the row.
     *
     * @return array<mixed>|null
     */
    private static function readBack(mixed $value, int $flags): ?array
    {
        $json = json_encode([[[$value]]], $flags);
        $list = $json === false ? null : json_decode($json, true);

        return is_array($list) && is_array($list[0] ?? null) && is_array($list[0][0] ?? null) ? $list[0][0] : null;
    }
}
