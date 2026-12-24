<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Utility;

use TYPO3\CMS\Core\DataHandling\DataHandler;
use TYPO3\CMS\Core\Utility\MathUtility;

use function is_array;

/**
 * Reads the ids of a DataHandler run as core does. Every hook asks here: one
 * that reads an id differently checks the rights of another record than the one
 * core writes.
 *
 * @internal
 */
final class RecordId
{
    /**
     * Whether core creates a record for this key of a data map. Only a plain
     * integer names an existing one, not every numeric string.
     */
    public static function isNew(string|int $id): bool
    {
        return !MathUtility::canBeInterpretedAsInteger($id);
    }

    /**
     * The uid of the existing record a key of a data map or a command map
     * names, 0 for a new record.
     */
    public static function uidOf(string|int $id): int
    {
        return self::isNew($id) ? 0 : max(0, (int) $id);
    }

    /**
     * The uid of the record a data map entry was written to: for a new record
     * the one core has created for it in this run, 0 when it has created none.
     *
     * @param string $status "new" or "update", as core passes it to the hooks
     */
    public static function writtenUid(string $status, string $table, string|int $id, DataHandler $dataHandler): int
    {
        if ($status !== 'new') {
            return self::uidOf($id);
        }

        /** @phpstan-ignore property.internal */
        if (($dataHandler->substNEWwithIDs_table[$id] ?? $table) !== $table) {
            return 0;
        }

        /** @phpstan-ignore property.internal */
        $uid = $dataHandler->substNEWwithIDs[$id] ?? 0;

        return is_numeric($uid) ? max(0, (int) $uid) : 0;
    }

    /**
     * The uid a field that points at a language parent or a translation source
     * names, as core reads it to synchronise a translation: a uid, or a table
     * and a uid. 0 for none and for a record of the same run.
     */
    public static function uidOfPointer(mixed $value): int
    {
        if (!is_scalar($value) || str_starts_with((string) $value, 'NEW')) {
            return 0;
        }

        $parts = explode('_', (string) $value);

        return self::uidOf(end($parts));
    }

    /**
     * The uid in the value of a command, such as "swapWith". Core casts it.
     */
    public static function uidOfCommandValue(mixed $value): int
    {
        if (is_array($value)) {
            return $value === [] ? 0 : 1;
        }

        return is_scalar($value) ? (int) $value : 0;
    }
}
