<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Hook;

use Netresearch\NrVault\Utility\TranslationSharedSecretResolver;
use RecursiveArrayIterator;
use RecursiveIteratorIterator;
use TYPO3\CMS\Core\DataHandling\DataHandler;

use function array_unique;
use function end;
use function in_array;
use function is_array;
use function iterator_to_array;
use function reset;
use function str_contains;

/**
 * Whether a change of a secret stays with the records it is meant for.
 *
 * Records of one translation group can hold the same secret. Both vault hooks
 * ask here before they rotate or delete it, for a TCA field and for a vault
 * field in a FlexForm alike.
 */
final readonly class SharedSecretDecision
{
    /** For the editor, with the name of the field. */
    public const LEFT_OUT = 'Vault field "%s" was left out: it would share the vault secret of the record it follows, and you may not edit that record or not write the field. The other changes are saved.';

    public function __construct(
        private TranslationSharedSecretResolver $translationSharedSecretResolver,
        private WorkspaceVersionLookup $workspaceVersionLookup,
        private LanguageParentHook $languageParentHook,
    ) {}

    /**
     * Would the change reach a record that does not take it over? That is.
     *
     * - a record that is not related to this one,
     * - the parent or the source, unless it is changed in the same way,
     * - a translation of the same parent with a state of its own.
     *
     * A change that core hands on from the parent or the source is the change
     * of that record, so it is decided for that one. A new value of the parent
     * also reaches the translations with a state of their own.
     *
     * @param array<string, mixed> $fieldArray the submitted values, $column among them as the form sent it
     * @param bool                 $deletes    the change deletes the secret now
     * @param bool                 $embedded   the column is a FlexForm, whose XML holds the identifier
     * @param list<int>            $decided    the records this change came from
     */
    public function reachesAnotherRecord(string $table, string $column, string $identifier, int $uid, array $fieldArray, DataHandler $dataHandler, bool $deletes, bool $embedded, array $decided = []): bool
    {
        if ($this->translationSharedSecretResolver->isHeldByUnrelatedRecord($table, $column, $identifier, $uid, $fieldArray, $embedded)) {
            return true;
        }

        if ($this->translationSharedSecretResolver->stateOf($table, $column, $uid) === null) {
            return false;
        }

        $decided[] = $uid;
        $followed  = $this->translationSharedSecretResolver->parentAndSource($table, $uid, []);
        foreach ($followed as $followedUid) {
            $submitted = $this->submittedBy($table, $followedUid, $dataHandler);
            if (!in_array($followedUid, $decided, true) && $this->takesOver($table, $column, $followedUid, $fieldArray, $dataHandler)) {
                return $this->reachesAnotherRecord($table, $column, $identifier, $followedUid, $submitted, $dataHandler, $deletes, $embedded, $decided);
            }
        }

        foreach ($followed as $followedUid) {
            if ($this->holds($table, $column, $identifier, $followedUid, $dataHandler, $embedded)) {
                return true;
            }
        }

        return ($deletes || $followed !== []) && $this->isHeldByOtherTranslation($table, $column, $identifier, $uid, $dataHandler, $embedded);
    }

    /**
     * Did core hand on a change of a record this one follows, although the user
     * may not edit that record? Core refuses the change there, so it must not
     * reach the secret the two share from here.
     *
     * @param array<string, mixed> $fieldArray
     * @param list<int>            $decided    the records this change came from
     */
    public function isHandedOnWithoutRight(string $table, string $column, int $uid, array $fieldArray, DataHandler $dataHandler, array $decided = []): bool
    {
        $decided[] = $uid;
        foreach ($this->translationSharedSecretResolver->parentAndSource($table, $uid, []) as $followedUid) {
            if (!in_array($followedUid, $decided, true)
                && $this->isSubmittedAlike($table, $column, $followedUid, $fieldArray, $dataHandler)
                && $this->follows($table, $column, $uid, $followedUid, $fieldArray, $dataHandler)
            ) {
                return !$this->languageParentHook->mayEditRecord($table, $followedUid, $dataHandler->BE_USER)
                    || $this->isHandedOnWithoutRight($table, $column, $followedUid, $this->submittedBy($table, $followedUid, $dataHandler), $dataHandler, $decided);
            }
        }

        return false;
    }

    /**
     * The record whose change core hands on to this one, or 0: the record
     * follows it, and the user may edit it. When that record got a secret of
     * its own, this one shares the new secret with it.
     *
     * @param array<string, mixed> $fieldArray
     */
    public function followedChange(string $table, string $column, int $uid, array $fieldArray, DataHandler $dataHandler): int
    {
        foreach ($this->translationSharedSecretResolver->parentAndSource($table, $uid, []) as $followedUid) {
            if ($this->takesOver($table, $column, $followedUid, $fieldArray, $dataHandler) && $this->follows($table, $column, $uid, $followedUid, $fieldArray, $dataHandler)) {
                return $followedUid;
            }
        }

        return 0;
    }

    /**
     * Is the parent or source changed in the same way in this save, by a user
     * who may edit it? Core refuses it otherwise.
     *
     * @param array<string, mixed> $fieldArray
     */
    private function takesOver(string $table, string $column, int $followedUid, array $fieldArray, DataHandler $dataHandler): bool
    {
        return $this->isSubmittedAlike($table, $column, $followedUid, $fieldArray, $dataHandler)
            && $this->languageParentHook->mayEditRecord($table, $followedUid, $dataHandler->BE_USER);
    }

    /**
     * @param array<string, mixed> $fieldArray
     */
    private function isSubmittedAlike(string $table, string $column, int $followedUid, array $fieldArray, DataHandler $dataHandler): bool
    {
        $submitted = $this->submittedBy($table, $followedUid, $dataHandler)[$column] ?? null;

        return $submitted !== null && $submitted === ($fieldArray[$column] ?? null);
    }

    /**
     * Does the record follow that parent or source? The state of this save
     * decides, and the parent for a column that is not translatable.
     *
     * @param array<string, mixed> $fieldArray
     */
    private function follows(string $table, string $column, int $uid, int $followedUid, array $fieldArray, DataHandler $dataHandler): bool
    {
        $version = $this->workspaceVersionLookup->versionOf($table, $uid, $this->workspaceVersionLookup->workspaceOfWrite($table, $dataHandler), true);
        $state   = $this->translationSharedSecretResolver->stateOf($table, $column, $uid, $fieldArray['l10n_state'] ?? $version['l10n_state'] ?? null);
        $records = $this->translationSharedSecretResolver->parentAndSource($table, $uid, []);

        return $state !== 'custom' && $followedUid === ($state === 'source' ? end($records) : reset($records));
    }

    /**
     * Does the record hold the secret, in the live row or in its version, or
     * did it submit the secret in this run? A clear of it has emptied its field
     * by now.
     */
    private function holds(string $table, string $column, string $identifier, int $uid, DataHandler $dataHandler, bool $embedded): bool
    {
        $submitted = $this->submittedBy($table, $uid, $dataHandler)[$column] ?? null;
        if (is_array($submitted) && in_array($identifier, iterator_to_array(new RecursiveIteratorIterator(new RecursiveArrayIterator($submitted)), false), true)) {
            return true;
        }

        $version = $this->workspaceVersionLookup->versionOf($table, $uid, $this->workspaceVersionLookup->workspaceOfWrite($table, $dataHandler), true);
        foreach ([$this->translationSharedSecretResolver->readColumn($table, $uid, $column), $version[$column] ?? null] as $value) {
            if ($value === $identifier || ($embedded && is_string($value) && str_contains($value, $identifier))) {
                return true;
            }
        }

        return false;
    }

    /**
     * Does a translation of the same parent, or of this record, hold the secret
     * with a state of its own?
     */
    private function isHeldByOtherTranslation(string $table, string $column, string $identifier, int $uid, DataHandler $dataHandler, bool $embedded): bool
    {
        $live   = $this->workspaceVersionLookup->isWorkspaceAware($table) ? (int) $this->translationSharedSecretResolver->readColumn($table, $uid, 't3ver_oid') : 0;
        $record = $live > 0 ? [$uid, $live] : [$uid];
        $parent = $this->translationSharedSecretResolver->resolveParentUid($table, $uid, []);
        foreach (array_unique([0, $this->workspaceVersionLookup->workspaceOfWrite($table, $dataHandler)]) as $workspace) {
            foreach ($this->workspaceVersionLookup->translationsHolding($table, $column, $identifier, $parent > 0 ? $parent : $record[1] ?? $uid, $workspace, $embedded) as $translation) {
                if (array_intersect([$translation['uid'], $translation['live']], $record) === []
                    && $this->hasOwnState($table, $column, $translation, $dataHandler)
                    && $this->translationSharedSecretResolver->isRecordLive($table, $translation['uid'])
                ) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * Does the translation have a state of its own, as stored or as this save
     * submits it? Core writes the parent first, when the row still holds the
     * earlier state. It can refuse the submitted one, so that alone never takes
     * the secret from a translation. A save in a workspace changes the version,
     * never the live row.
     *
     * @param array{uid: int, live: int, value: string} $translation
     */
    private function hasOwnState(string $table, string $column, array $translation, DataHandler $dataHandler): bool
    {
        if ($this->translationSharedSecretResolver->stateOf($table, $column, $translation['uid']) === 'custom') {
            return true;
        }

        if ($translation['live'] === 0 && $this->workspaceVersionLookup->workspaceOfWrite($table, $dataHandler) > 0) {
            return false;
        }

        $states = ($this->submittedBy($table, $translation['uid'], $dataHandler) + $this->submittedBy($table, $translation['live'], $dataHandler))['l10n_state'] ?? null;

        return $states !== null && $this->translationSharedSecretResolver->stateOf($table, $column, $translation['uid'], $states) === 'custom';
    }

    /**
     * @return array<string, mixed>
     */
    private function submittedBy(string $table, int $uid, DataHandler $dataHandler): array
    {
        /** @phpstan-ignore property.internal */
        $submitted = $dataHandler->datamap[$table][$uid] ?? null;

        /** @var array<string, mixed> $submitted */
        return is_array($submitted) ? $submitted : [];
    }
}
