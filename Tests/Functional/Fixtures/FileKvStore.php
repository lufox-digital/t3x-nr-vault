<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Functional\Fixtures;

use Closure;
use Netresearch\NrVault\Exception\HashiCorpException;
use Netresearch\NrVault\Storage\HashiCorp\AtomicKvStoreInterface;

use function array_key_exists;
use function is_array;

/**
 * A KV store that two PHP processes share through one file.
 *
 * Every change is appended to a log with the name of the writer, so a test can
 * assert that a process never changed a key, not only that the key looks right
 * in the end. The file is a test fixture on one machine; it holds ciphertext of
 * synthetic values.
 *
 * @phpstan-type State array{keys: array<string, array{version: int, data: array<string, mixed>}>, log: list<string>}
 */
final readonly class FileKvStore implements AtomicKvStoreInterface
{
    /**
     * @param Closure():void|null $beforeCreate runs before a create reaches the store
     * @param Closure():void|null $afterRead    runs after a read has taken its answer from the store, so a test can
     *                                          let another writer commit between this reader's read and its write
     * @param Closure():void|null $beforeWrite  runs before an update of an existing key reaches the store, so a test can
     *                                          hold the writer inside its transaction
     */
    public function __construct(
        private string $path,
        private string $writer,
        private ?Closure $beforeCreate = null,
        private ?Closure $afterRead = null,
        private ?Closure $beforeWrite = null,
    ) {}

    /**
     * @return list<string> one `writer:operation:key` entry per change, oldest first
     */
    public function changes(): array
    {
        return $this->load()['log'];
    }

    public function read(string $identifier): ?array
    {
        $data = $this->load()['keys'][$identifier]['data'] ?? null;
        if ($this->afterRead instanceof Closure) {
            ($this->afterRead)();
        }

        return $data;
    }

    public function write(string $identifier, array $data): void
    {
        $this->writeVersioned($identifier, $data);
    }

    public function create(string $identifier, array $data): int
    {
        if ($this->beforeCreate instanceof Closure) {
            ($this->beforeCreate)();
        }

        $state = $this->load();
        if (array_key_exists($identifier, $state['keys'])) {
            throw HashiCorpException::keyExists($identifier);
        }

        return $this->change($state, 'create', $identifier, $data);
    }

    public function writeVersioned(string $identifier, array $data): int
    {
        if ($this->beforeWrite instanceof Closure) {
            ($this->beforeWrite)();
        }

        return $this->change($this->load(), 'write', $identifier, $data);
    }

    public function restoreIfCurrent(string $identifier, array $data, int $version): bool
    {
        $state = $this->load();
        if (($state['keys'][$identifier]['version'] ?? 0) !== $version) {
            return false;
        }

        $this->change($state, 'restore', $identifier, $data);

        return true;
    }

    public function destroyIfCurrent(string $identifier, int $version): bool
    {
        if (($this->load()['keys'][$identifier]['version'] ?? 0) !== $version) {
            return false;
        }

        $this->destroy($identifier);

        return true;
    }

    public function destroy(string $identifier): void
    {
        $state = $this->load();
        unset($state['keys'][$identifier]);
        $state['log'][] = $this->writer . ':destroy:' . $identifier;
        $this->save($state);
    }

    public function reference(string $identifier): string
    {
        return 'secret/data/typo3/' . $identifier;
    }

    /**
     * @param State                $state
     * @param array<string, mixed> $data
     */
    private function change(array $state, string $operation, string $identifier, array $data): int
    {
        $version                    = ($state['keys'][$identifier]['version'] ?? 0) + 1;
        $state['keys'][$identifier] = ['version' => $version, 'data' => $data];
        $state['log'][]             = $this->writer . ':' . $operation . ':' . $identifier;
        $this->save($state);

        return $version;
    }

    /**
     * @return State
     */
    private function load(): array
    {
        if (!is_file($this->path)) {
            return ['keys' => [], 'log' => []];
        }

        $state = json_decode((string) file_get_contents($this->path), true, 512, JSON_THROW_ON_ERROR);

        /** @var State $state */
        return is_array($state) ? $state : ['keys' => [], 'log' => []];
    }

    /**
     * @param State $state
     */
    private function save(array $state): void
    {
        file_put_contents($this->path . '.tmp', json_encode($state, JSON_THROW_ON_ERROR));
        rename($this->path . '.tmp', $this->path);
    }
}
