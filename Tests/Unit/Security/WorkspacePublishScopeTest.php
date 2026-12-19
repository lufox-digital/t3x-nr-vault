<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Unit\Security;

use Netresearch\NrVault\Security\WorkspacePublishScope;
use Netresearch\NrVault\Tests\Unit\TestCase;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use RuntimeException;

#[CoversClass(WorkspacePublishScope::class)]
final class WorkspacePublishScopeTest extends TestCase
{
    #[Test]
    public function aScopeCoversOnlyTheIdentifiersItNames(): void
    {
        $subject = new WorkspacePublishScope();

        self::assertFalse($subject->isActive());
        self::assertFalse($subject->covers('live'));

        $result = $subject->run(['live', 'draft'], static fn (): string => 'done');

        self::assertSame('done', $result);
        self::assertFalse($subject->isActive(), 'The scope ends with the callable');
        self::assertFalse($subject->covers('live'));
    }

    #[Test]
    public function aScopeCoversItsIdentifiersWhileTheCallableRuns(): void
    {
        $subject = new WorkspacePublishScope();
        $seen    = [];

        $subject->run(['live', 'draft'], static function () use ($subject, &$seen): void {
            $seen = [$subject->isActive(), $subject->covers('live'), $subject->covers('draft'), $subject->covers('other')];
        });

        self::assertSame([true, true, true, false], $seen);
    }

    #[Test]
    public function aScopeEndsWhenTheCallableThrows(): void
    {
        $subject = new WorkspacePublishScope();

        try {
            $subject->run(['live'], static function (): never {
                throw new RuntimeException('publish failed', 1795300001);
            });
            self::fail('The exception must reach the caller');
        } catch (RuntimeException $e) {
            self::assertSame(1795300001, $e->getCode());
        }

        self::assertFalse($subject->isActive());
        self::assertFalse($subject->covers('live'));
    }

    #[Test]
    public function aNestedScopeEndsWithoutEndingTheOuterOne(): void
    {
        $subject = new WorkspacePublishScope();
        $seen    = [];

        $subject->run(['outer'], static function () use ($subject, &$seen): void {
            $subject->run(['inner'], static function () use ($subject, &$seen): void {
                $seen[] = [$subject->covers('outer'), $subject->covers('inner')];
            });
            $seen[] = [$subject->covers('outer'), $subject->covers('inner')];
        });

        self::assertSame([[true, true], [true, false]], $seen);
    }
}
