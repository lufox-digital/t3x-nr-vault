<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Functional\Hook;

use Netresearch\NrVault\Crypto\EncryptedData;
use Netresearch\NrVault\Domain\Model\Secret;
use Netresearch\NrVault\Domain\Repository\SecretRepositoryInterface;
use Netresearch\NrVault\Form\FieldWizard\VaultSecretRevision;
use Netresearch\NrVault\Hook\SecretTcaHook;
use Netresearch\NrVault\Service\VaultServiceInterface;
use Netresearch\NrVault\Tests\Functional\AbstractVaultFunctionalTestCase;
use Netresearch\NrVault\Tests\Functional\Fixtures\CallbackDataHandlerHook;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use TYPO3\CMS\Backend\Form\FormDataCompiler;
use TYPO3\CMS\Backend\Form\FormDataGroup\TcaDatabaseRecord;
use TYPO3\CMS\Backend\Form\NodeFactory;
use TYPO3\CMS\Backend\Routing\Route;
use TYPO3\CMS\Core\Core\SystemEnvironmentBuilder;
use TYPO3\CMS\Core\DataHandling\DataHandler;
use TYPO3\CMS\Core\Http\ServerRequest;
use TYPO3\CMS\Core\Localization\LanguageServiceFactory;
use TYPO3\CMS\Core\Utility\ArrayUtility;
use TYPO3\CMS\Core\Utility\GeneralUtility;

/**
 * A form of a secret is saved only while the secret has the revision the form
 * was opened with.
 */
#[CoversClass(SecretTcaHook::class)]
#[CoversClass(VaultSecretRevision::class)]
final class SecretFormRevisionTest extends AbstractVaultFunctionalTestCase
{
    private const TABLE = 'tx_nrvault_secret';

    private const CHANGED = 'was changed since the form was opened';

    private const OVERTAKEN = 'was changed by another write during this save';

    /** @var list<string> */
    protected array $testExtensionsToLoad = [
        'netresearch/nr-vault',
        __DIR__ . '/../Fixtures/Extensions/nr_vault_test',
    ];

    protected ?string $backendUserFixture = __DIR__ . '/Fixtures/be_users.csv';

    protected bool $verifiesAuditChain = true;

    private int $uid;

    protected function setUp(): void
    {
        parent::setUp();
        $GLOBALS['LANG'] = $this->get(LanguageServiceFactory::class)->create('default');
        foreach ([1, 2, 3] as $group) {
            $this->getConnectionPool()->getConnectionForTable('be_groups')->insert('be_groups', ['uid' => 700 + $group, 'pid' => 0, 'title' => 'Group ' . $group]);
        }

        // Behind the vault hooks: the callbacks run after the revision is compared.
        $configuration = $GLOBALS['TYPO3_CONF_VARS'];
        self::assertIsArray($configuration);
        $GLOBALS['TYPO3_CONF_VARS'] = ArrayUtility::setValueByPath($configuration, 'SC_OPTIONS|t3lib/class.t3lib_tcemain.php|processDatamapClass|nr_vault_test_callback', CallbackDataHandlerHook::class, '|');
        self::assertSame('', $this->save('NEW1', ['pid' => 0, 'identifier' => 'form_secret', 'description' => 'first', 'allowed_groups' => '701', 'secret_input' => 'first value']));
        $uid = $this->getConnectionPool()->getConnectionForTable(self::TABLE)->select(['uid'], self::TABLE, ['identifier' => 'form_secret'])->fetchOne();
        self::assertIsNumeric($uid);
        $this->uid = (int) $uid;
    }

    protected function tearDown(): void
    {
        CallbackDataHandlerHook::$beforeCheck = null;
        CallbackDataHandlerHook::$beforeWrite = null;
        CallbackDataHandlerHook::$afterWrite  = null;
        parent::tearDown();
    }

    #[Test]
    #[DataProvider('otherWrites')]
    public function aFormOpenedBeforeAnotherWriteIsRefused(string $write): void
    {
        $opened = $this->revision();
        $this->otherWrite($write);
        $before = $this->state();

        $errors = $this->save($this->uid, $this->change() + ['opened_revision' => (string) $opened]);

        self::assertStringContainsString(self::CHANGED, $errors);
        self::assertSame($before, $this->state(), 'Nothing is written, no group either');
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function otherWrites(): iterable
    {
        yield 'a new value' => ['rotate'];
        yield 'a store' => ['store'];
        yield 'disabled' => ['disable'];
        yield 'another form' => ['form'];
        yield 'other groups in another form' => ['groups'];
    }

    #[Test]
    public function aFormOfTheCurrentRevisionIsSaved(): void
    {
        $opened = $this->revision();

        self::assertSame('', $this->save($this->uid, $this->change() + ['opened_revision' => (string) $opened]));

        $state = $this->state();
        self::assertSame(['changed', [702, 703], 'typed value'], [$state['row']['description'], $state['groups'], $state['value']]);
        self::assertStringContainsString(self::CHANGED, $this->save($this->uid, ['description' => 'again', 'opened_revision' => (string) $opened]), 'The same form is saved once');
        self::assertSame($state, $this->state());
    }

    /**
     * Also with a write that read the secret before the form was saved.
     */
    #[Test]
    #[DataProvider('savesOfAForm')]
    public function anotherWriteKeepsWhatTheFormHasJustChanged(bool $withRevision): void
    {
        $repository = $this->get(SecretRepositoryInterface::class);
        $read       = null;
        // Also in front of the vault hooks: only the callback behind them reads.
        $configuration = $GLOBALS['TYPO3_CONF_VARS'];
        self::assertIsArray($configuration);
        $path                       = 'SC_OPTIONS|t3lib/class.t3lib_tcemain.php|processDatamapClass';
        $hooks                      = ArrayUtility::getValueByPath($configuration, $path, '|');
        $GLOBALS['TYPO3_CONF_VARS'] = ArrayUtility::setValueByPath($configuration, $path, ['nr_vault_test_first' => CallbackDataHandlerHook::class] + (is_array($hooks) ? $hooks : []), '|');

        CallbackDataHandlerHook::$beforeWrite = static function () use ($repository, &$read): void {
            CallbackDataHandlerHook::$beforeWrite = static function () use ($repository, &$read): void {
                $read = $repository->findByIdentifierIncludingDisabled('form_secret');
            };
        };
        CallbackDataHandlerHook::$afterWrite = static function () use ($repository, &$read): void {
            self::assertInstanceOf(Secret::class, $read);
            self::assertSame('first', $read->getDescription());
            $repository->save($read->withValueRotation(new EncryptedData('other', 'other-dek', 'n1', 'n2', 'other-checksum'), 1), false);
        };

        $this->save($this->uid, ['description' => 'changed', 'allowed_groups' => '702'] + ($withRevision ? ['opened_revision' => (string) $this->revision()] : []));

        $secret = $repository->findByIdentifierIncludingDisabled('form_secret');
        self::assertSame(['changed', [702], 'other-checksum'], [$secret?->getDescription(), $secret?->getAllowedGroups(), $secret?->getValueChecksum()]);
    }

    /**
     * @return iterable<string, array{bool}>
     */
    public static function savesOfAForm(): iterable
    {
        yield 'with the revision' => [true];
        yield 'without a revision' => [false];
    }

    /**
     * Reading a secret is no change.
     */
    #[Test]
    public function aReadDoesNotMakeAFormStale(): void
    {
        $opened = $this->revision();
        $this->get(VaultServiceInterface::class)->retrieve('form_secret');

        self::assertSame('', $this->save($this->uid, ['description' => 'changed', 'opened_revision' => $opened]));
    }

    #[Test]
    public function aSaveWithoutARevisionIsNotCompared(): void
    {
        $this->otherWrite('rotate');

        self::assertSame('', $this->save($this->uid, $this->change()));
        self::assertSame('typed value', $this->state()['value']);
    }

    /**
     * What a run holds does not reach the next one of the same DataHandler.
     */
    #[Test]
    public function aLaterRunWithoutARevisionIsNotCompared(): void
    {
        $dataHandler = GeneralUtility::makeInstance(DataHandler::class);
        self::assertSame('', $this->save($this->uid, ['description' => 'first run', 'opened_revision' => (string) $this->revision()], $dataHandler));
        $this->otherWrite('rotate');

        self::assertSame('', $this->save($this->uid, $this->change(), $dataHandler));
        self::assertSame('typed value', $this->state()['value']);
    }

    #[Test]
    #[DataProvider('invalidRevisions')]
    public function aRevisionThatIsNoneIsRefused(mixed $revision): void
    {
        $before = $this->state();

        self::assertStringContainsString(self::CHANGED, $this->save($this->uid, $this->change() + ['opened_revision' => $revision]));
        self::assertSame($before, $this->state());
    }

    /**
     * @return iterable<string, array{mixed}>
     */
    public static function invalidRevisions(): iterable
    {
        yield 'empty' => [''];
        yield 'text' => ['x'];
        yield 'negative' => ['-1'];
        yield 'an array' => [['0']];
    }

    #[Test]
    public function aRevisionThatIsNoPlainNumberIsRefused(): void
    {
        $before = $this->state();

        self::assertStringContainsString(self::CHANGED, $this->save($this->uid, $this->change() + ['opened_revision' => $this->revision() . '.0']));
        self::assertSame($before, $this->state());
    }

    /**
     * Another write lands inside the save. Its value stays, the typed one is
     * not stored, and the rest of the save is kept.
     */
    #[Test]
    #[DataProvider('moments')]
    public function aWriteDuringTheSaveKeepsItsValue(string $moment, bool $withRevision, string $value, string $message): void
    {
        $write = function (): void {
            $this->otherWrite('rotate');
        };
        if ($moment === 'beforeCheck') {
            CallbackDataHandlerHook::$beforeCheck = $write;
        } else {
            CallbackDataHandlerHook::$beforeWrite = $write;
        }

        $errors = $this->save($this->uid, $this->change() + ($withRevision ? ['opened_revision' => (string) $this->revision()] : []));

        self::assertStringContainsString($message, $errors);
        self::assertSame($message === '' ? 0 : 1, substr_count($errors, 'The vault secret was changed'), $errors);
        $state = $this->state();
        self::assertSame($value, $state['value']);
        self::assertSame('changed', $state['row']['description']);
    }

    /**
     * @return iterable<string, array{string, bool, string, string}>
     */
    public static function moments(): iterable
    {
        foreach (['before core checks the values' => 'beforeCheck', 'before core writes the row' => 'beforeWrite'] as $name => $moment) {
            yield $name => [$moment, true, 'other value', self::OVERTAKEN];
            yield $name . ', no revision' => [$moment, false, 'typed value', ''];
        }
    }

    /**
     * The other write read the groups before this save removed one, so it can
     * bring that group back. The editor learns that his change may not hold.
     */
    #[Test]
    #[DataProvider('momentsWithoutAValue')]
    public function aWriteDuringASaveWithoutAValueIsReported(string $moment, bool $withRevision): void
    {
        $write = function (): void {
            $this->otherWrite('rotate');
        };
        if ($moment === 'beforeCheck') {
            CallbackDataHandlerHook::$beforeCheck = $write;
        } else {
            CallbackDataHandlerHook::$beforeWrite = $write;
        }

        $errors = $this->save($this->uid, ['allowed_groups' => ''] + ($withRevision ? ['opened_revision' => (string) $this->revision()] : []));

        self::assertSame($withRevision ? 1 : 0, substr_count($errors, self::OVERTAKEN), $errors);
        self::assertSame('other value', $this->state()['value']);
    }

    /**
     * @return iterable<string, array{string, bool}>
     */
    public static function momentsWithoutAValue(): iterable
    {
        foreach (['before core checks the values' => 'beforeCheck', 'before core writes the row' => 'beforeWrite'] as $name => $moment) {
            yield $name => [$moment, true];
            yield $name . ', no revision' => [$moment, false];
        }
    }

    /**
     * A form can show a single field.
     *
     * @param string $field the only field shown, or an empty string for all
     */
    #[Test]
    #[DataProvider('forms')]
    public function aFormSubmitsTheRevisionItWasOpenedWith(string $field): void
    {
        $this->otherWrite('rotate');

        self::assertSame(1, preg_match('/<input type="hidden" name="data\\[tx_nrvault_secret\\]\\[' . $this->uid . '\\]\\[opened_revision\\]" value="(\\d+)"/', $this->form($field, $this->uid), $match));
        self::assertSame((string) $this->revision(), $match[1]);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function forms(): iterable
    {
        yield 'all fields' => [''];
        foreach (['identifier', 'secret_input', 'description', 'owner_uid', 'allowed_groups', 'write_groups', 'frontend_accessible', 'context', 'expires_at', 'scope_pid', 'metadata', 'hidden'] as $field) {
            yield $field => [$field];
        }
    }

    #[Test]
    public function aFormOfANewSecretSubmitsNoRevision(): void
    {
        self::assertStringNotContainsString('opened_revision', $this->form('', 0));
        self::assertSame('', $this->save('NEW1', ['pid' => 0, 'identifier' => 'new_secret', 'secret_input' => 'value', 'opened_revision' => '7']));
        self::assertSame('value', $this->get(VaultServiceInterface::class)->retrieve('new_secret'));
    }

    private function form(string $field, int $uid): string
    {
        /** @phpstan-ignore new.internalClass, method.internalClass */
        $request = new ServerRequest('https://localhost/typo3/record/edit', 'GET');
        /** @phpstan-ignore method.internalClass, classConstant.internal */
        $request = $request->withAttribute('applicationType', SystemEnvironmentBuilder::REQUESTTYPE_BE);
        /** @phpstan-ignore method.internalClass */
        $request = $request->withAttribute('route', new Route('/record/edit', ['packageName' => 'typo3/cms-backend']));
        $data    = GeneralUtility::makeInstance(FormDataCompiler::class)->compile(
            ['request' => $request, 'command' => $uid === 0 ? 'new' : 'edit', 'tableName' => self::TABLE, 'vanillaUid' => $uid],
            GeneralUtility::makeInstance(TcaDatabaseRecord::class),
        );
        $data['renderType'] = $field === '' ? 'fullRecordContainer' : 'listOfFieldsContainer';
        if ($field !== '') {
            $data['fieldListToRender'] = $field;
        }

        $html = $this->get(NodeFactory::class)->create($data)->render()['html'] ?? '';
        self::assertIsString($html);

        return $html;
    }

    /**
     * @return array<string, mixed>
     */
    private function change(): array
    {
        return ['description' => 'changed', 'allowed_groups' => '702,703', 'secret_input' => 'typed value'];
    }

    private function otherWrite(string $write): void
    {
        $vault = $this->get(VaultServiceInterface::class);
        match ($write) {
            'rotate'  => $vault->rotate('form_secret', 'other value'),
            'store'   => $vault->store('form_secret', 'other value'),
            'disable' => $vault->setEnabled('form_secret', false),
            'form'    => $this->save($this->uid, ['description' => 'other']),
            default   => $this->save($this->uid, ['allowed_groups' => '703']),
        };
    }

    /**
     * @param array<string, mixed> $values
     */
    private function save(int|string $id, array $values, ?DataHandler $dataHandler = null): string
    {
        $dataHandler ??= GeneralUtility::makeInstance(DataHandler::class);
        $dataHandler->start([self::TABLE => [$id => $values]], []);
        $dataHandler->process_datamap();

        /** @phpstan-ignore property.internal */
        return implode("\n", array_filter($dataHandler->errorLog, is_string(...)));
    }

    private function revision(): int
    {
        $revision = $this->state()['row']['revision'];
        self::assertIsNumeric($revision);

        return (int) $revision;
    }

    /**
     * @return array{row: array<string, mixed>, groups: list<int>, value: string|null, audit: int}
     */
    private function state(): array
    {
        $pool = $this->getConnectionPool();
        $row  = $pool->getConnectionForTable(self::TABLE)->executeQuery('SELECT * FROM ' . self::TABLE . ' WHERE identifier = ?', ['form_secret'])->fetchAssociative();
        self::assertIsArray($row);
        $groups = [];
        foreach ($pool->getConnectionForTable('tx_nrvault_secret_begroups_mm')->select(['uid_foreign'], 'tx_nrvault_secret_begroups_mm', ['uid_local' => $row['uid']], [], ['uid_foreign' => 'ASC'])->fetchFirstColumn() as $group) {
            self::assertIsNumeric($group);
            $groups[] = (int) $group;
        }

        $audit = $pool->getConnectionForTable('tx_nrvault_audit_log')->executeQuery("SELECT COUNT(*) FROM tx_nrvault_audit_log WHERE action <> 'read'")->fetchOne();
        self::assertIsNumeric($audit);
        // A disabled secret is not readable.
        $value = $this->get(VaultServiceInterface::class)->retrieve('form_secret');
        unset($row['read_count'], $row['last_read_at']);

        return [
            'row'    => $row,
            'groups' => $groups,
            'value'  => $value,
            'audit'  => (int) $audit,
        ];
    }
}
