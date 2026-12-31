<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Tests\Functional\Hook;

use Netresearch\NrVault\Audit\AuditLogFilter;
use Netresearch\NrVault\Audit\AuditLogServiceInterface;
use Netresearch\NrVault\Hook\FlexFormVaultHook;
use Netresearch\NrVault\Service\VaultServiceInterface;
use Netresearch\NrVault\Tests\Functional\AbstractVaultFunctionalTestCase;
use Netresearch\NrVault\Tests\Functional\VaultSecretInventoryTrait;
use Netresearch\NrVault\Utility\IdentifierValidator;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use TYPO3\CMS\Core\Database\Connection;
use TYPO3\CMS\Core\DataHandling\DataHandler;
use TYPO3\CMS\Core\Information\Typo3Version;
use TYPO3\CMS\Core\Localization\LanguageServiceFactory;
use TYPO3\CMS\Core\Schema\TcaSchemaFactory;
use TYPO3\CMS\Core\Utility\GeneralUtility;

use function count;

/**
 * A FlexForm vault field driven through a real DataHandler `copy` command.
 *
 * The FlexForm path duplicates the whole XML, so the copied record arrives in
 * the nested datamap pass with the source record's vault identifier sitting in
 * the `vDEF` node — the same shape a freshly typed secret has.
 */
#[CoversClass(FlexFormVaultHook::class)]
final class FlexFormDuplicationVaultSecretTest extends AbstractVaultFunctionalTestCase
{
    use VaultSecretInventoryTrait;

    private const DATA_STRUCTURE = '<T3DataStructure>
        <sheets>
            <sDEF>
                <ROOT>
                    <type>array</type>
                    <el>
                        <apiKey>
                            <label>API Key</label>
                            <config>
                                <type>input</type>
                                <renderType>vaultSecret</renderType>
                            </config>
                        </apiKey>
                    </el>
                </ROOT>
            </sDEF>
        </sheets>
    </T3DataStructure>';

    /**
     * A table without a `delete` column, so DataHandler removes its records for
     * good and the FlexForm delete path reaches the vault.
     */
    private const HARD_DELETE_TABLE = 'tx_nrvaulttest_flex';

    private const HARD_DELETE_COLUMN = 'settings';

    /** @var list<string> */
    protected array $testExtensionsToLoad = [
        'netresearch/nr-vault',
        __DIR__ . '/../Fixtures/Extensions/nr_vault_test',
    ];

    /** @var list<string> */
    protected array $coreExtensionsToLoad = [
        'backend',
        'frontend',
        'workspaces',
    ];

    protected ?string $backendUserFixture = __DIR__ . '/Fixtures/be_users.csv';

    protected function setUp(): void
    {
        parent::setUp();

        $this->importCSVDataSet(__DIR__ . '/Fixtures/pages.csv');
        $this->writeSiteConfiguration();
        $GLOBALS['LANG'] = $this->get(LanguageServiceFactory::class)->createFromUserPreferences(null);
        $this->registerDataStructure();
    }

    #[Test]
    public function copyingARecordGivesTheFlexFormFieldItsOwnSecret(): void
    {
        $plaintext = 'flexform-copy-' . bin2hex(random_bytes(8));

        $uid              = $this->createContentElement($plaintext);
        $sourceIdentifier = $this->fetchFlexIdentifier('tt_content', 'pi_flexform', $uid);
        self::assertTrue(IdentifierValidator::looksLikeVaultIdentifier($sourceIdentifier));

        $this->runDataHandler([], ['tt_content' => [$uid => ['copy' => 1]]]);

        $copyUid        = $this->findCopyUid($uid);
        $copyIdentifier = $this->fetchFlexIdentifier('tt_content', 'pi_flexform', $copyUid);
        $vaultService   = $this->get(VaultServiceInterface::class);

        self::assertSame(
            [
                'copyHasOwnIdentifier'       => true,
                'copyPlaintext'              => $plaintext,
                'activeSecrets'              => 2,
                'createAudits'               => 2,
                'secretsHoldingAnIdentifier' => 0,
            ],
            [
                'copyHasOwnIdentifier'       => $copyIdentifier !== '' && $copyIdentifier !== $sourceIdentifier,
                'copyPlaintext'              => $copyIdentifier === '' ? null : $vaultService->retrieve($copyIdentifier),
                'activeSecrets'              => count($this->activeSecretIdentifiers()),
                'createAudits'               => $this->countAuditRows('create'),
                'secretsHoldingAnIdentifier' => $this->countSecretsHoldingAVaultIdentifier(),
            ],
        );
    }

    /**
     * Localizing the record makes the translation a record whose FlexForm
     * column is not translatable: TYPO3 keeps its XML identical to the
     * default-language record's, identifiers included. Cloning the secrets into
     * it would fork the credential — rotating the default record would leave
     * the translation on the old secret — so the duplication must leave that
     * column alone and let the translation share the identifier.
     *
     * Asserted twice: directly after the localize command, and again after an
     * ordinary update of the default record, which is when core pushes the
     * default XML into every translation's data map.
     */
    #[Test]
    public function localizingARecordSharesTheFlexFormSecret(): void
    {
        $plaintext = 'flexform-localize-' . bin2hex(random_bytes(8));

        $uid              = $this->createContentElement($plaintext);
        $sourceIdentifier = $this->fetchFlexIdentifier('tt_content', 'pi_flexform', $uid);
        self::assertTrue(IdentifierValidator::looksLikeVaultIdentifier($sourceIdentifier));

        $this->runDataHandler([], ['tt_content' => [$uid => ['localize' => 1]]]);
        $translationUid = $this->findTranslationUid('tt_content', $uid);

        self::assertSame(
            $this->expectedSharedState($plaintext),
            $this->sharedStateOf($uid, $translationUid),
            'The translation must share the default record identifier right after localize',
        );

        $this->runDataHandler(['tt_content' => [$uid => ['header' => 'Changed header']]]);

        self::assertSame(
            $this->expectedSharedState($plaintext),
            $this->sharedStateOf($uid, $translationUid),
            'An ordinary update of the default record must leave the shared secret alone',
        );
    }

    /**
     * Rotating the secret on the default record: core pushes the submitted
     * value into the translation's data map, where it names the identifier the
     * translation shares with the default record.
     */
    #[Test]
    public function rotatingTheSharedFlexFormSecretOnTheDefaultRecordReachesTheTranslation(): void
    {
        $uid        = $this->createContentElement('flexform-shared-' . bin2hex(random_bytes(8)));
        $identifier = $this->fetchFlexIdentifier('tt_content', 'pi_flexform', $uid);
        $this->runDataHandler([], ['tt_content' => [$uid => ['localize' => 1]]]);
        $translationUid = $this->findTranslationUid('tt_content', $uid);
        $rotated        = 'flexform-rotated-' . bin2hex(random_bytes(8));

        $this->runDataHandler(['tt_content' => [$uid => ['pi_flexform' => ['data' => ['sDEF' => ['lDEF' => ['apiKey' => ['vDEF' => [
            'value' => $rotated, '_vault_identifier' => $identifier, '_vault_checksum' => 'checksum',
        ]]]]]]]]]);

        self::assertSame($identifier, $this->fetchFlexIdentifier('tt_content', 'pi_flexform', $uid));
        self::assertSame($identifier, $this->fetchFlexIdentifier('tt_content', 'pi_flexform', $translationUid), 'The translation keeps sharing the identifier');
        self::assertSame($rotated, $this->get(VaultServiceInterface::class)->retrieve($identifier));
    }

    /**
     * Clearing the shared secret on the default record: core writes the default
     * record first and then pushes the same clear to the translation, whose
     * comparison must use what the default record stored before the write, not
     * the already emptied XML.
     */
    #[Test]
    public function clearingTheSharedFlexFormSecretOnTheDefaultRecordIsNotRefusedForTheTranslation(): void
    {
        $uid        = $this->createContentElement('flexform-shared-' . bin2hex(random_bytes(8)));
        $identifier = $this->fetchFlexIdentifier('tt_content', 'pi_flexform', $uid);
        $this->runDataHandler([], ['tt_content' => [$uid => ['localize' => 1]]]);
        $translationUid = $this->findTranslationUid('tt_content', $uid);

        // runDataHandler() fails on any logged error, so a refusal of the pushed clear fails here.
        $this->runDataHandler(['tt_content' => [$uid => ['pi_flexform' => ['data' => ['sDEF' => ['lDEF' => ['apiKey' => ['vDEF' => [
            'value' => '', '_vault_identifier' => $identifier, '_vault_checksum' => '',
        ]]]]]]]]]);

        $vault = $this->get(VaultServiceInterface::class);

        self::assertNull($vault->retrieve($identifier), 'The cleared shared secret is deleted');
        $deletes = array_filter(
            $this->get(AuditLogServiceInterface::class)->query(AuditLogFilter::forSecret($identifier)),
            static fn ($entry): bool => $entry->action === 'delete' && $entry->success,
        );
        self::assertCount(1, $deletes, 'The secret is deleted once, not once per record');
        self::assertSame('', $this->fetchFlexIdentifier('tt_content', 'pi_flexform', $translationUid), 'The translation no longer points at it');
    }

    /**
     * A translation whose own column holds no identifier yet (it was created
     * before the default record got its secret) still receives the default
     * record's rotate: the identifier core pushes into it is the default
     * record's, as for a TCA field, and the translation ends up sharing it.
     */
    #[Test]
    public function aTranslationWithoutItsOwnIdentifierSharesTheDefaultRecordsOnRotate(): void
    {
        $uid        = $this->createContentElement('flexform-shared-' . bin2hex(random_bytes(8)));
        $identifier = $this->fetchFlexIdentifier('tt_content', 'pi_flexform', $uid);
        $this->runDataHandler([], ['tt_content' => [$uid => ['localize' => 1]]]);
        $translationUid = $this->findTranslationUid('tt_content', $uid);
        $this->getConnectionPool()->getConnectionForTable('tt_content')->update('tt_content', ['pi_flexform' => ''], ['uid' => $translationUid]);
        $rotated = 'flexform-rotated-' . bin2hex(random_bytes(8));

        $this->runDataHandler(['tt_content' => [$uid => ['pi_flexform' => ['data' => ['sDEF' => ['lDEF' => ['apiKey' => ['vDEF' => [
            'value' => $rotated, '_vault_identifier' => $identifier, '_vault_checksum' => 'checksum',
        ]]]]]]]]]);

        self::assertSame($identifier, $this->fetchFlexIdentifier('tt_content', 'pi_flexform', $translationUid), 'The translation shares the default record identifier');
        self::assertSame($rotated, $this->get(VaultServiceInterface::class)->retrieve($identifier));
    }

    /**
     * A hidden record is stored like any other: the comparison reads the
     * stored XML without the frontend restrictions.
     */
    #[Test]
    public function aHiddenRecordKeepsItsOwnIdentifierOnAnUntouchedSave(): void
    {
        $uid        = $this->createContentElement('flexform-hidden-' . bin2hex(random_bytes(8)));
        $identifier = $this->fetchFlexIdentifier('tt_content', 'pi_flexform', $uid);
        $this->getConnectionPool()->getConnectionForTable('tt_content')->update('tt_content', ['hidden' => 1], ['uid' => $uid]);

        $this->runDataHandler(['tt_content' => [$uid => ['pi_flexform' => ['data' => ['sDEF' => ['lDEF' => ['apiKey' => ['vDEF' => [
            'value' => '', '_vault_identifier' => $identifier, '_vault_checksum' => 'checksum',
        ]]]]]]]]]);

        self::assertSame($identifier, $this->fetchFlexIdentifier('tt_content', 'pi_flexform', $uid));
    }

    /**
     * A translation shares the default-language record's FlexForm secret, so
     * hard-deleting the translation must leave that secret — and the default
     * record's credential — intact. The identifier sits inside the serialised
     * XML, where no equality comparison can find it, so the delete guard has to
     * search the other records for it.
     *
     * Driven against a fixture table without a `delete` column: `tt_content`
     * soft-deletes, and the FlexForm delete path only reaches the vault on a
     * hard delete.
     */
    #[Test]
    public function hardDeletingATranslationKeepsTheSharedFlexFormSecret(): void
    {
        $plaintext = 'flexform-delete-' . bin2hex(random_bytes(8));

        $uid = $this->createFlexRecord($plaintext);
        $this->runDataHandler([], [self::HARD_DELETE_TABLE => [$uid => ['localize' => 1]]]);
        $translationUid = $this->findTranslationUid(self::HARD_DELETE_TABLE, $uid);

        $identifier = $this->fetchFlexIdentifier(self::HARD_DELETE_TABLE, self::HARD_DELETE_COLUMN, $uid);
        self::assertSame(
            $identifier,
            $this->fetchFlexIdentifier(self::HARD_DELETE_TABLE, self::HARD_DELETE_COLUMN, $translationUid),
            'The translation must share the default record identifier',
        );

        $this->runDataHandler([], [self::HARD_DELETE_TABLE => [$translationUid => ['delete' => 1]]]);

        $vaultService = $this->get(VaultServiceInterface::class);

        self::assertSame(
            [
                'defaultPlaintext'  => $plaintext,
                'secretStillExists' => true,
                'activeSecrets'     => 1,
            ],
            [
                'defaultPlaintext'  => $vaultService->retrieve($identifier),
                'secretStillExists' => $vaultService->exists($identifier),
                'activeSecrets'     => count($this->activeSecretIdentifiers()),
            ],
        );

        // The guard must be able to answer the other way: once no other record
        // references the secret, deleting the last one does remove it.
        $this->runDataHandler([], [self::HARD_DELETE_TABLE => [$uid => ['delete' => 1]]]);

        self::assertSame([], $this->activeSecretIdentifiers());
    }

    /**
     * A table without `versioningWS` has no `t3ver_oid` column: an unchanged
     * save, a rotate and a clear on its default record must not fail on it.
     */
    #[Test]
    public function aTableWithoutWorkspaceSupportSavesRotatesAndClearsTheSharedColumn(): void
    {
        $plaintext  = 'flexform-plain-' . bin2hex(random_bytes(8));
        $uid        = $this->createFlexRecord($plaintext);
        $identifier = $this->fetchFlexIdentifier(self::HARD_DELETE_TABLE, self::HARD_DELETE_COLUMN, $uid);
        $save       = fn (string $value, string $checksum) => $this->runDataHandler([self::HARD_DELETE_TABLE => [$uid => [self::HARD_DELETE_COLUMN => ['data' => ['sDEF' => ['lDEF' => ['apiKey' => ['vDEF' => [
            'value' => $value, '_vault_identifier' => $identifier, '_vault_checksum' => $checksum,
        ]]]]]]]]]);
        $vault = $this->get(VaultServiceInterface::class);

        $save('', 'checksum');
        self::assertSame($identifier, $this->fetchFlexIdentifier(self::HARD_DELETE_TABLE, self::HARD_DELETE_COLUMN, $uid), 'An unchanged save keeps the identifier');

        $rotated = 'flexform-rotated-' . bin2hex(random_bytes(8));
        $save($rotated, 'checksum');
        self::assertSame($rotated, $vault->retrieve($identifier), 'The rotate is stored');

        $save('', '');
        self::assertNull($vault->retrieve($identifier), 'The clear deletes the secret');
    }

    /**
     * Only the positions the data structure configures with renderType
     * `vaultSecret` get a clone. An identifier of an existing secret in an
     * ordinary element is content the copy keeps verbatim: cloning it would hand
     * the copy a secret it does not own and overwrite the field's value, and the
     * delete path, which only selects configured positions, would never remove
     * that clone again (#472).
     *
     * Two section items carry distinct tokens, so each section position has to
     * be addressed by its own index rather than by its element name.
     */
    #[Test]
    public function copyingClonesOnlyConfiguredVaultSecretPositions(): void
    {
        $vault       = $this->get(VaultServiceInterface::class);
        $plaintexts  = [];
        $identifiers = [];
        foreach (['apiKey', 'firstToken', 'secondToken', 'note', 'url'] as $name) {
            $identifiers[$name] = $this->generateUuidV7();
            $plaintexts[$name]  = $name . '-' . bin2hex(random_bytes(8));
            $vault->store($identifiers[$name], $plaintexts[$name], ['source' => 'test']);
        }

        $section = static fn (string $index, string $token, string $url): string => '<section index="' . $index . '"><itemType index="endpoint"><el index="el">'
            . '<field index="token"><value index="vDEF">' . $token . '</value></field>'
            . '<field index="url"><value index="vDEF">' . $url . '</value></field>'
            . '</el></itemType></section>';
        $xml = '<T3FlexForms><data><sheet index="sDEF"><language index="lDEF">'
            . '<field index="apiKey"><value index="vDEF">' . $identifiers['apiKey'] . '</value></field>'
            . '<field index="note"><value index="vDEF">' . $identifiers['note'] . '</value></field>'
            . '<field index="endpoints"><el index="el">'
            . $section('1', $identifiers['firstToken'], $identifiers['url'])
            . $section('2', $identifiers['secondToken'], $identifiers['url'])
            . '</el></field>'
            . '</language></sheet></data></T3FlexForms>';

        $connection = $this->getConnectionPool()->getConnectionForTable(self::HARD_DELETE_TABLE);
        $connection->insert(
            self::HARD_DELETE_TABLE,
            ['pid' => 1, 'title' => 'FlexForm copy positions', self::HARD_DELETE_COLUMN => $xml],
        );
        $uid = (int) $connection->lastInsertId();

        $this->runDataHandler([], [self::HARD_DELETE_TABLE => [$uid => ['copy' => 1]]]);

        $copyXml = $connection->fetchOne(
            'SELECT ' . self::HARD_DELETE_COLUMN . ' FROM ' . self::HARD_DELETE_TABLE . ' WHERE uid <> ?',
            [$uid],
        );
        self::assertIsString($copyXml, 'DataHandler must have created the copy');
        $copy = GeneralUtility::xml2arrayProcess($copyXml);
        self::assertIsArray($copy);

        $lDef   = ['data', 'sDEF', 'lDEF'];
        $item   = static fn (string $index, string $field): array => [...$lDef, 'endpoints', 'el', $index, 'endpoint', 'el', $field, 'vDEF'];
        $copied = [
            'apiKey'      => $this->flexValueAtPath($copy, [...$lDef, 'apiKey', 'vDEF']),
            'firstToken'  => $this->flexValueAtPath($copy, $item('1', 'token')),
            'secondToken' => $this->flexValueAtPath($copy, $item('2', 'token')),
            'note'        => $this->flexValueAtPath($copy, [...$lDef, 'note', 'vDEF']),
            'firstUrl'    => $this->flexValueAtPath($copy, $item('1', 'url')),
            'secondUrl'   => $this->flexValueAtPath($copy, $item('2', 'url')),
        ];

        self::assertSame(
            [
                'note'      => $identifiers['note'],
                'firstUrl'  => $identifiers['url'],
                'secondUrl' => $identifiers['url'],
            ],
            ['note' => $copied['note'], 'firstUrl' => $copied['firstUrl'], 'secondUrl' => $copied['secondUrl']],
            'Ordinary elements must keep their content verbatim.',
        );

        foreach (['apiKey', 'firstToken', 'secondToken'] as $name) {
            self::assertNotSame($identifiers[$name], $copied[$name], $name . ' must reference a clone of its own.');
            self::assertSame($plaintexts[$name], $vault->retrieve($copied[$name]), $name . ' must clone its own source secret.');
        }

        self::assertCount(
            8,
            $this->activeSecretIdentifiers(),
            'Five seeded secrets plus one clone for each of the three configured positions.',
        );
    }

    /**
     * A rotate, a clear and an untouched save of the FlexForm field each
     * submit an identifier. One that is another record's identifier rotates
     * nothing, deletes nothing and is not written into this record's XML.
     *
     * @return iterable<string, array{array<string, string>}>
     */
    public static function foreignIdentifierSubmissions(): iterable
    {
        yield 'rotate' => [['value' => 'hijacked', '_vault_checksum' => 'checksum']];
        yield 'clear' => [['value' => '', '_vault_checksum' => '']];
        yield 'untouched save' => [['value' => '', '_vault_checksum' => 'checksum']];
    }

    /**
     * @param array<string, string> $submission
     */
    #[Test]
    #[DataProvider('foreignIdentifierSubmissions')]
    public function aFlexFormWriteSubmittingAnotherRecordsIdentifierChangesNothing(array $submission): void
    {
        $foreignValue = 'foreign-' . bin2hex(random_bytes(8));
        $ownValue     = 'own-' . bin2hex(random_bytes(8));
        $foreignUid   = $this->createContentElement($foreignValue);
        $foreignId    = $this->fetchFlexIdentifier('tt_content', 'pi_flexform', $foreignUid);
        $ownUid       = $this->createContentElement($ownValue);
        $ownId        = $this->fetchFlexIdentifier('tt_content', 'pi_flexform', $ownUid);

        $dataHandler = GeneralUtility::makeInstance(DataHandler::class);
        $dataHandler->start(['tt_content' => [$ownUid => ['pi_flexform' => ['data' => ['sDEF' => ['lDEF' => ['apiKey' => ['vDEF' => $submission + ['_vault_identifier' => $foreignId]]]]]]]]], []);
        $dataHandler->process_datamap();

        $vault = $this->get(VaultServiceInterface::class);
        self::assertSame($foreignValue, $vault->retrieve($foreignId), "The other record's secret is neither rotated nor deleted");
        self::assertSame($foreignId, $this->fetchFlexIdentifier('tt_content', 'pi_flexform', $foreignUid), 'The other record keeps its identifier');
        self::assertSame($ownId, $this->fetchFlexIdentifier('tt_content', 'pi_flexform', $ownUid), 'The record keeps its own identifier');
        self::assertSame($ownValue, $vault->retrieve($ownId), 'Its own secret is not touched either');
    }

    /**
     * The parent a translation shares its column with comes from the stored
     * row. A pointer submitted with the write must not make another record's
     * identifier pass the comparison.
     */
    #[Test]
    public function aSubmittedParentPointerDoesNotChooseTheRecordTheIdentifierIsComparedWith(): void
    {
        $foreignValue = 'foreign-' . bin2hex(random_bytes(8));
        $foreignUid   = $this->createContentElement($foreignValue);
        $foreignId    = $this->fetchFlexIdentifier('tt_content', 'pi_flexform', $foreignUid);
        $ownValue     = 'own-' . bin2hex(random_bytes(8));
        $ownUid       = $this->createContentElement($ownValue);
        $ownId        = $this->fetchFlexIdentifier('tt_content', 'pi_flexform', $ownUid);

        $dataHandler = GeneralUtility::makeInstance(DataHandler::class);
        $dataHandler->start(['tt_content' => [$ownUid => [
            'l18n_parent' => $foreignUid,
            'pi_flexform' => ['data' => ['sDEF' => ['lDEF' => ['apiKey' => ['vDEF' => [
                'value' => 'hijacked', '_vault_identifier' => $foreignId, '_vault_checksum' => 'checksum',
            ]]]]]],
        ]]], []);
        $dataHandler->process_datamap();

        $vault = $this->get(VaultServiceInterface::class);
        self::assertSame($foreignValue, $vault->retrieve($foreignId), "The other record's secret is not rotated");
        self::assertSame($ownId, $this->fetchFlexIdentifier('tt_content', 'pi_flexform', $ownUid), 'The record keeps its own identifier');
        self::assertSame($ownValue, $vault->retrieve($ownId));
    }

    /**
     * A stored parent pointer redirects the comparison only for a record in a
     * translation language.
     */
    #[Test]
    public function aStoredParentPointerOfADefaultLanguageRecordRedirectsNothing(): void
    {
        $foreignUid = $this->createContentElement('foreign-' . bin2hex(random_bytes(8)));
        $foreignId  = $this->fetchFlexIdentifier('tt_content', 'pi_flexform', $foreignUid);
        $ownUid     = $this->createContentElement('own-' . bin2hex(random_bytes(8)));
        $ownId      = $this->fetchFlexIdentifier('tt_content', 'pi_flexform', $ownUid);
        $this->getConnectionPool()->getConnectionForTable('tt_content')->update('tt_content', ['l18n_parent' => $foreignUid], ['uid' => $ownUid]);

        $dataHandler = GeneralUtility::makeInstance(DataHandler::class);
        $dataHandler->start(['tt_content' => [$ownUid => ['pi_flexform' => ['data' => ['sDEF' => ['lDEF' => ['apiKey' => ['vDEF' => [
            'value' => 'hijacked', '_vault_identifier' => $foreignId, '_vault_checksum' => 'checksum',
        ]]]]]]]]], []);
        $dataHandler->process_datamap();

        self::assertNotSame('hijacked', $this->get(VaultServiceInterface::class)->retrieve($foreignId));
        self::assertSame($ownId, $this->fetchFlexIdentifier('tt_content', 'pi_flexform', $ownUid));
    }

    /**
     * A column whose stored XML cannot be read is left out of the write, and
     * the editor is told: the DataHandler log gets an error entry (the flash
     * message goes with it).
     */
    #[Test]
    public function anUnreadableStoredFlexFormIsLoggedAndTheColumnIsNotWritten(): void
    {
        $uid        = $this->createContentElement('flexform-broken-' . bin2hex(random_bytes(8)));
        $identifier = $this->fetchFlexIdentifier('tt_content', 'pi_flexform', $uid);
        $connection = $this->getConnectionPool()->getConnectionForTable('tt_content');
        $broken     = '<T3FlexForms><data><sheet';
        $connection->update('tt_content', ['pi_flexform' => $broken], ['uid' => $uid]);

        $dataHandler = GeneralUtility::makeInstance(DataHandler::class);
        $dataHandler->start(['tt_content' => [$uid => ['pi_flexform' => ['data' => ['sDEF' => ['lDEF' => ['apiKey' => ['vDEF' => [
            'value' => 'rotated', '_vault_identifier' => $identifier, '_vault_checksum' => 'checksum',
        ]]]]]]]]], []);
        $dataHandler->process_datamap();

        self::assertSame($broken, $connection->fetchOne('SELECT pi_flexform FROM tt_content WHERE uid = ?', [$uid]), 'The column is not written');
        $details = $this->getConnectionPool()->getConnectionForTable('sys_log')->fetchFirstColumn('SELECT details FROM sys_log WHERE error > 0');
        self::assertNotSame([], array_filter($details, static fn ($line): bool => is_string($line) && str_contains($line, 'stored value could not be read')), 'The editor gets an error entry for the dropped column');
    }

    /**
     * A first secret names no identifier, but the column is written back onto
     * the stored XML: where that cannot be read, neither the column nor the
     * vault changes.
     */
    #[Test]
    public function aFirstSecretOnARecordWithUnreadableStoredXmlChangesNothing(): void
    {
        $uid        = $this->createContentElement('flexform-first-' . bin2hex(random_bytes(8)));
        $connection = $this->getConnectionPool()->getConnectionForTable('tt_content');
        $broken     = '<T3FlexForms><data><sheet';
        $connection->update('tt_content', ['pi_flexform' => $broken], ['uid' => $uid]);
        $secretsBefore = count($this->activeSecretIdentifiers());

        $dataHandler = GeneralUtility::makeInstance(DataHandler::class);
        $dataHandler->start(['tt_content' => [$uid => ['pi_flexform' => ['data' => ['sDEF' => ['lDEF' => ['apiKey' => ['vDEF' => [
            'value' => 'first-' . bin2hex(random_bytes(8)), '_vault_identifier' => '', '_vault_checksum' => '',
        ]]]]]]]]], []);
        $dataHandler->process_datamap();

        self::assertSame($broken, $connection->fetchOne('SELECT pi_flexform FROM tt_content WHERE uid = ?', [$uid]), 'The column is not written');
        self::assertCount($secretsBefore, $this->activeSecretIdentifiers(), 'No secret is created');
    }

    /**
     * What the default records stored before their writes belongs to one data
     * map run. A second run on the same DataHandler compares with the state
     * that run finds.
     */
    #[Test]
    public function aSecondRunOnTheSameDataHandlerComparesWithItsOwnStoredState(): void
    {
        $uid        = $this->createContentElement('flexform-shared-' . bin2hex(random_bytes(8)));
        $identifier = $this->fetchFlexIdentifier('tt_content', 'pi_flexform', $uid);
        $this->runDataHandler([], ['tt_content' => [$uid => ['localize' => 1]]]);
        $translationUid = $this->findTranslationUid('tt_content', $uid);
        $otherUid       = $this->createContentElement('flexform-other-' . bin2hex(random_bytes(8)));
        $otherId        = $this->fetchFlexIdentifier('tt_content', 'pi_flexform', $otherUid);

        $dataHandler = GeneralUtility::makeInstance(DataHandler::class);
        $dataHandler->start(['tt_content' => [$uid => ['pi_flexform' => ['data' => ['sDEF' => ['lDEF' => ['apiKey' => ['vDEF' => [
            'value' => 'first-' . bin2hex(random_bytes(8)), '_vault_identifier' => $identifier, '_vault_checksum' => 'checksum',
        ]]]]]]]]], []);
        $dataHandler->process_datamap();

        // Between the runs both records come to hold another secret, which its
        // record gives up.
        $connection = $this->getConnectionPool()->getConnectionForTable('tt_content');
        $connection->update('tt_content', ['pi_flexform' => ''], ['uid' => $otherUid]);
        foreach ([$uid, $translationUid] as $recordUid) {
            $xml = $connection->fetchOne('SELECT pi_flexform FROM tt_content WHERE uid = ?', [$recordUid]);
            self::assertIsString($xml);
            $connection->update('tt_content', ['pi_flexform' => str_replace($identifier, $otherId, $xml)], ['uid' => $recordUid]);
        }

        $errorsBefore = $this->errorCount();
        $second       = 'second-' . bin2hex(random_bytes(8));
        $dataHandler->start(['tt_content' => [$uid => ['pi_flexform' => ['data' => ['sDEF' => ['lDEF' => ['apiKey' => ['vDEF' => [
            'value' => $second, '_vault_identifier' => $otherId, '_vault_checksum' => 'checksum',
        ]]]]]]]]], []);
        $dataHandler->process_datamap();

        self::assertSame($errorsBefore, $this->errorCount(), 'The translation is not refused against the first run state');
        self::assertSame($second, $this->get(VaultServiceInterface::class)->retrieve($otherId));
    }

    /**
     * In a workspace the default record is submitted by its version uid, while
     * the translation's pointer names the live record: the value pushed to the
     * translation is compared with what the version held before the write, and
     * is not refused as another record's identifier. The clear itself is
     * refused in a workspace, as the live record holds the secret (#604).
     */
    #[Test]
    public function aSharedClearSubmittedByTheDefaultRecordsVersionIsNotRefusedForTheTranslation(): void
    {
        $this->importCSVDataSet(__DIR__ . '/../Task/Fixtures/sys_workspace.csv');
        $uid        = $this->createContentElement('flexform-shared-' . bin2hex(random_bytes(8)));
        $identifier = $this->fetchFlexIdentifier('tt_content', 'pi_flexform', $uid);
        $this->runDataHandler([], ['tt_content' => [$uid => ['localize' => 1]]]);
        $this->findTranslationUid('tt_content', $uid);

        $GLOBALS['BE_USER']->setWorkspace(1);
        $dataHandler = GeneralUtility::makeInstance(DataHandler::class);
        $dataHandler->start(['tt_content' => [$uid => ['header' => 'Draft']]], []);
        $dataHandler->process_datamap();
        $versionUid     = $this->versionUid($uid);
        $refusalsBefore = $this->foreignIdentifierRefusals();

        $dataHandler = GeneralUtility::makeInstance(DataHandler::class);
        $dataHandler->start(['tt_content' => [$versionUid => ['pi_flexform' => ['data' => ['sDEF' => ['lDEF' => ['apiKey' => ['vDEF' => [
            'value' => '', '_vault_identifier' => $identifier, '_vault_checksum' => '',
        ]]]]]]]]], []);
        $dataHandler->process_datamap();
        $GLOBALS['BE_USER']->setWorkspace(0);

        self::assertSame($refusalsBefore, $this->foreignIdentifierRefusals(), 'The value pushed to the translation is not refused as a foreign identifier');
    }

    /**
     * In a workspace the identifier is compared with the XML of the record's
     * own version: an untouched save of the version's own secret passes, and
     * another record's identifier is refused.
     */
    #[Test]
    public function aWorkspaceFlexFormWriteIsComparedWithTheRecordsOwnVersion(): void
    {
        $this->importCSVDataSet(__DIR__ . '/../Task/Fixtures/sys_workspace.csv');
        $foreignValue = 'foreign-' . bin2hex(random_bytes(8));
        $foreignId    = $this->fetchFlexIdentifier('tt_content', 'pi_flexform', $this->createContentElement($foreignValue));
        $ownValue     = 'own-' . bin2hex(random_bytes(8));
        $liveUid      = $this->createContentElement($ownValue);
        $ownId        = $this->fetchFlexIdentifier('tt_content', 'pi_flexform', $liveUid);
        $ciphertext   = $this->ciphertextOf($ownId);

        // The version created by this write carries the live XML, so it holds the live identifier.
        $GLOBALS['BE_USER']->setWorkspace(1);
        $dataHandler = GeneralUtility::makeInstance(DataHandler::class);
        $dataHandler->start(['tt_content' => [$liveUid => ['header' => 'Draft']]], []);
        $dataHandler->process_datamap();
        $versionUid = $this->versionUid($liveUid);
        self::assertSame($ownId, $this->fetchFlexIdentifier('tt_content', 'pi_flexform', $versionUid), 'The version holds the live identifier');

        // Give the version a secret of its own, as a version that rotated one does.
        $versionOwnId      = $this->fetchFlexIdentifier('tt_content', 'pi_flexform', $this->createContentElement('version-' . bin2hex(random_bytes(8))));
        $versionCiphertext = $this->ciphertextOf($versionOwnId);
        $connection        = $this->getConnectionPool()->getConnectionForTable('tt_content');
        $versionXml        = $connection->fetchOne('SELECT pi_flexform FROM tt_content WHERE uid = ?', [$versionUid]);
        self::assertIsString($versionXml);
        $connection->update('tt_content', ['pi_flexform' => str_replace($ownId, $versionOwnId, $versionXml)], ['uid' => $versionUid]);
        $errorsBefore = $this->errorCount();

        $this->writeApiKey($liveUid, ['value' => '', '_vault_identifier' => $versionOwnId, '_vault_checksum' => 'checksum']);
        self::assertSame($errorsBefore, $this->errorCount(), "An untouched save naming the version's own identifier is not refused");

        $this->writeApiKey($liveUid, ['value' => 'hijacked', '_vault_identifier' => $ownId, '_vault_checksum' => 'checksum']);
        self::assertSame($errorsBefore + 1, $this->errorCount(), "The live identifier is not the version's own and is refused");

        $this->writeApiKey($liveUid, ['value' => 'hijacked', '_vault_identifier' => $foreignId, '_vault_checksum' => 'checksum']);
        $GLOBALS['BE_USER']->setWorkspace(0);

        self::assertSame($errorsBefore + 2, $this->errorCount(), 'The foreign identifier is refused with an error');
        $vault = $this->get(VaultServiceInterface::class);
        self::assertSame($foreignValue, $vault->retrieve($foreignId), "The other record's secret is not rotated");
        self::assertSame($versionOwnId, $this->fetchFlexIdentifier('tt_content', 'pi_flexform', $versionUid), 'The version keeps the identifier it stores');
        self::assertSame($ciphertext, $this->ciphertextOf($ownId), 'The live secret is not rotated');
        self::assertSame($versionCiphertext, $this->ciphertextOf($versionOwnId), 'The version secret is not rotated');
    }

    /**
     * A record of the hard-deleting fixture table whose FlexForm column holds
     * one vault secret.
     */
    private function createFlexRecord(string $plaintext): int
    {
        $this->runDataHandler([
            self::HARD_DELETE_TABLE => [
                'NEW1' => [
                    'pid'                    => 1,
                    'title'                  => 'FlexForm vault source',
                    self::HARD_DELETE_COLUMN => [
                        'data' => [
                            'sDEF' => [
                                'lDEF' => [
                                    'apiKey' => [
                                        'vDEF' => [
                                            'value'             => $plaintext,
                                            '_vault_identifier' => '',
                                        ],
                                    ],
                                ],
                            ],
                        ],
                    ],
                ],
            ],
        ]);

        $queryBuilder = $this->getConnectionPool()->getQueryBuilderForTable(self::HARD_DELETE_TABLE);
        $queryBuilder->getRestrictions()->removeAll();

        return (int) $queryBuilder
            ->select('uid')
            ->from(self::HARD_DELETE_TABLE)
            ->orderBy('uid', 'DESC')
            ->setMaxResults(1)
            ->executeQuery()
            ->fetchOne();
    }

    /**
     * The state a sound shared FlexForm column leaves behind: one secret, one
     * `create` audit entry, both records resolving to the same plaintext
     * through the same identifier, and no secret holding a vault identifier as
     * its value.
     *
     * @return array<string, bool|int|string|null>
     */
    private function expectedSharedState(string $plaintext): array
    {
        return [
            'defaultPlaintext'                      => $plaintext,
            'translationPlaintext'                  => $plaintext,
            'translationSharesTheDefaultIdentifier' => true,
            'activeSecrets'                         => 1,
            'createAudits'                          => 1,
            'secretsHoldingAnIdentifier'            => 0,
        ];
    }

    /**
     * @return array<string, bool|int|string|null>
     */
    private function sharedStateOf(int $uid, int $translationUid): array
    {
        $defaultIdentifier     = $this->fetchFlexIdentifier('tt_content', 'pi_flexform', $uid);
        $translationIdentifier = $this->fetchFlexIdentifier('tt_content', 'pi_flexform', $translationUid);
        $vaultService          = $this->get(VaultServiceInterface::class);

        return [
            'defaultPlaintext'                      => $defaultIdentifier === '' ? null : $vaultService->retrieve($defaultIdentifier),
            'translationPlaintext'                  => $translationIdentifier === '' ? null : $vaultService->retrieve($translationIdentifier),
            'translationSharesTheDefaultIdentifier' => $translationIdentifier === $defaultIdentifier,
            'activeSecrets'                         => count($this->activeSecretIdentifiers()),
            'createAudits'                          => $this->countAuditRows('create'),
            'secretsHoldingAnIdentifier'            => $this->countSecretsHoldingAVaultIdentifier(),
        ];
    }

    private function findTranslationUid(string $table, int $sourceUid): int
    {
        /** @var array<string, array{ctrl?: array{transOrigPointerField?: string}}> $tca */
        $tca         = $GLOBALS['TCA'] ?? [];
        $parentField = $tca[$table]['ctrl']['transOrigPointerField'] ?? '';
        self::assertIsString($parentField);
        self::assertNotSame('', $parentField);

        $queryBuilder = $this->getConnectionPool()->getQueryBuilderForTable($table);
        $queryBuilder->getRestrictions()->removeAll();

        $uids = $queryBuilder
            ->select('uid')
            ->from($table)
            ->where($queryBuilder->expr()->eq($parentField, $queryBuilder->createNamedParameter($sourceUid, Connection::PARAM_INT)))
            ->executeQuery()
            ->fetchFirstColumn();
        self::assertCount(1, $uids, 'DataHandler must have created exactly one translation');

        return (int) $uids[0];
    }

    /**
     * A site with a second language, which `localize` needs to resolve the
     * target language at all.
     */
    private function writeSiteConfiguration(): void
    {
        $path = $this->instancePath . '/typo3conf/sites/testsite';
        GeneralUtility::mkdir_deep($path);
        file_put_contents($path . '/config.yaml', <<<'YAML'
            rootPageId: 1
            base: /
            languages:
              - title: English
                enabled: true
                languageId: 0
                base: /
                locale: en_US.UTF-8
                flag: us
              - title: German
                enabled: true
                languageId: 1
                base: /de/
                locale: de_DE.UTF-8
                flag: de
            YAML);
    }

    /**
     * @param array<string, string> $value
     */
    private function writeApiKey(int $uid, array $value): void
    {
        $dataHandler = GeneralUtility::makeInstance(DataHandler::class);
        $dataHandler->start(['tt_content' => [$uid => ['pi_flexform' => ['data' => ['sDEF' => ['lDEF' => ['apiKey' => ['vDEF' => $value]]]]]]]], []);
        $dataHandler->process_datamap();
    }

    private function ciphertextOf(string $identifier): string
    {
        $queryBuilder = $this->getConnectionPool()->getQueryBuilderForTable('tx_nrvault_secret');
        $queryBuilder->getRestrictions()->removeAll();
        $value = $queryBuilder->select('encrypted_value')->from('tx_nrvault_secret')->where(
            $queryBuilder->expr()->eq('identifier', $queryBuilder->createNamedParameter($identifier)),
        )->executeQuery()->fetchOne();

        if (is_resource($value)) {
            return (string) stream_get_contents($value);
        }

        self::assertIsString($value, 'Secret ' . $identifier . ' not found');

        return $value;
    }

    private function versionUid(int $liveUid): int
    {
        $queryBuilder = $this->getConnectionPool()->getQueryBuilderForTable('tt_content');
        $queryBuilder->getRestrictions()->removeAll();
        $uid = $queryBuilder->select('uid')->from('tt_content')->where(
            $queryBuilder->expr()->eq('t3ver_oid', $queryBuilder->createNamedParameter($liveUid, Connection::PARAM_INT)),
            $queryBuilder->expr()->eq('t3ver_wsid', $queryBuilder->createNamedParameter(1, Connection::PARAM_INT)),
        )->executeQuery()->fetchOne();
        self::assertNotFalse($uid, 'The workspace save must have created a version');

        return (int) $uid;
    }

    private function foreignIdentifierRefusals(): int
    {
        $queryBuilder = $this->getConnectionPool()->getQueryBuilderForTable('sys_log');

        return (int) $queryBuilder->count('uid')->from('sys_log')->where(
            $queryBuilder->expr()->gt('error', $queryBuilder->createNamedParameter(0, Connection::PARAM_INT)),
            $queryBuilder->expr()->like('details', $queryBuilder->createNamedParameter('%does not belong to this record%')),
        )->executeQuery()->fetchOne();
    }

    private function errorCount(): int
    {
        $queryBuilder = $this->getConnectionPool()->getQueryBuilderForTable('sys_log');

        return (int) $queryBuilder->count('uid')->from('sys_log')->where($queryBuilder->expr()->gt('error', $queryBuilder->createNamedParameter(0, Connection::PARAM_INT)))->executeQuery()->fetchOne();
    }

    private function createContentElement(string $plaintext): int
    {
        $this->runDataHandler([
            'tt_content' => [
                'NEW1' => [
                    'pid'         => 1,
                    'header'      => 'FlexForm vault source',
                    'CType'       => 'text',
                    'pi_flexform' => [
                        'data' => [
                            'sDEF' => [
                                'lDEF' => [
                                    'apiKey' => [
                                        'vDEF' => [
                                            'value'             => $plaintext,
                                            '_vault_identifier' => '',
                                        ],
                                    ],
                                ],
                            ],
                        ],
                    ],
                ],
            ],
        ]);

        $queryBuilder = $this->getConnectionPool()->getQueryBuilderForTable('tt_content');
        $queryBuilder->getRestrictions()->removeAll();

        return (int) $queryBuilder
            ->select('uid')
            ->from('tt_content')
            ->orderBy('uid', 'DESC')
            ->setMaxResults(1)
            ->executeQuery()
            ->fetchOne();
    }

    /**
     * @param array<string, array<int|string, array<string, mixed>>> $data
     * @param array<string, array<int, array<string, mixed>>>        $commands
     */
    private function runDataHandler(array $data, array $commands = []): void
    {
        $dataHandler = GeneralUtility::makeInstance(DataHandler::class);
        $dataHandler->start($data, $commands);
        $dataHandler->process_datamap();
        $dataHandler->process_cmdmap();

        $queryBuilder = $this->getConnectionPool()->getQueryBuilderForTable('sys_log');
        $errors       = $queryBuilder
            ->select('details', 'log_data')
            ->from('sys_log')
            ->where($queryBuilder->expr()->gt('error', $queryBuilder->createNamedParameter(0, Connection::PARAM_INT)))
            ->executeQuery()
            ->fetchAllAssociative();

        self::assertSame([], $errors, 'DataHandler logged errors: ' . json_encode($errors, JSON_THROW_ON_ERROR));
    }

    /**
     * The single vault identifier stored in a record's FlexForm XML.
     */
    private function fetchFlexIdentifier(string $table, string $column, int $uid): string
    {
        $queryBuilder = $this->getConnectionPool()->getQueryBuilderForTable($table);
        $queryBuilder->getRestrictions()->removeAll();

        $xml = $queryBuilder
            ->select($column)
            ->from($table)
            ->where($queryBuilder->expr()->eq('uid', $queryBuilder->createNamedParameter($uid, Connection::PARAM_INT)))
            ->executeQuery()
            ->fetchOne();
        self::assertIsString($xml, 'Record ' . $table . ':' . $uid . ' not found');

        $parsed = GeneralUtility::xml2array($xml);
        self::assertIsArray($parsed);

        return $this->flexValueAtPath($parsed, ['data', 'sDEF', 'lDEF', 'apiKey', 'vDEF']);
    }

    /**
     * The string value a parsed FlexForm holds at the given path of keys.
     *
     * @param array<array-key, mixed> $node
     * @param list<string>            $path
     */
    private function flexValueAtPath(array $node, array $path): string
    {
        $current = $node;

        foreach ($path as $key) {
            self::assertIsArray($current);
            self::assertArrayHasKey($key, $current);
            $current = $current[$key];
        }

        self::assertIsString($current);

        return $current;
    }

    private function findCopyUid(int $sourceUid): int
    {
        $queryBuilder = $this->getConnectionPool()->getQueryBuilderForTable('tt_content');
        $queryBuilder->getRestrictions()->removeAll();

        $uids = $queryBuilder
            ->select('uid')
            ->from('tt_content')
            ->where($queryBuilder->expr()->neq('uid', $queryBuilder->createNamedParameter($sourceUid, Connection::PARAM_INT)))
            ->executeQuery()
            ->fetchFirstColumn();
        self::assertCount(1, $uids, 'DataHandler must have created exactly one copy');

        return (int) $uids[0];
    }

    /**
     * Register the vault data structure for `tt_content.pi_flexform` in the
     * shape the running core expects: v14 resolves a single data structure
     * string per field, v13.4 requires the `ds` array with a `default` key.
     */
    private function registerDataStructure(): void
    {
        $tca = $GLOBALS['TCA'];
        self::assertIsArray($tca);
        $ttContent = $tca['tt_content'];
        self::assertIsArray($ttContent);
        $columns = $ttContent['columns'];
        self::assertIsArray($columns);
        $piFlexform = $columns['pi_flexform'];
        self::assertIsArray($piFlexform);
        $config = $piFlexform['config'];
        self::assertIsArray($config);

        unset($config['ds_pointerField']);
        $config['ds'] = (new Typo3Version())->getMajorVersion() >= 14
            ? self::DATA_STRUCTURE
            : ['default' => self::DATA_STRUCTURE];

        $piFlexform['config'] = $config;
        // Top-level, as real TCA carries it: what integrators get from
        // VaultFieldHelper::getSecureFieldConfig(). The same-language copy test
        // then also proves that the translation exclusion does not swallow an
        // ordinary copy.
        $piFlexform['l10n_mode'] = 'exclude';
        $columns['pi_flexform']  = $piFlexform;
        $ttContent['columns']    = $columns;
        $tca['tt_content']       = $ttContent;
        $GLOBALS['TCA']          = $tca;

        /** @phpstan-ignore method.internal */
        $this->get(TcaSchemaFactory::class)->rebuild($tca);
    }
}
