<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Controller;

use Doctrine\DBAL\Exception as DbalException;
use Doctrine\DBAL\Schema\Column;
use Doctrine\DBAL\Schema\Table;
use Exception;
use Netresearch\NrVault\Domain\Dto\MigrationResult;
use Netresearch\NrVault\Domain\Dto\SecretRecordLink;
use Netresearch\NrVault\Exception\AccessDeniedException;
use Netresearch\NrVault\Exception\MutationNotificationException;
use Netresearch\NrVault\Exception\SecretAlreadyExistsException;
use Netresearch\NrVault\Exception\SecretNotFoundException;
use Netresearch\NrVault\Hook\RecordLinkFactoryInterface;
use Netresearch\NrVault\Security\VaultPermission;
use Netresearch\NrVault\Service\Detection\DatabaseSecretFinding;
use Netresearch\NrVault\Service\LinkedSecretLookup;
use Netresearch\NrVault\Service\SecretDetectionService;
use Netresearch\NrVault\Service\VaultServiceInterface;
use Netresearch\NrVault\Utility\IdentifierValidator;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use SensitiveParameter;
use TYPO3\CMS\Backend\Attribute\AsController;
use TYPO3\CMS\Backend\Routing\UriBuilder;
use TYPO3\CMS\Backend\Template\Components\ButtonBar;
use TYPO3\CMS\Backend\Template\ModuleTemplate;
use TYPO3\CMS\Backend\Template\ModuleTemplateFactory;
use TYPO3\CMS\Core\Authentication\BackendUserAuthentication;
use TYPO3\CMS\Core\Database\ConnectionPool;
use TYPO3\CMS\Core\Database\Query\Restriction\EndTimeRestriction;
use TYPO3\CMS\Core\Database\Query\Restriction\HiddenRestriction;
use TYPO3\CMS\Core\Database\Query\Restriction\StartTimeRestriction;
use TYPO3\CMS\Core\Http\RedirectResponse;
use TYPO3\CMS\Core\Imaging\IconFactory;
use TYPO3\CMS\Core\Imaging\IconSize;
use TYPO3\CMS\Core\Localization\LanguageService;
use TYPO3\CMS\Core\Messaging\FlashMessage;
use TYPO3\CMS\Core\Messaging\FlashMessageService;
use TYPO3\CMS\Core\Page\PageRenderer;
use TYPO3\CMS\Core\Type\ContextualFeedbackSeverity;

use function assert;
use function bin2hex;
use function count;
use function hash_equals;
use function implode;
use function in_array;
use function is_array;
use function is_bool;
use function is_int;
use function is_object;
use function is_string;
use function random_bytes;
use function sprintf;
use function str_contains;

/**
 * Backend module controller for secret migration wizard.
 *
 * Provides a wizard interface for migrating plaintext secrets to the vault:
 * 1. Scan - Detect plaintext secrets in database and configuration
 * 2. Review - Review detected secrets and select which to migrate
 * 3. Configure - Set migration options (identifier pattern, ownership)
 * 4. Execute - Perform the migration
 * 5. Verify - Confirm migration success
 */
#[AsController]
final readonly class MigrationController
{
    private const MODULE_NAME = 'admin_vault_migration';

    private const ROW_MIGRATED = 'migrated';

    private const ROW_FAILED = 'failed';

    private const ROW_SKIPPED = 'skipped';

    private const ROW_IDENTIFIER_TAKEN = 'identifier_taken';

    private const UID_PLACEHOLDER = '{uid}';

    private const MIGRATION_TARGETS_SESSION_KEY = 'vault_migration_targets';

    /**
     * Allowed actions for this controller.
     *
     * @var list<string>
     */
    private const ALLOWED_ACTIONS = ['index', 'scan', 'review', 'configure', 'execute', 'verify'];

    private const LL_PREFIX = 'LLL:EXT:nr_vault/Resources/Private/Language/locallang_mod.xlf:';

    private const LL_TABS_TAB = self::LL_PREFIX . 'mlang_tabs_tab';

    public function __construct(
        private ModuleTemplateFactory $moduleTemplateFactory,
        private SecretDetectionService $detectionService,
        private VaultServiceInterface $vaultService,
        private ConnectionPool $connectionPool,
        private UriBuilder $uriBuilder,
        private FlashMessageService $flashMessageService,
        private IconFactory $iconFactory,
        private LinkButtonFactory $linkButtonFactory,
        private PageRenderer $pageRenderer,
        private ModuleAccessGuard $accessGuard,
        private RecordLinkFactoryInterface $recordLinkFactory,
        private LinkedSecretLookup $linkedSecretLookup,
    ) {}

    /**
     * Main entry point - dispatches to action methods based on ?action= query param.
     *
     * The whole wizard sits behind `vault.configure`: its scan step produces a
     * map of exactly where plaintext credentials still sit in the database,
     * and its execute step moves values into the vault. One gate here covers
     * every dispatched step — the private actions are unreachable otherwise.
     */
    public function handleRequest(ServerRequestInterface $request): ResponseInterface
    {
        if (!$this->accessGuard->isGranted(VaultPermission::VaultConfigure)) {
            return $this->accessGuard->deniedResponse($request, VaultPermission::VaultConfigure);
        }

        $this->pageRenderer->addCssFile('EXT:nr_vault/Resources/Public/Css/backend.css');

        $queryParams = $request->getQueryParams();
        $action      = $queryParams['action'] ?? 'index';

        // Validate action
        if (!in_array($action, self::ALLOWED_ACTIONS, true)) {
            $action = 'index';
        }

        return match ($action) {
            'scan'      => $this->scanAction($request),
            'review'    => $this->reviewAction($request),
            'configure' => $this->configureAction($request),
            'execute'   => $this->executeAction($request),
            'verify'    => $this->verifyAction($request),
            default     => $this->indexAction($request),
        };
    }

    /**
     * Index action - shows intro page with "Start Scan" button.
     *
     * The scan is not run automatically to avoid slow page loads.
     */
    private function indexAction(ServerRequestInterface $request): ResponseInterface
    {
        $moduleTemplate = $this->moduleTemplateFactory->create($request);
        $moduleTemplate->makeDocHeaderModuleMenu();
        /** @phpstan-ignore function.alreadyNarrowedType (v14-only method, not available in v13) */
        if (method_exists($moduleTemplate->getDocHeaderComponent(), 'setShortcutContext')) {
            $moduleTemplate->getDocHeaderComponent()->setShortcutContext(
                routeIdentifier: self::MODULE_NAME,
                displayName: $this->getLanguageService()->sL(self::LL_TABS_TAB)
                    . ' - '
                    . $this->getLanguageService()->sL('LLL:EXT:nr_vault/Resources/Private/Language/locallang_mod.xlf:migration.title'),
            );
        }

        $moduleTemplate->setTitle(
            $this->getLanguageService()->sL(self::LL_TABS_TAB)
            . ' - '
            . $this->getLanguageService()->sL('LLL:EXT:nr_vault/Resources/Private/Language/locallang_mod.xlf:migration.title'),
        );

        return $moduleTemplate->renderResponse('Migration/Index');
    }

    /**
     * Step 1: Scan for plaintext secrets (explicitly triggered).
     */
    private function scanAction(ServerRequestInterface $request): ResponseInterface
    {
        $moduleTemplate = $this->moduleTemplateFactory->create($request);
        $moduleTemplate->makeDocHeaderModuleMenu();
        $this->addBackButton($moduleTemplate, 'index');

        $moduleTemplate->setTitle(
            $this->getLanguageService()->sL(self::LL_TABS_TAB)
            . ' - '
            . $this->getLanguageService()->sL('LLL:EXT:nr_vault/Resources/Private/Language/locallang_mod.xlf:migration.scan'),
        );

        // Perform the scan
        $secrets        = $this->detectionService->scan();
        $groupedSecrets = $this->detectionService->getDetectedSecretsBySeverity();
        $totalCount     = $this->detectionService->getDetectedSecretsCount();

        // Count by source
        $databaseCount = 0;
        $configCount   = 0;
        foreach ($secrets as $secret) {
            if ($secret->getSource() === 'database') {
                ++$databaseCount;
            } else {
                ++$configCount;
            }
        }

        $moduleTemplate->assignMultiple([
            'secrets'        => $secrets,
            'groupedSecrets' => $groupedSecrets,
            'totalCount'     => $totalCount,
            'databaseCount'  => $databaseCount,
            'configCount'    => $configCount,
            'unchecked'      => implode(', ', $this->detectionService->getUncheckedColumns()),
        ]);

        return $moduleTemplate->renderResponse('Migration/Scan');
    }

    /**
     * Step 2: Review detected secrets and select which to migrate.
     */
    private function reviewAction(ServerRequestInterface $request): ResponseInterface
    {
        $moduleTemplate = $this->moduleTemplateFactory->create($request);
        $moduleTemplate->makeDocHeaderModuleMenu();
        $this->addBackButton($moduleTemplate, 'scan');

        $moduleTemplate->setTitle(
            $this->getLanguageService()->sL(self::LL_TABS_TAB)
            . ' - '
            . $this->getLanguageService()->sL('LLL:EXT:nr_vault/Resources/Private/Language/locallang_mod.xlf:migration.review'),
        );

        $queryParams    = $request->getQueryParams();
        $sourceFilter   = $queryParams['source'] ?? 'all';
        $severityFilter = $queryParams['severity'] ?? 'all';

        // Get previously scanned secrets
        $secrets = $this->detectionService->scan();

        // Filter secrets
        $filteredSecrets = [];
        foreach ($secrets as $key => $secret) {
            if ($sourceFilter !== 'all' && $secret->getSource() !== $sourceFilter) {
                continue;
            }

            if ($severityFilter !== 'all' && $secret->getSeverity()->value !== $severityFilter) {
                continue;
            }

            // Only database secrets can be migrated via wizard
            if ($secret->getSource() === 'database') {
                $filteredSecrets[$key] = $secret;
            }
        }

        $moduleTemplate->assignMultiple([
            'secrets'        => $filteredSecrets,
            'sourceFilter'   => $sourceFilter,
            'severityFilter' => $severityFilter,
        ]);

        return $moduleTemplate->renderResponse('Migration/Review');
    }

    /**
     * Step 3: Configure migration options.
     */
    private function configureAction(ServerRequestInterface $request): ResponseInterface
    {
        $moduleTemplate = $this->moduleTemplateFactory->create($request);
        $moduleTemplate->makeDocHeaderModuleMenu();
        $this->addBackButton($moduleTemplate, 'review');

        $moduleTemplate->setTitle(
            $this->getLanguageService()->sL(self::LL_TABS_TAB)
            . ' - '
            . $this->getLanguageService()->sL('LLL:EXT:nr_vault/Resources/Private/Language/locallang_mod.xlf:migration.configure'),
        );

        $parsedBody      = $request->getParsedBody();
        $parsedBodyArray = is_array($parsedBody) ? $parsedBody : [];
        $selectedSecrets = $parsedBodyArray['selected'] ?? [];

        $lang = $this->getLanguageService();

        if (!is_array($selectedSecrets) || $selectedSecrets === []) {
            $this->addFlashMessage(
                $lang->sL('LLL:EXT:nr_vault/Resources/Private/Language/locallang_mod.xlf:migration.noSecretsSelected'),
                $lang->sL('LLL:EXT:nr_vault/Resources/Private/Language/locallang_mod.xlf:migration.selectionRequired'),
                ContextualFeedbackSeverity::WARNING,
            );

            /** @phpstan-ignore new.internalClass, method.internalClass */
            return new RedirectResponse($this->buildUri('review'));
        }

        // Resolve the browser's selection back to fresh scanner findings. The
        // posted key chooses an existing finding; it never supplies database
        // object names that become authority on their own.
        $detectedTargets = $this->detectedDatabaseTargets();
        $migrations      = [];
        $approvedTargets = [];
        foreach ($selectedSecrets as $key) {
            $finding = is_string($key) ? ($detectedTargets[$key] ?? null) : null;
            if (!$finding instanceof DatabaseSecretFinding
                || !$this->backendUserMayMigrate($finding)
                || isset($approvedTargets[$finding->getKey()])) {
                return $this->accessGuard->deniedForSecretResponse($request);
            }

            $approvedTargets[$finding->getKey()] = true;
            $migrations[]                        = [
                'key'               => $finding->getKey(),
                'table'             => $finding->table,
                'column'            => $finding->column,
                'identifierPattern' => "{$finding->table}__{$finding->column}__{uid}",
            ];
        }

        $wizardNonce = $this->storeMigrationTargets(array_keys($approvedTargets));
        if ($wizardNonce === null) {
            return $this->accessGuard->deniedForSecretResponse($request);
        }

        $moduleTemplate->assignMultiple([
            'migrations'  => $migrations,
            'wizardNonce' => $wizardNonce,
        ]);

        return $moduleTemplate->renderResponse('Migration/Configure');
    }

    /**
     * Step 4: Execute the migration.
     */
    private function executeAction(ServerRequestInterface $request): ResponseInterface
    {
        $parsedBody          = $request->getParsedBody();
        $parsedBodyArray     = is_array($parsedBody) ? $parsedBody : [];
        $migrationsRaw       = $parsedBodyArray['migrations'] ?? [];
        $migrations          = is_array($migrationsRaw) ? $migrationsRaw : [];
        $clearOriginalsValue = $parsedBodyArray['clearOriginals'] ?? false;
        $clearOriginals      = (is_string($clearOriginalsValue) || is_int($clearOriginalsValue)) && (bool) $clearOriginalsValue;

        $guardResponse = $this->validateMigrationsRequest($migrations);
        if ($guardResponse instanceof ResponseInterface) {
            return $guardResponse;
        }

        $wizardNonceValue = $parsedBodyArray['wizardNonce'] ?? '';
        $wizardNonce      = is_string($wizardNonceValue) ? $wizardNonceValue : '';
        $approvedTargets  = $this->consumeMigrationTargets($wizardNonce);
        if ($approvedTargets === null) {
            return $this->accessGuard->deniedForSecretResponse($request);
        }

        $detectedTargets = $this->detectedDatabaseTargets();
        if (!$this->migrationsAreApproved($migrations, $approvedTargets, $detectedTargets)) {
            return $this->accessGuard->deniedForSecretResponse($request);
        }

        $results       = [];
        $totalMigrated = 0;
        $totalFailed   = 0;

        foreach ($migrations as $migration) {
            $result = $this->processMigrationEntry($migration);
            if (!$result instanceof MigrationResult) {
                continue;
            }

            $results[] = $result->toArray();
            $totalMigrated += $result->migrated;
            $totalFailed += $result->failed;
        }

        $this->storeMigrationResults($results, $totalMigrated, $totalFailed, $clearOriginals);

        /** @phpstan-ignore new.internalClass, method.internalClass */
        return new RedirectResponse($this->buildUri('verify'));
    }

    /**
     * Validate that migrations were configured; returns a redirect response when invalid, null otherwise.
     *
     * @param array<mixed> $migrations
     */
    private function validateMigrationsRequest(array $migrations): ?ResponseInterface
    {
        if ($migrations !== []) {
            return null;
        }

        $lang = $this->getLanguageService();
        $this->addFlashMessage(
            $lang->sL('LLL:EXT:nr_vault/Resources/Private/Language/locallang_mod.xlf:migration.noMigrationsConfigured'),
            $lang->sL('LLL:EXT:nr_vault/Resources/Private/Language/locallang_mod.xlf:migration.configurationRequired'),
            ContextualFeedbackSeverity::ERROR,
        );

        /** @phpstan-ignore new.internalClass, method.internalClass */
        return new RedirectResponse($this->buildUri('scan'));
    }

    /**
     * Fresh scanner findings keyed by their opaque browser selection value.
     *
     * @return array<string, DatabaseSecretFinding>
     */
    private function detectedDatabaseTargets(): array
    {
        $targets = [];
        foreach ($this->detectionService->scan() as $finding) {
            if ($finding instanceof DatabaseSecretFinding) {
                $targets[$finding->getKey()] = $finding;
            }
        }

        return $targets;
    }

    /**
     * Persist one configure step's exact targets in the current backend-user
     * session. A later configure step replaces the previous one, so retained
     * session state stays bounded.
     *
     * @param list<string> $targetKeys
     */
    private function storeMigrationTargets(array $targetKeys): ?string
    {
        $backendUser = $this->getBackendUser();
        if (!$backendUser instanceof BackendUserAuthentication || $targetKeys === []) {
            return null;
        }

        $nonce = bin2hex(random_bytes(32));
        $backendUser->setAndSaveSessionData(self::MIGRATION_TARGETS_SESSION_KEY, [
            'nonce'   => $nonce,
            'targets' => $targetKeys,
        ]);

        return $nonce;
    }

    /**
     * Consume a configured target set once its unguessable nonce matches.
     *
     * @return array<string, true>|null
     */
    private function consumeMigrationTargets(string $nonce): ?array
    {
        $backendUser = $this->getBackendUser();
        if (!$backendUser instanceof BackendUserAuthentication || $nonce === '') {
            return null;
        }

        $state = $backendUser->getSessionData(self::MIGRATION_TARGETS_SESSION_KEY);
        if (!is_array($state)) {
            return null;
        }

        $storedNonce = $state['nonce'] ?? null;
        if (!is_string($storedNonce) || !hash_equals($storedNonce, $nonce)) {
            return null;
        }

        $backendUser->setAndSaveSessionData(self::MIGRATION_TARGETS_SESSION_KEY, null);

        $targetsRaw = $state['targets'] ?? null;
        if (!is_array($targetsRaw) || $targetsRaw === []) {
            return null;
        }

        $targets = [];
        foreach ($targetsRaw as $targetKey) {
            if (!is_string($targetKey) || $targetKey === '' || isset($targets[$targetKey])) {
                return null;
            }

            $targets[$targetKey] = true;
        }

        return $targets;
    }

    /**
     * Every submitted target must exactly match the one-time server state, a
     * current scanner finding and the actor's current Core table/field grants.
     * Validation completes for the whole batch before any migration starts.
     *
     * @param array<mixed>                         $migrations
     * @param array<string, true>                  $approvedTargets
     * @param array<string, DatabaseSecretFinding> $detectedTargets
     */
    private function migrationsAreApproved(
        array $migrations,
        array $approvedTargets,
        array $detectedTargets,
    ): bool {
        if (count($migrations) !== count($approvedTargets)) {
            return false;
        }

        $submittedTargets = [];
        foreach ($migrations as $migration) {
            if (!is_array($migration)) {
                return false;
            }

            $tableValue             = $migration['table'] ?? null;
            $columnValue            = $migration['column'] ?? null;
            $identifierPatternValue = $migration['identifierPattern'] ?? null;
            if (!is_string($tableValue) || $tableValue === ''
                || !is_string($columnValue) || $columnValue === ''
                || !is_string($identifierPatternValue) || $identifierPatternValue === '') {
                return false;
            }

            $targetKey = "database:{$tableValue}.{$columnValue}";
            $finding   = $detectedTargets[$targetKey] ?? null;
            if (!isset($approvedTargets[$targetKey])
                || isset($submittedTargets[$targetKey])
                || !$finding instanceof DatabaseSecretFinding
                || $finding->table !== $tableValue
                || $finding->column !== $columnValue
                || !$this->backendUserMayMigrate($finding)) {
                return false;
            }

            $submittedTargets[$targetKey] = true;
        }

        return true;
    }

    /**
     * Core's table grants are the authority for direct database access here;
     * excluded TCA fields additionally require their explicit field grant.
     */
    private function backendUserMayMigrate(DatabaseSecretFinding $finding): bool
    {
        $backendUser = $this->getBackendUser();
        if (!$backendUser instanceof BackendUserAuthentication
            || !$backendUser->check('tables_select', $finding->table)
            || !$backendUser->check('tables_modify', $finding->table)) {
            return false;
        }

        $tca     = $GLOBALS['TCA'] ?? null;
        $table   = is_array($tca) ? ($tca[$finding->table] ?? null) : null;
        $columns = is_array($table) ? ($table['columns'] ?? null) : null;
        $column  = is_array($columns) ? ($columns[$finding->column] ?? null) : null;
        $exclude = is_array($column) && (bool) ($column['exclude'] ?? false);

        return !$exclude || $backendUser->check('non_exclude_fields', "{$finding->table}:{$finding->column}");
    }

    private function getBackendUser(): ?BackendUserAuthentication
    {
        $backendUser = $GLOBALS['BE_USER'] ?? null;

        return $backendUser instanceof BackendUserAuthentication ? $backendUser : null;
    }

    /**
     * Process a single migration entry; returns the migration result, or null when the entry is skipped.
     */
    private function processMigrationEntry(mixed $migration): ?MigrationResult
    {
        if (!is_array($migration)) {
            return null;
        }

        $tableVal             = $migration['table'] ?? '';
        $table                = is_string($tableVal) ? $tableVal : '';
        $columnVal            = $migration['column'] ?? '';
        $column               = is_string($columnVal) ? $columnVal : '';
        $identifierPatternVal = $migration['identifierPattern'] ?? '';
        $identifierPattern    = is_string($identifierPatternVal) ? $identifierPatternVal : '';
        if ($table === '') {
            return null;
        }

        if ($column === '') {
            return null;
        }

        if ($identifierPattern === '') {
            return null;
        }

        try {
            return $this->migrateColumn($table, $column, $identifierPattern);
        } catch (Exception $e) {
            return MigrationResult::error($table, $column, $e->getMessage());
        }
    }

    /**
     * Store migration results in the backend user session for the verify step.
     *
     * @param list<array<string, mixed>> $results
     */
    private function storeMigrationResults(
        array $results,
        int $totalMigrated,
        int $totalFailed,
        bool $clearOriginals,
    ): void {
        $beUser = $GLOBALS['BE_USER'] ?? null;
        if (is_object($beUser) && method_exists($beUser, 'setAndSaveSessionData')) {
            $beUser->setAndSaveSessionData('vault_migration_results', [
                'results'        => $results,
                'totalMigrated'  => $totalMigrated,
                'totalFailed'    => $totalFailed,
                'clearOriginals' => $clearOriginals,
            ]);
        }
    }

    /**
     * Step 5: Verify migration results.
     */
    private function verifyAction(ServerRequestInterface $request): ResponseInterface
    {
        $moduleTemplate = $this->moduleTemplateFactory->create($request);
        $moduleTemplate->makeDocHeaderModuleMenu();
        $this->addBackButton($moduleTemplate, 'index');

        $moduleTemplate->setTitle(
            $this->getLanguageService()->sL(self::LL_TABS_TAB)
            . ' - '
            . $this->getLanguageService()->sL('LLL:EXT:nr_vault/Resources/Private/Language/locallang_mod.xlf:migration.verify'),
        );

        // Get results from session
        $beUser      = $GLOBALS['BE_USER'] ?? null;
        $sessionData = [];
        if (is_object($beUser) && method_exists($beUser, 'getSessionData')) {
            $sessionDataRaw = $beUser->getSessionData('vault_migration_results');
            $sessionData    = is_array($sessionDataRaw) ? $sessionDataRaw : [];
        }

        $results           = is_array($sessionData['results'] ?? null) ? $sessionData['results'] : [];
        $totalMigratedVal  = $sessionData['totalMigrated'] ?? 0;
        $totalMigrated     = is_numeric($totalMigratedVal) ? (int) $totalMigratedVal : 0;
        $totalFailedVal    = $sessionData['totalFailed'] ?? 0;
        $totalFailed       = is_numeric($totalFailedVal) ? (int) $totalFailedVal : 0;
        $clearOriginalsVal = $sessionData['clearOriginals'] ?? false;
        $clearOriginals    = is_bool($clearOriginalsVal) ? $clearOriginalsVal : (bool) $clearOriginalsVal;

        // Clear session data
        if (is_object($beUser) && method_exists($beUser, 'setAndSaveSessionData')) {
            $beUser->setAndSaveSessionData('vault_migration_results', null);
        }

        $lang = $this->getLanguageService();

        if ($totalMigrated > 0) {
            $this->addFlashMessage(
                sprintf($lang->sL('LLL:EXT:nr_vault/Resources/Private/Language/locallang_mod.xlf:migration.success'), $totalMigrated),
                $lang->sL('LLL:EXT:nr_vault/Resources/Private/Language/locallang_mod.xlf:migration.complete'),
                ContextualFeedbackSeverity::OK,
            );
        }

        if ($totalFailed > 0) {
            $this->addFlashMessage(
                sprintf($lang->sL('LLL:EXT:nr_vault/Resources/Private/Language/locallang_mod.xlf:migration.failed'), $totalFailed),
                $lang->sL('LLL:EXT:nr_vault/Resources/Private/Language/locallang_mod.xlf:migration.errors'),
                ContextualFeedbackSeverity::WARNING,
            );
        }

        $moduleTemplate->assignMultiple([
            'results'        => $results,
            'totalMigrated'  => $totalMigrated,
            'totalFailed'    => $totalFailed,
            'clearOriginals' => $clearOriginals,
        ]);

        return $moduleTemplate->renderResponse('Migration/Verify');
    }

    /**
     * Migrate a single database column to the vault.
     */
    private function migrateColumn(
        string $table,
        string $column,
        string $identifierPattern,
    ): MigrationResult {
        $outcomes   = [self::ROW_MIGRATED => 0, self::ROW_SKIPPED => 0, self::ROW_FAILED => 0, self::ROW_IDENTIFIER_TAKEN => 0];
        $collisions = [];

        // Validate table and column names against database schema to prevent SQL injection
        $schemaError = $this->schemaError($table, $column);
        if ($schemaError !== null) {
            return MigrationResult::error($table, $column, $schemaError);
        }

        try {
            // Hidden and time-scheduled rows hold plaintext too (#595);
            // soft-deleted rows stay out, as in vault:migrate-field.
            $queryBuilder = $this->connectionPool->getQueryBuilderForTable($table);
            $restrictions = $queryBuilder->getRestrictions();
            $restrictions->removeByType(HiddenRestriction::class);
            $restrictions->removeByType(StartTimeRestriction::class);
            $restrictions->removeByType(EndTimeRestriction::class);
            $rows = $queryBuilder
                ->select('uid', $column)
                ->from($table)
                ->where(
                    $queryBuilder->expr()->isNotNull($column),
                    $queryBuilder->expr()->neq($column, $queryBuilder->createNamedParameter('')),
                )
                ->executeQuery()
                ->fetchAllAssociative();

            $linkedIdentifiers = $this->linkedSecretLookup->identifiersOfColumn($table, $column);

            // Without {uid} every row resolves to the same identifier: each
            // store would overwrite the previous row's secret, and the record
            // link would name only the last row, so orphan cleanup could
            // delete a secret the other rows still hold.
            if (!str_contains($identifierPattern, self::UID_PLACEHOLDER) && $this->countRowsToMigrate($rows, $column, $identifierPattern, $linkedIdentifiers) > 1) {
                return MigrationResult::error($table, $column, 'The identifier pattern must contain {uid} to migrate more than one row');
            }

            foreach ($rows as $row) {
                ['outcome' => $outcome, 'label' => $label] = $this->migrateRow($table, $column, $identifierPattern, $row, $linkedIdentifiers);
                ++$outcomes[$outcome];

                if ($outcome === self::ROW_IDENTIFIER_TAKEN) {
                    $collisions[] = $label;
                }
            }
        } catch (DbalException $e) {
            return MigrationResult::error($table, $column, $e->getMessage());
        }

        return new MigrationResult(
            table: $table,
            column: $column,
            migrated: $outcomes[self::ROW_MIGRATED],
            failed: $outcomes[self::ROW_FAILED] + $outcomes[self::ROW_IDENTIFIER_TAKEN],
            skipped: $outcomes[self::ROW_SKIPPED],
            error: $collisions === [] ? null : 'Identifier already in use, row left unchanged: ' . implode(', ', $collisions),
        );
    }

    /**
     * Why the table or column cannot be migrated, or null when both exist in
     * the database schema.
     */
    private function schemaError(string $table, string $column): ?string
    {
        try {
            $schemaManager = $this->connectionPool
                ->getConnectionByName(ConnectionPool::DEFAULT_CONNECTION_NAME)
                ->createSchemaManager();
            $tableNames = array_map(
                static fn (Table $t): string => $t->getName(), /** @phpstan-ignore method.internalClass, method.deprecated (getObjectName() needs doctrine/dbal 4.3; TYPO3 13.4.0 allows 4.2) */
                $schemaManager->listTables(),
            );
            if (!in_array($table, $tableNames, true)) {
                return 'Invalid table name';
            }

            $columns = array_map(
                static fn (Column $col): string => $col->getName(), /** @phpstan-ignore method.internalClass, method.deprecated (getObjectName() needs doctrine/dbal 4.3; TYPO3 13.4.0 allows 4.2) */
                $schemaManager->listTableColumns($table),
            );

            return in_array($column, $columns, true) ? null : 'Invalid column name';
        } catch (DbalException) {
            return 'Schema validation failed';
        }
    }

    /**
     * Store one row's value under its identifier and write the identifier
     * into the column. A row that is migrated already is skipped, see
     * holdsIdentifier().
     *
     * @param array<string, mixed> $row
     * @param array<string, true>  $linkedIdentifiers the identifiers of the secrets linked to the column
     *
     * @return array{outcome: self::ROW_*, label: string} the label names the identifier and uid
     */
    private function migrateRow(string $table, string $column, string $identifierPattern, array $row, array $linkedIdentifiers): array
    {
        $uidVal   = $row['uid'] ?? 0;
        $uid      = is_numeric($uidVal) ? (int) $uidVal : 0;
        $valueVal = $row[$column] ?? '';
        $value    = is_string($valueVal) ? $valueVal : '';

        $identifier = str_replace(self::UID_PLACEHOLDER, (string) $uid, $identifierPattern);
        $label      = sprintf('%s (uid %d)', $identifier, $uid);

        if ($this->holdsIdentifier($value, $identifier, $linkedIdentifiers)) {
            return ['outcome' => self::ROW_SKIPPED, 'label' => $label];
        }

        try {
            // A secret that holds the identifier already, for example from a
            // run that stopped before rewriting the column, is a collision and
            // not an access denial: report it without asking create().
            if ($this->identifierIsTaken($identifier)) {
                return ['outcome' => self::ROW_IDENTIFIER_TAKEN, 'label' => $label];
            }

            // create(), not store(): store() on an identifier that exists
            // rotates that secret, so its value and record link would be
            // replaced by this row's. create() also refuses one created after
            // the check above.
            try {
                $this->vaultService->create($identifier, $value, [
                    // A workspace version is linked through its live uid.
                    'metadata' => $this->recordLinkFactory->forField(SecretRecordLink::SOURCE_MIGRATION, $table, $column, $uid),
                ]);
            } catch (MutationNotificationException) {
                // Stored, so the column has to name the secret: it would keep
                // the plaintext otherwise. The vault service logged the
                // listener's exception.
            }

            // The column now holds the vault identifier, not the original value.
            $updateBuilder = $this->connectionPool->getQueryBuilderForTable($table);
            $updateBuilder
                ->update($table)
                ->set($column, $identifier)
                ->where($updateBuilder->expr()->eq('uid', $uid))
                ->executeStatement();

            $outcome = self::ROW_MIGRATED;
        } catch (SecretAlreadyExistsException) {
            $outcome = self::ROW_IDENTIFIER_TAKEN;
        } catch (Exception) {
            $outcome = self::ROW_FAILED;
        }

        return ['outcome' => $outcome, 'label' => $label];
    }

    /**
     * Is the row migrated already? Its value then is a vault identifier
     * (UUID v7, `%vault(...)%`), the identifier the pattern gives this row,
     * or that of a secret linked to the column, which an earlier run with
     * another pattern wrote. A pattern identifier,
     * `{table}__{column}__{uid}` by default, is no format
     * IdentifierValidator recognises, so without the last two checks a re-run
     * would take it for the row's plaintext (#594, #610).
     *
     * @param array<string, true> $linkedIdentifiers the identifiers of the secrets linked to the column
     */
    private function holdsIdentifier(#[SensitiveParameter] string $value, string $identifier, array $linkedIdentifiers): bool
    {
        return IdentifierValidator::looksLikeVaultIdentifier($value)
            || hash_equals($identifier, $value)
            || isset($linkedIdentifiers[$value]);
    }

    /**
     * Does a secret, a disabled one included, already hold this identifier?
     * The lookup is the one store() classifies a write by. A secret the
     * migrating user may not read exists too.
     */
    private function identifierIsTaken(string $identifier): bool
    {
        try {
            $this->vaultService->getMetadata($identifier);

            return true;
        } catch (SecretNotFoundException) {
            return false;
        } catch (AccessDeniedException) {
            return true;
        }
    }

    /**
     * The rows migrateColumn() would store: those that are not migrated yet,
     * by the same test as migrateRow().
     *
     * @param list<array<string, mixed>> $rows
     * @param array<string, true>        $linkedIdentifiers the identifiers of the secrets linked to the column
     */
    private function countRowsToMigrate(array $rows, string $column, string $identifierPattern, array $linkedIdentifiers): int
    {
        $count = 0;
        foreach ($rows as $row) {
            $uidVal = $row['uid'] ?? 0;
            $uid    = is_numeric($uidVal) ? (int) $uidVal : 0;
            $value  = $row[$column] ?? '';
            if (is_string($value)
                && !$this->holdsIdentifier($value, str_replace(self::UID_PLACEHOLDER, (string) $uid, $identifierPattern), $linkedIdentifiers)) {
                ++$count;
            }
        }

        return $count;
    }

    /**
     * Build a URI for a migration action.
     *
     * Uses query param based routing like TYPO3 core modules (styleguide, reactions).
     */
    private function buildUri(string $action): string
    {
        return (string) $this->uriBuilder->buildUriFromRoute(
            self::MODULE_NAME,
            $action === 'scan' ? [] : ['action' => $action],
        );
    }

    /**
     * Add a flash message.
     */
    private function addFlashMessage(
        string $message,
        string $title,
        ContextualFeedbackSeverity $severity,
    ): void {
        $flashMessage = new FlashMessage($message, $title, $severity, true);
        $this->flashMessageService
            ->getMessageQueueByIdentifier()
            ->addMessage($flashMessage);
    }

    private function getLanguageService(): LanguageService
    {
        assert($GLOBALS['LANG'] instanceof LanguageService);

        return $GLOBALS['LANG'];
    }

    /**
     * Add a back button to the DocHeader.
     */
    private function addBackButton(
        ModuleTemplate $moduleTemplate,
        string $targetAction,
    ): void {
        $buttonBar  = $moduleTemplate->getDocHeaderComponent()->getButtonBar();
        $backButton = $this->linkButtonFactory->create($buttonBar)
            ->setIcon($this->iconFactory->getIcon('actions-view-go-back', IconSize::SMALL))
            ->setTitle($this->getLanguageService()->sL('LLL:EXT:nr_vault/Resources/Private/Language/locallang_mod.xlf:action.back'))
            ->setHref($this->buildUri($targetAction));
        $buttonBar->addButton($backButton, ButtonBar::BUTTON_POSITION_LEFT, 1);
    }
}
