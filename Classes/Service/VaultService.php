<?php

/*
 * Copyright (c) 2025-2026 Lufox Digital GmbH
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace Netresearch\NrVault\Service;

use DateTimeInterface;
use Netresearch\NrVault\Adapter\AwsSecretsManagerAdapter;
use Netresearch\NrVault\Adapter\CreateCompensatingAdapterInterface;
use Netresearch\NrVault\Adapter\CreateOnlyAdapterInterface;
use Netresearch\NrVault\Adapter\HashiCorpAdapter;
use Netresearch\NrVault\Adapter\LocalEncryptionAdapter;
use Netresearch\NrVault\Adapter\RevisionAwareDeleteInterface;
use Netresearch\NrVault\Adapter\VaultAdapterInterface;
use Netresearch\NrVault\Audit\AuditAction;
use Netresearch\NrVault\Audit\AuditLogService;
use Netresearch\NrVault\Audit\AuditLogServiceInterface;
use Netresearch\NrVault\Audit\GenericContext;
use Netresearch\NrVault\Audit\VaultMutationTransaction;
use Netresearch\NrVault\Configuration\ExtensionConfigurationInterface;
use Netresearch\NrVault\Configuration\SiteSecretNamespaceValidator;
use Netresearch\NrVault\Crypto\EncryptedData;
use Netresearch\NrVault\Crypto\EncryptionServiceInterface;
use Netresearch\NrVault\Domain\Dto\SecretDetails;
use Netresearch\NrVault\Domain\Dto\SecretFilters;
use Netresearch\NrVault\Domain\Dto\SecretMetadata;
use Netresearch\NrVault\Domain\Model\Secret;
use Netresearch\NrVault\Domain\Repository\SecretRepositoryInterface;
use Netresearch\NrVault\Event\SecretAccessedEvent;
use Netresearch\NrVault\Event\SecretCreatedEvent;
use Netresearch\NrVault\Event\SecretDeletedEvent;
use Netresearch\NrVault\Event\SecretRotatedEvent;
use Netresearch\NrVault\Event\SecretUpdatedEvent;
use Netresearch\NrVault\Exception\AccessDeniedException;
use Netresearch\NrVault\Exception\AuditWriteException;
use Netresearch\NrVault\Exception\ConcurrentModificationException;
use Netresearch\NrVault\Exception\EncryptionException;
use Netresearch\NrVault\Exception\MutationNotificationException;
use Netresearch\NrVault\Exception\SecretAlreadyExistsException;
use Netresearch\NrVault\Exception\SecretExpiredException;
use Netresearch\NrVault\Exception\SecretNotFoundException;
use Netresearch\NrVault\Exception\ValidationException;
use Netresearch\NrVault\Http\VaultHttpClientFactoryInterface;
use Netresearch\NrVault\Http\VaultHttpClientInterface;
use Netresearch\NrVault\Security\AccessControlServiceInterface;
use Netresearch\NrVault\Security\VaultPermission;
use Netresearch\NrVault\Utility\IdentifierValidator;
use Netresearch\NrVault\Utility\SecretMetadataJson;
use Psr\EventDispatcher\EventDispatcherInterface;
use Psr\Log\LoggerInterface;
use SensitiveParameter;
use Throwable;
use TYPO3\CMS\Core\SingletonInterface;

use function array_replace;
use function is_array;
use function is_int;
use function is_string;
use function strlen;

/**
 * Main vault service implementation.
 */
final readonly class VaultService implements VaultServiceInterface, SingletonInterface
{
    public function __construct(
        private VaultAdapterInterface $adapter,
        private EncryptionServiceInterface $encryptionService,
        private AccessControlServiceInterface $accessControlService,
        private AuditLogServiceInterface $auditLogService,
        private ExtensionConfigurationInterface $configuration,
        private VaultHttpClientFactoryInterface $httpClientFactory,
        private ?EventDispatcherInterface $eventDispatcher = null,
        private ?LoggerInterface $logger = null,
        private ?SiteSecretNamespaceValidator $siteNamespaceValidator = null,
        private ?VaultMutationTransaction $mutationTransaction = null,
        private ?SecretRepositoryInterface $secretRepository = null,
    ) {}

    /**
     * @param array<string, mixed> $options
     */
    public function store(
        string $identifier,
        #[SensitiveParameter]
        string $secret,
        array $options = [],
    ): void {
        try {
            $this->mutate(
                function () use ($identifier, $secret, $options): void {
                    $this->doStore($identifier, $secret, $options);
                },
            );
        } finally {
            sodium_memzero($secret);
        }
    }

    /**
     * @param array<string, mixed> $options
     */
    public function create(
        string $identifier,
        #[SensitiveParameter]
        string $secret,
        array $options = [],
    ): void {
        try {
            $this->mutate(
                function () use ($identifier, $secret, $options): void {
                    $this->doStore($identifier, $secret, $options, createOnly: true);
                },
            );
        } finally {
            sodium_memzero($secret);
        }
    }

    public function retrieve(string $identifier): ?string
    {
        return $this->doRetrieve($identifier, enforceSecretUse: true);
    }

    public function retrieveForFrontend(string $identifier): ?string
    {
        $secret = $this->adapter->retrieve($identifier);
        if (!$secret instanceof Secret) {
            return null;
        }

        // Frontend visibility is a property of the SECRET, never of whoever
        // happens to render the page. `retrieve()` alone would decide against
        // the ambient actor — AccessControlService takes its backend-user
        // branch as soon as $GLOBALS['BE_USER'] is set, which is the case for
        // a backend user browsing the frontend — and would hand out a secret
        // that was deliberately withheld from the frontend, into output that
        // is shared (page cache) with anonymous visitors.
        if (!$secret->isFrontendAccessible()) {
            $this->auditLogService->log(
                $identifier,
                AuditAction::AccessDenied->value,
                false,
                'Frontend read access denied: secret is not frontend accessible',
            );

            throw AccessDeniedException::forIdentifier($identifier, 'not frontend accessible');
        }

        // The remaining checks (read permission, expiry), the audit trail and
        // the decryption stay with the single read path — minus the
        // interactive `secret.use` gate, see doRetrieve().
        return $this->doRetrieve($identifier, enforceSecretUse: false);
    }

    public function exists(string $identifier): bool
    {
        return $this->adapter->exists($identifier);
    }

    /**
     * @param int|null $expectedUid      delete only the secret with this uid, not another one that has the identifier by now
     * @param int|null $expectedRevision delete only a secret that has this revision
     */
    public function delete(string $identifier, string $reason = '', ?int $expectedUid = null, ?int $expectedRevision = null): void
    {
        $this->mutate(
            function () use ($identifier, $reason, $expectedUid, $expectedRevision): void {
                $this->doDelete($identifier, $reason, $expectedUid, $expectedRevision);
            },
        );
    }

    public function assertDeletable(string $identifier): void
    {
        // Must see exactly what delete() sees, or the preflight and the delete
        // disagree about whether there is anything to authorize.
        $secret = $this->adapter->retrieveIncludingDisabled($identifier);
        if (!$secret instanceof Secret) {
            // Nothing to delete — see the interface docblock.
            return;
        }

        $this->assertDeletePermitted($identifier, $secret);
    }

    /**
     * @param int|null $expectedRevision rotate only a secret that has this revision
     */
    public function rotate(
        string $identifier,
        #[SensitiveParameter]
        string $newSecret,
        string $reason = '',
        ?int $expectedRevision = null,
    ): void {
        try {
            $this->mutate(
                function () use ($identifier, $newSecret, $reason, $expectedRevision): void {
                    $this->doRotate($identifier, $newSecret, $reason, $expectedRevision);
                },
            );
        } finally {
            sodium_memzero($newSecret);
        }
    }

    public function setEnabled(
        string $identifier,
        bool $enabled,
        string $reason = '',
    ): void {
        $this->mutate(
            function () use ($identifier, $enabled, $reason): void {
                $this->doSetEnabled($identifier, $enabled, $reason);
            },
        );
    }

    public function list(?string $pattern = null, bool $includeDisabled = false): array
    {
        $filters = ($pattern !== null || $includeDisabled)
            ? new SecretFilters(
                includeDisabled: $includeDisabled,
                pattern: $pattern,
            )
            : null;

        $allSecrets = $this->adapter->listSecrets($filters);

        // Build metadata array for accessible secrets
        $secrets = [];
        foreach ($allSecrets as $secret) {
            // Older adapters may ignore the optional pattern field; enforce it here.
            if ($pattern !== null && !$this->matchesIdentifierPattern($secret->getIdentifier(), $pattern)) {
                continue;
            }

            // Check access
            if (!$this->accessControlService->canRead($secret)) {
                continue;
            }

            // 0 means "never read": last_read_at is NOT NULL DEFAULT 0.
            $lastReadAt = $secret->getLastReadAt();

            $secrets[] = new SecretMetadata(
                identifier: $secret->getIdentifier(),
                ownerUid: $secret->getOwnerUid(),
                createdAt: $secret->getCrdate(),
                updatedAt: $secret->getTstamp(),
                readCount: $secret->getReadCount(),
                // Every consumer of this field guards with `!== null` -- the
                // module list, both CLI listings and the delete command -- so
                // passing 0 through made all four print 1970-01-01.
                // VaultAnalyticsService and StalenessEvaluator normalise it the
                // same way; this construction site did not.
                lastReadAt: $lastReadAt === 0 ? null : $lastReadAt,
                description: $secret->getDescription(),
                version: $secret->getVersion(),
                metadata: $secret->getMetadata(),
                enabled: !$secret->isHidden(),
            );
        }

        return $secrets;
    }

    public function getMetadata(string $identifier): SecretDetails
    {
        // Administrative lookup: metadata is not the value. Withholding it for
        // a disabled secret would hide the record from the edit form that
        // re-enables it, while disclosing nothing the actor could not see
        // before the secret was disabled — the returned DTO reports the state
        // rather than pretending the secret is gone.
        $secret = $this->adapter->retrieveIncludingDisabled($identifier);
        if (!$secret instanceof Secret) {
            throw SecretNotFoundException::forIdentifier($identifier);
        }

        // Check access
        if (!$this->accessControlService->canRead($secret)) {
            $this->auditLogService->log($identifier, AuditAction::AccessDenied->value, false, 'Metadata access denied');

            throw AccessDeniedException::forIdentifier($identifier, 'insufficient permissions');
        }

        return SecretDetails::fromSecret($secret);
    }

    public function http(): VaultHttpClientInterface
    {
        return $this->httpClientFactory->create($this);
    }

    /**
     * Can a secret that is stored now get lost, because a transaction is open
     * and can be rolled back? The local adapter refuses such a store.
     *
     * @internal
     */
    public function isInTransaction(): bool
    {
        return $this->mutationTransaction?->isConnectionInTransaction() === true;
    }

    /**
     * The audit `reason` for an availability change: the direction first, so
     * the entry is readable without decoding the context, then whatever
     * justification the operator supplied.
     */
    private function availabilityChangeReason(bool $enabled, string $reason): string
    {
        $direction = $enabled ? 'Secret enabled' : 'Secret disabled';

        return $reason === '' ? $direction : $direction . ': ' . $reason;
    }

    /**
     * The single read path shared by `retrieve()` and `retrieveForFrontend()`.
     *
     * `$enforceSecretUse` toggles ONLY the interactive-backend-user operation
     * gate: the frontend path must not be subjected to it, because a frontend
     * request's visibility is a property of the secret (`frontend_accessible`),
     * never of whichever backend user happens to hold a session while
     * rendering a page whose output is shared via the page cache. Every other
     * check (per-secret ACL, expiry, audit trail, decryption) is identical for
     * both entry points.
     */
    private function doRetrieve(string $identifier, bool $enforceSecretUse): ?string
    {
        $secret = $this->adapter->retrieve($identifier);
        if (!$secret instanceof Secret) {
            return null;
        }

        // Check access
        if (!$this->accessControlService->canRead($secret)) {
            $this->auditLogService->log($identifier, AuditAction::AccessDenied->value, false, 'Read access denied');

            throw AccessDeniedException::forIdentifier($identifier, 'insufficient permissions');
        }

        if ($enforceSecretUse) {
            $this->assertInteractiveUseGranted($identifier);
        }

        // Check expiration
        if ($secret->isExpired()) {
            $this->auditLogService->log($identifier, AuditAction::Read->value, false, 'Secret has expired');

            throw SecretExpiredException::forIdentifier($identifier, $secret->getExpiresAt());
        }

        // Decrypt
        try {
            $plaintext = $this->encryptionService->decrypt(
                $secret->getEncryptedValue() ?? '',
                $secret->getEncryptedDek(),
                $secret->getDekNonce(),
                $secret->getValueNonce(),
                $identifier,
                $secret->getEncryptionVersion(),
                $secret->getEncryptionAlgorithm(),
            );
        } catch (EncryptionException $e) {
            $this->auditLogService->log($identifier, AuditAction::Read->value, false, 'Decryption failed: ' . $e->getMessage());

            throw $e;
        }

        // Update read statistics atomically (avoids full entity save + MM table churn)
        $uid = $secret->getUid();
        if ($uid !== null) {
            $this->adapter->incrementReadCount($uid);
        }

        // Log success (can be disabled for high-throughput scenarios)
        if ($this->configuration->isAuditReadsEnabled()) {
            $this->auditLogService->log($identifier, AuditAction::Read->value, true);
        }

        // Dispatch PSR-14 event
        $this->eventDispatcher?->dispatch(new SecretAccessedEvent(
            $identifier,
            $this->accessControlService->getCurrentActorUid(),
            $secret->getContext(),
        ));

        return $plaintext;
    }

    /**
     * Assert the `secret.use` operation permission for an interactively
     * authenticated NON-ADMIN backend user.
     *
     * Applies on top of the per-secret `canRead()` tiers and only to actor type
     * `backend`: CLI, technical actors, the frontend and admins keep exactly
     * the behaviour they had. Non-admin backend users therefore need
     * `secret.use` for every plaintext read — the FormEngine vault widget,
     * FlexForm/TCA placeholder resolution and the reveal endpoint alike.
     *
     * The admin exemption is deliberately expressed through
     * `isCurrentActorAdmin()` (mirroring `resolveOwnerUid()` /
     * `resolveFrontendAccessible()`) rather than by relying on `isGranted()`
     * returning true for admins, so this stays readable as "admins are not
     * gated here".
     */
    private function assertInteractiveUseGranted(string $identifier): void
    {
        if ($this->accessControlService->getCurrentActorType() !== 'backend') {
            return;
        }

        if ($this->accessControlService->isCurrentActorAdmin()) {
            return;
        }

        $this->assertOperationGranted(VaultPermission::SecretUse, $identifier, 'Read access');
    }

    /**
     * The complete delete gate: per-secret ACL tier plus the operation
     * permission (separation of duties).
     *
     * Shared by {@see delete()} and {@see assertDeletable()} so the preflight a
     * multi-secret caller runs and the check the actual delete applies can
     * never drift apart — a preflight that passes while the delete denies would
     * be worse than no preflight at all.
     */
    private function assertDeletePermitted(string $identifier, Secret $secret): void
    {
        if (!$this->accessControlService->canDelete($secret)) {
            $this->auditLogService->log($identifier, AuditAction::AccessDenied->value, false, 'Delete access denied');

            throw AccessDeniedException::forIdentifier($identifier, 'delete permission denied');
        }

        $this->assertOperationGranted(VaultPermission::SecretDelete, $identifier, 'Delete');
    }

    /**
     * Assert an operation-level vault permission for the current actor, on
     * top of the per-secret ACL tier the caller already verified.
     *
     * `isGranted()` resolves the actor-appropriate grant source: custom
     * permission options for interactive backend users (admins pass via the
     * central bypass seam), group-provisioned grants for technical actors,
     * the CLI trust switch for unauthenticated CLI, and a hard deny for
     * frontend requests — which never mutate the vault.
     */
    private function assertOperationGranted(
        VaultPermission $permission,
        string $identifier,
        string $operation,
    ): void {
        if ($this->accessControlService->isGranted($permission)) {
            return;
        }

        $this->auditLogService->log(
            $identifier,
            AuditAction::AccessDenied->value,
            false,
            $operation . ' denied: missing ' . $permission->value . ' permission',
        );

        throw AccessDeniedException::forIdentifier(
            $identifier,
            'missing ' . $permission->value . ' permission',
        );
    }

    /**
     * A `store()` over an existing secret that changes its access policy
     * (owner, page scope, group tiers, frontend availability) or its expiry,
     * context or metadata additionally requires `secret.manage_policy` —
     * widening who can read or write a secret is vault administration, not
     * day-to-day secret handling. SecretTcaHook::PRIVILEGED_VALUE_COLUMNS
     * says why expiry, context and metadata belong to it.
     *
     * The comparison uses the EFFECTIVE values (after the owner /
     * frontend-accessible coercions below): a submitted change that the
     * coercion silently reverts for a non-admin backend user is not a policy
     * change and must not start requiring an additional permission.
     *
     * @param array<string, mixed> $options
     */
    private function assertPolicyChangeGranted(string $identifier, array $options, Secret $existing): void
    {
        $optional = $this->collectOptionalFields($options, $existing);

        $ownerChanges    = $this->resolveOwnerUid($options, $existing) !== $existing->getOwnerUid();
        $frontendChanges = $this->resolveFrontendAccessible($optional['frontendAccessible'], $existing)
            !== $existing->isFrontendAccessible();

        $groupsChange = false;
        if (isset($options['groups'])) {
            $submittedGroups = $optional['allowedGroups'];
            $existingGroups  = $existing->getAllowedGroups();
            sort($submittedGroups);
            sort($existingGroups);
            $groupsChange = $submittedGroups !== $existingGroups;
        }

        $metadata         = $optional['metadata'];
        $existingMetadata = $existing->getMetadata();
        if ($metadata !== $existingMetadata) {
            $metadata = $this->metadataAsStored($metadata);
        }

        ksort($metadata);
        ksort($existingMetadata);

        if (!$ownerChanges
            && !$frontendChanges
            && !$groupsChange
            && $optional['expiresAt'] === $existing->getExpiresAt()
            && $optional['context'] === $existing->getContext()
            && $optional['scopePid'] === $existing->getScopePid()
            && $metadata === $existingMetadata
        ) {
            return;
        }

        $this->assertOperationGranted(VaultPermission::SecretManagePolicy, $identifier, 'Policy change');
    }

    /**
     * The metadata as a later read returns it: the row holds JSON, where 1.0
     * is the integer 1.
     *
     * @param array<string, mixed> $metadata
     *
     * @return array<string, mixed>
     */
    private function metadataAsStored(array $metadata): array
    {
        return Secret::fromDatabaseRow(['metadata' => SecretMetadataJson::encode($metadata)])->getMetadata();
    }

    /**
     * Compensate a failed audit write by reverting the just-applied mutation,
     * then re-throw the original `AuditWriteException` so the caller sees the
     * real cause.
     *
     * The revert is itself guarded: if it throws (e.g. the same DB fault that
     * broke the audit write also breaks the revert), the mutation has persisted
     * WITHOUT a tamper-evident audit record — a violation of the SEC-3
     * all-or-nothing invariant. We log that inconsistency at CRITICAL (with the
     * identifier, never the secret value) so it can be reconciled, chain the
     * revert failure onto the original exception as `previous`, and still
     * surface the original `AuditWriteException` as the thrown type.
     *
     * @param callable():void $revert reapplies the pre-mutation adapter state
     */
    private function compensateAuditFailure(
        string $identifier,
        callable $revert,
        AuditWriteException $auditException,
    ): never {
        if ($this->mutationTransaction?->isActive() === true) {
            // The owner rolls back scalar fields, both ACL tiers and the audit
            // together; a compensating write would overwrite concurrent state.
            throw $auditException;
        }

        try {
            $revert();
        } catch (Throwable $revertFailure) {
            $this->logger?->critical(
                'Vault inconsistency: mutation persisted without an audit record; '
                . 'the compensating rollback also failed. Manual reconciliation required.',
                [
                    'identifier'    => $identifier,
                    'auditError'    => $auditException->getMessage(),
                    'rollbackError' => $revertFailure->getMessage(),
                ],
            );

            throw new AuditWriteException(
                $auditException->getMessage(),
                $auditException->getCode(),
                $revertFailure,
            );
        }

        throw $auditException;
    }

    /**
     * Verify the current actor can create-or-update this secret. Logs the
     * denial and throws `AccessDeniedException` on rejection.
     *
     * `$existing === null` is treated as a create attempt; a non-null
     * `$existing` is treated as an update attempt.
     */
    private function assertWritePermission(string $identifier, ?Secret $existing): void
    {
        if (!$existing instanceof Secret) {
            if (!$this->accessControlService->canCreate()) {
                $this->auditLogService->log($identifier, AuditAction::AccessDenied->value, false, 'Create access denied');

                throw AccessDeniedException::forIdentifier($identifier, 'create permission denied');
            }

            return;
        }

        if (!$this->accessControlService->canWrite($existing)) {
            $this->auditLogService->log($identifier, AuditAction::AccessDenied->value, false, 'Update access denied');

            throw AccessDeniedException::forIdentifier($identifier, 'update permission denied');
        }
    }

    /**
     * Assemble the `Secret` aggregate from the encryption output + options.
     *
     * `$existing === null` → create path (new entity, new crdate/cruserId).
     * `$existing !== null` → update path (preserve uid/crdate/version — and
     * every metadata field the caller did NOT explicitly submit). The
     * preserve semantics matter twice over: the FormEngine path persists the
     * metadata columns via DataHandler BEFORE handing the value to store(),
     * so replace-with-defaults would wipe what the editor just entered; and
     * a programmatic `store('id', $value)` on an existing secret must not
     * silently reset description, ACL group tiers, write_groups, expiry or
     * frontend availability — those are policy fields whose CHANGE is gated
     * by secret.manage_policy, so an accidental reset is a policy change
     * without its permission.
     *
     * The same applies to the columns no caller submits at all and this path
     * does not own: `last_rotated_at` belongs to `rotate()`, `read_count` and
     * `last_read_at` to the read path. `toDatabaseRow()` writes every scalar
     * column, so omitting one here is not "leaving it alone" — it is writing
     * the constructor default over whatever the owning path recorded.
     *
     * @param array<string, mixed> $options
     */
    private function buildSecretEntity(
        string $identifier,
        EncryptedData $encrypted,
        array $options,
        ?Secret $existing,
    ): Secret {
        $optional = $this->collectOptionalFields($options, $existing);

        $secret = new Secret(
            identifier: $identifier,
            uid: $existing?->getUid(),
            scopePid: $optional['scopePid'],
            description: $optional['description'],
            encryptedValue: $encrypted->encryptedValue,
            encryptedDek: $encrypted->encryptedDek,
            dekNonce: $encrypted->dekNonce,
            valueNonce: $encrypted->valueNonce,
            encryptionVersion: $encrypted->encryptionVersion,
            encryptionAlgorithm: $encrypted->encryptionAlgorithm->value,
            valueChecksum: $encrypted->valueChecksum,
            ownerUid: $this->resolveOwnerUid($options, $existing),
            allowedGroups: $optional['allowedGroups'],
            writeGroups: $existing instanceof Secret ? $existing->getWriteGroups() : [],
            context: $optional['context'],
            frontendAccessible: $this->resolveFrontendAccessible($optional['frontendAccessible'], $existing),
            version: $existing instanceof Secret ? $existing->getVersion() : 1,
            expiresAt: $optional['expiresAt'],
            // Carried, not recomputed: `store()` writes a value, it does not
            // rotate one, so it has no rotation instant of its own to record.
            // Leaving this to the constructor default would report a secret
            // that WAS rotated as never rotated, because `toDatabaseRow()`
            // writes the column on every UPDATE.
            lastRotatedAt: $existing?->getLastRotatedAt() ?? 0,
            metadata: $optional['metadata'],
            adapter: 'local',
            crdate: $existing instanceof Secret ? $existing->getCrdate() : time(),
            cruserId: $existing instanceof Secret ? $existing->getCruserId() : $this->accessControlService->getCurrentActorUid(),
            // Availability is not a value field and `store()` has no option
            // for it: writing a new value to a disabled secret must not
            // quietly put it back into service. `setEnabled()` is the only
            // path that changes this, and it asserts secret.manage_policy.
            hidden: $existing instanceof Secret && $existing->isHidden(),
            // Access accounting belongs to the read path
            // (`incrementReadCount()`), which owns both columns. Rebuilding
            // the entity from the write path's inputs must carry them over —
            // the alternative is a write that silently zeroes how often the
            // secret was read and when it was last read, the numbers an audit
            // consults.
            readCount: $existing?->getReadCount() ?? 0,
            lastReadAt: $existing?->getLastReadAt() ?? 0,
            // The row is written only if it still has the revision it was
            // read at (#576): a store that was overtaken is refused.
            revision: $this->revisionOf($existing),
        );

        return $existing instanceof Secret ? $secret->over($existing) : $secret;
    }

    /**
     * The revision a store of $existing is compared against. A custom adapter
     * that predates the revision column reports 0 for every row it returns;
     * writing that back would be refused on every second store, because the
     * row has moved on. The row's own revision is read instead.
     */
    private function revisionOf(?Secret $existing): int
    {
        if (!$existing instanceof Secret) {
            return 0;
        }

        $uid = $existing->getUid();
        // Only an adapter that does not track revisions reports 0 for a row
        // that has moved on. For one that does, 0 is the revision read (a new
        // row sits at 0), and replacing it with the current one would let an
        // overtaken write through.
        if ($existing->getRevision() === 0
            && $uid !== null
            && !$this->adapter instanceof RevisionAwareDeleteInterface
            && $this->secretRepository instanceof SecretRepositoryInterface
        ) {
            return $this->secretRepository->findRevisionByUid($uid) ?? 0;
        }

        return $existing->getRevision();
    }

    /**
     * Owner-UID is privileged: a non-admin BE user that tries to set or
     * change `owner` is silently coerced back to the default (existing
     * owner on update, current actor on create).
     *
     * @param array<string, mixed> $options
     */
    private function resolveOwnerUid(array $options, ?Secret $existing): int
    {
        $defaultOwner = $existing instanceof Secret
            ? $existing->getOwnerUid()
            : $this->accessControlService->getCurrentActorUid();
        $requestedOwner = $defaultOwner;
        if (isset($options['owner'])) {
            $ownerRaw       = $options['owner'];
            $requestedOwner = is_numeric($ownerRaw) ? (int) $ownerRaw : 0;
        }

        if ($requestedOwner !== $defaultOwner
            && $this->accessControlService->getCurrentActorType() === 'backend'
            && !$this->accessControlService->isCurrentActorAdmin()
        ) {
            return $defaultOwner;
        }

        return $requestedOwner;
    }

    /**
     * `frontend_accessible` is privileged: it flips a secret from
     * "encrypted, ACL-gated" to "readable by any frontend/api code path".
     * Mirroring the `owner_uid` coercion, a non-admin BACKEND caller that
     * tries to mark a secret frontend-accessible is silently coerced back
     * to the secret's prior value (false on create, the existing flag on
     * update). CLI/api/scheduler actor types are trusted callers and are
     * not coerced (a non-BE programmatic caller already controls the call,
     * consistent with `resolveOwnerUid`).
     */
    private function resolveFrontendAccessible(bool $requested, ?Secret $existing): bool
    {
        $default = $existing instanceof Secret && $existing->isFrontendAccessible();
        if ($requested === $default) {
            return $default;
        }

        if ($this->accessControlService->getCurrentActorType() === 'backend'
            && !$this->accessControlService->isCurrentActorAdmin()
        ) {
            return $default;
        }

        return $requested;
    }

    /**
     * Collect the value-type-flexible options from the `store($options)`
     * array into a typed bundle. Each option is defensively coerced to its
     * expected type. An option NOT supplied keeps the existing secret's
     * value on update (preserve semantics — see buildSecretEntity()) and
     * gets the Secret-default value on create.
     *
     * @param array<string, mixed> $options
     *
     * @return array{
     *     scopePid: int,
     *     description: string,
     *     allowedGroups: list<int>,
     *     context: string,
     *     frontendAccessible: bool,
     *     expiresAt: int,
     *     metadata: array<string, mixed>,
     * }
     */
    private function collectOptionalFields(array $options, ?Secret $existing): array
    {
        $metadata = $existing?->getMetadata() ?? [];
        if (isset($options['metadata'])) {
            /** @var array<string, mixed> $metadata */
            $metadata = (array) $options['metadata'];
        } elseif (isset($options['mergeMetadata']) && is_array($options['mergeMetadata'])) {
            // $existing is the read doStore() made inside the store's own
            // mutation, so on the stock path no other vault mutation can commit
            // between this base and the write (#570).
            /** @var array<string, mixed> $metadata */
            $metadata = array_replace($metadata, $options['mergeMetadata']);
        }

        return [
            'scopePid' => (isset($options['scopePid']) && is_numeric($options['scopePid']))
                ? (int) $options['scopePid']
                : ($existing?->getScopePid() ?? 0),
            'description' => isset($options['description'])
                ? $this->coerceToString($options['description'])
                : ($existing?->getDescription() ?? ''),
            'allowedGroups' => isset($options['groups'])
                ? $this->coerceGroupList($options['groups'])
                : array_values($existing?->getAllowedGroups() ?? []),
            'context' => isset($options['context'])
                ? $this->coerceToString($options['context'])
                : ($existing?->getContext() ?? ''),
            'frontendAccessible' => isset($options['frontendAccessible'])
                ? (bool) $options['frontendAccessible']
                : ($existing instanceof Secret && $existing->isFrontendAccessible()),
            'expiresAt' => isset($options['expiresAt'])
                ? $this->coerceTimestamp($options['expiresAt'])
                : ($existing?->getExpiresAt() ?? 0),
            'metadata' => $metadata,
        ];
    }

    /**
     * `metadata` replaces the map, `mergeMetadata` merges into it; one call
     * that asks for both has no defined order. What the row cannot hold is
     * refused here, before an adapter writes the value to an external store.
     *
     * @param array<string, mixed> $options
     *
     * @throws ValidationException
     */
    private function assertMetadataOptions(array $options): void
    {
        if (isset($options['metadata'])) {
            SecretMetadataJson::encode((array) $options['metadata']);
        }

        if (!isset($options['mergeMetadata'])) {
            return;
        }

        if (!is_array($options['mergeMetadata'])) {
            throw ValidationException::invalidOption('mergeMetadata', 'expected an array of metadata entries');
        }

        if (isset($options['metadata'])) {
            throw ValidationException::invalidOption('mergeMetadata', 'pass either metadata, which replaces the stored map, or mergeMetadata, which merges into it, not both');
        }

        SecretMetadataJson::encode($options['mergeMetadata'], 'mergeMetadata');
    }

    /**
     * @return list<int>
     */
    private function coerceGroupList(mixed $raw): array
    {
        if (!is_array($raw)) {
            return [];
        }

        /** @var list<int> $groups */
        $groups = [];
        foreach ($raw as $groupId) {
            if (is_int($groupId)) {
                $groups[] = $groupId;
            } elseif (is_numeric($groupId)) {
                $groups[] = (int) $groupId;
            } else {
                $groups[] = 0;
            }
        }

        // Each group is one relation row, and TYPO3 keys the relation tables
        // on (uid_local, uid_foreign).
        return array_values(array_unique($groups));
    }

    private function coerceToString(mixed $raw): string
    {
        return is_string($raw) || is_numeric($raw) ? (string) $raw : '';
    }

    private function coerceTimestamp(mixed $raw): int
    {
        if ($raw instanceof DateTimeInterface) {
            return $raw->getTimestamp();
        }

        return is_numeric($raw) ? (int) $raw : 0;
    }

    private function dispatchStoreEvent(
        string $identifier,
        Secret $secretEntity,
        bool $isNew,
    ): void {
        if (!$this->eventDispatcher instanceof EventDispatcherInterface) {
            return;
        }

        if ($isNew) {
            $this->dispatchMutationEvent(
                new SecretCreatedEvent(
                    $identifier,
                    $secretEntity,
                    $this->accessControlService->getCurrentActorUid(),
                ),
            );

            return;
        }

        $this->dispatchMutationEvent(
            new SecretUpdatedEvent(
                $identifier,
                $secretEntity->getVersion(),
                $this->accessControlService->getCurrentActorUid(),
            ),
        );
    }

    /**
     * Protect the authenticated name, and validate site presence only on creation.
     */
    private function validateNamespaceWrite(
        string $identifier,
        ?Secret $existing,
        bool $isCreation,
    ): void {
        $siteIdentifier         = IdentifierValidator::getSiteIdentifier($identifier);
        $existingSiteIdentifier = $existing instanceof Secret ? IdentifierValidator::getSiteIdentifier($existing->getIdentifier()) : null;
        if ($siteIdentifier === null && $existingSiteIdentifier === null) {
            return;
        }

        if ($existing instanceof Secret && $existing->getIdentifier() !== $identifier) {
            throw ValidationException::invalidIdentifier(
                $identifier,
                'a differently spelled namespace already occupies this identifier; use its unchanged canonical name',
            );
        }

        if ($isCreation) {
            if (!$this->siteNamespaceValidator instanceof SiteSecretNamespaceValidator) {
                throw ValidationException::invalidIdentifier(
                    $identifier,
                    'site validation is unavailable',
                );
            }

            $this->siteNamespaceValidator->validateNewIdentifier($identifier);
        }
    }

    /**
     * Enforce the public pattern even when an older adapter ignores the optional
     * filter field. ASCII case folding preserves case-insensitive SQL LIKE
     * candidates; a backend may have selected a narrower set already.
     *
     * Only a star is special. Byte comparison keeps percent, underscore,
     * backslash and regex syntax literal without compiling untrusted input.
     */
    private function matchesIdentifierPattern(
        string $identifier,
        string $pattern,
    ): bool {
        if ($pattern === '') {
            return false;
        }

        $identifier       = strtolower($identifier);
        $pattern          = strtolower($pattern);
        $identifierLength = strlen($identifier);
        $patternLength    = strlen($pattern);
        $identifierIndex  = 0;
        $patternIndex     = 0;
        $lastStar         = null;
        $retryIndex       = 0;

        while ($identifierIndex < $identifierLength) {
            if ($patternIndex < $patternLength && $pattern[$patternIndex] === '*') {
                $lastStar   = $patternIndex++;
                $retryIndex = $identifierIndex;
            } elseif ($patternIndex < $patternLength && $pattern[$patternIndex] === $identifier[$identifierIndex]) {
                ++$identifierIndex;
                ++$patternIndex;
            } elseif ($lastStar !== null) {
                $patternIndex    = $lastStar + 1;
                $identifierIndex = ++$retryIndex;
            } else {
                return false;
            }
        }

        while ($patternIndex < $patternLength && $pattern[$patternIndex] === '*') {
            ++$patternIndex;
        }

        return $patternIndex === $patternLength;
    }

    /**
     * An adapter that cannot decide a create in the write itself gets the
     * lookup first. A secret created between the two is then up to its
     * `store()`, which is asked for an INSERT (no UID).
     */
    private function createInAdapter(Secret $secret): Secret
    {
        try {
            if ($this->adapter instanceof CreateOnlyAdapterInterface) {
                return $this->adapter->create($secret);
            }

            if ($this->adapter->retrieveIncludingDisabled($secret->getIdentifier()) instanceof Secret) {
                throw SecretAlreadyExistsException::forIdentifier($secret->getIdentifier());
            }

            return $this->adapter->store($secret);
        } catch (SecretAlreadyExistsException $e) {
            // The refusal tells the caller that the identifier exists, so it
            // is audited like any other refusal. Inside the mutation
            // transaction the denial is written after the rollback. If it
            // cannot be written, the AuditWriteException replaces this
            // exception: fail closed rather than pass on an unaudited denial.
            $this->auditLogService->log(
                $secret->getIdentifier(),
                AuditAction::AccessDenied->value,
                false,
                'Create refused: identifier already exists',
            );

            throw $e;
        }
    }

    /**
     * With `$createOnly` no existing secret is looked up: the write is judged
     * and built as a creation, and the adapter's insert refuses an identifier
     * that is taken.
     *
     * @param array<string, mixed> $options
     */
    private function doStore(
        string $identifier,
        #[SensitiveParameter]
        string $secret,
        array $options = [],
        bool $createOnly = false,
    ): void {
        try {
            IdentifierValidator::validateForStorage($identifier);
            if ($secret === '') {
                throw ValidationException::emptySecret();
            }

            $this->assertMetadataOptions($options);

            // Administrative lookup: a disabled secret still occupies its
            // identifier (UNIQUE KEY identifier/deleted), so classifying this
            // write against the restricted read would call it a creation and
            // fail on the constraint instead of updating the record.
            $existing = $createOnly ? null : $this->retrieveForWrite($identifier);

            $this->assertWritePermission($identifier, $existing);

            // A record that exists but carries no encrypted value is a
            // creation in progress, not a rotation target: the FormEngine
            // path inserts the tx_nrvault_secret row first (DataHandler) and
            // hands the value to store() afterwards. Classify by the VALUE,
            // so that path faces secret.create — like the module controller —
            // and is audited as the creation it is.
            // A row that points at an external store is an existing secret even
            // when its envelope could not be loaded: classifying it as a creation
            // would swap the rotate and policy gates for the weaker create gate.
            $isCreation = !$existing instanceof Secret
                || (($existing->getEncryptedValue() ?? '') === ''
                    && $existing->getAdapter() === 'local'
                    && $existing->getExternalReference() === '');

            // Separation of duties: the per-secret ACL above answers "may this
            // actor touch THIS secret", the operation permission answers "may
            // this actor perform this KIND of operation at all". Both gates
            // must pass at this business boundary — controller checks are UX,
            // not the security boundary (a DataHandler request or programmatic
            // caller never passes through them).
            if ($isCreation) {
                $this->assertOperationGranted(
                    VaultPermission::SecretCreate,
                    $identifier,
                    'Create',
                );
            } else {
                $this->assertOperationGranted(
                    VaultPermission::SecretRotate,
                    $identifier,
                    'Update',
                );
            }

            if ($existing instanceof Secret && !$isCreation) {
                $this->assertPolicyChangeGranted(
                    $identifier,
                    $options,
                    $existing,
                );
            }

            $this->validateNamespaceWrite($identifier, $existing, $isCreation);

            $encrypted    = $this->encryptionService->encrypt($secret, $identifier);
            $secretEntity = $this->buildSecretEntity(
                $identifier,
                $encrypted,
                $options,
                $existing,
            );

            // Capture the stored instance so the SecretCreatedEvent below
            // sees the freshly-assigned UID — the readonly entity passed in
            // has uid=null on create, the adapter returns the uid-bearing
            // instance from the repository's INSERT.
            //
            // The group tiers are written with a new row, and where the caller
            // submitted `groups` and so states them. Any other write leaves them
            // alone, because $existing only carries what was read: on the
            // FormEngine completion path DataHandler has inserted the row and
            // defers its MM writes until after the hook that calls us has
            // returned, and an edit in the form writes them before the row.
            $revisionSent = $secretEntity->getRevision();
            $secretEntity = $createOnly
                ? $this->createInAdapter($secretEntity)
                : $this->adapter->store(
                    $secretEntity,
                    !$existing instanceof Secret || isset($options['groups']),
                );

            // What the compensation below restores at: the revision this write
            // produced, as the adapter returned it. Never a fresh read of the row,
            // which would accept a concurrent writer's revision.
            $revisionAfterStore = $existing instanceof Secret ? $this->revisionProduced($revisionSent, $secretEntity) : 0;

            // The stock local path is transactional. Compensation below is
            // retained only for legacy constructions and custom backends.
            try {
                $this->auditLogService->log(
                    $identifier,
                    $isCreation ? AuditAction::Create->value : AuditAction::Update->value,
                    true,
                    null,
                    null,
                    $existing?->getValueChecksum(),
                    $encrypted->valueChecksum,
                );
            } catch (AuditWriteException $auditException) {
                $this->compensateAuditFailure(
                    $identifier,
                    function () use ($existing, $identifier, $options, $revisionAfterStore, $secretEntity): void {
                        if ($existing instanceof Secret) {
                            // Update: restore the prior encrypted envelope/version.
                            // The row is at the revision this store wrote; a
                            // write that came after it is not overwritten. The
                            // groups go back only if this store wrote them.
                            $this->adapter->store($existing->over($secretEntity->asStored())->withRevision($revisionAfterStore), isset($options['groups']));
                            if ($this->adapter instanceof CreateCompensatingAdapterInterface) {
                                $this->adapter->releaseStore($identifier);
                            }
                        } else {
                            // Create: remove the just-inserted record. An adapter
                            // that took an unreferenced earlier write over puts
                            // it back instead of destroying it.
                            if ($this->adapter instanceof CreateCompensatingAdapterInterface) {
                                $this->adapter->compensateCreate($identifier);
                            } else {
                                $this->adapter->delete($identifier);
                            }
                        }
                    },
                    $auditException,
                );
            }

            if ($this->adapter instanceof CreateCompensatingAdapterInterface) {
                $this->adapter->releaseStore($identifier);
            }

            $this->dispatchStoreEvent($identifier, $secretEntity, $isCreation);
        } finally {
            // Securely wipe the plaintext even if an exception occurred
            sodium_memzero($secret);
        }
    }

    private function doDelete(string $identifier, string $reason, ?int $expectedUid, ?int $expectedRevision): void
    {
        // Administrative lookup — a disabled secret must still be removable.
        $secret = $this->retrieveForWrite($identifier);
        if (!$secret instanceof Secret || ($expectedUid !== null && $secret->getUid() !== $expectedUid)) {
            throw SecretNotFoundException::forIdentifier($identifier);
        }

        $this->assertDeletePermitted($identifier, $secret);

        $hashBefore = $secret->getValueChecksum();

        // An adapter that can refuse a delete of a changed secret gets the
        // revision that was read, and one of our own the row as well; any other
        // deletes whatever the row holds.
        $revisionRead = $this->revisionOf($secret);
        if ($expectedRevision !== null && $revisionRead !== $expectedRevision) {
            throw ConcurrentModificationException::forIdentifier($identifier);
        }

        if ($this->adapter instanceof LocalEncryptionAdapter || $this->adapter instanceof HashiCorpAdapter || $this->adapter instanceof AwsSecretsManagerAdapter) {
            $this->adapter->deleteAtRevision($identifier, $revisionRead, $secret->getUid());
        } elseif ($this->adapter instanceof RevisionAwareDeleteInterface) {
            $this->adapter->deleteAtRevision($identifier, $revisionRead);
        } else {
            $this->adapter->delete($identifier);
        }

        // The coordinated stock path rolls back its transaction on failure.
        // Legacy/custom constructions retain their compensating recovery.
        try {
            $this->auditLogService->log(
                $identifier,
                AuditAction::Delete->value,
                true,
                null,
                $reason,
                $hashBefore,
            );
        } catch (AuditWriteException $auditException) {
            $this->compensateAuditFailure(
                $identifier,
                function () use ($secret, $revisionRead): void {
                    // The delete advanced the revision once, from the revision
                    // that was read. If somebody wrote since, the row refuses
                    // the restore. The group rows survive a delete; if a custom
                    // adapter removed them, the secret grants less, never more.
                    $this->adapter->store($secret->withRevision($revisionRead + 1), false);
                },
                $auditException,
            );
        }

        // Dispatch PSR-14 event
        $this->dispatchMutationEvent(
            new SecretDeletedEvent(
                $identifier,
                $this->accessControlService->getCurrentActorUid(),
                $reason,
            ),
        );
    }

    private function doRotate(
        string $identifier,
        #[SensitiveParameter]
        string $newSecret,
        string $reason,
        ?int $expectedRevision,
    ): void {
        // Administrative lookup — a disabled secret must still be rotatable,
        // and a credential taken out of service is a likely rotation target.
        $secret = $this->retrieveForWrite($identifier);
        if (!$secret instanceof Secret) {
            throw SecretNotFoundException::forIdentifier($identifier);
        }

        // Check access
        if (!$this->accessControlService->canWrite($secret)) {
            $this->auditLogService->log(
                $identifier,
                AuditAction::AccessDenied->value,
                false,
                'Rotate access denied',
            );

            throw AccessDeniedException::forIdentifier(
                $identifier,
                'rotate permission denied',
            );
        }

        // Separation of duties: per-secret ACL AND operation permission.
        $this->assertOperationGranted(
            VaultPermission::SecretRotate,
            $identifier,
            'Rotate',
        );

        if ($newSecret === '') {
            throw ValidationException::emptySecret();
        }

        if ($expectedRevision !== null && $this->revisionOf($secret) !== $expectedRevision) {
            throw ConcurrentModificationException::forIdentifier($identifier);
        }

        try {
            $this->validateNamespaceWrite($identifier, $secret, false);
            $hashBefore = $secret->getValueChecksum();

            // Keep the pre-rotation instance for compensating rollback.
            $previousSecret = $secret;

            // Encrypt the new secret
            $encrypted = $this->encryptionService->encrypt($newSecret, $identifier);

            // Rotate value envelope, bump version, stamp rotation time
            $secret = $secret->withValueRotation($encrypted, time());

            // The row's revision, not what an adapter that predates the
            // column reported.
            $secret = $secret->withRevision($this->revisionOf($previousSecret));

            // Store; capture the returned instance: an UPDATE returns the
            // entity at the revision it wrote, which the compensation below
            // and the rotated event need.
            $revisionSent = $secret->getRevision();
            $secret       = $this->adapter->store($secret, false);

            $revisionAfterRotation = $this->revisionProduced($revisionSent, $secret);

            // The coordinated stock path rolls back its transaction on failure.
            // Legacy/custom constructions retain their compensating recovery.
            try {
                $this->auditLogService->log(
                    $identifier,
                    AuditAction::Rotate->value,
                    true,
                    null,
                    $reason,
                    $hashBefore,
                    $encrypted->valueChecksum,
                );
            } catch (AuditWriteException $auditException) {
                $this->compensateAuditFailure(
                    $identifier,
                    function () use ($previousSecret, $revisionAfterRotation): void {
                        // The row is at the revision the rotation left. It
                        // did not write the groups.
                        $this->adapter->store($previousSecret->withRevision($revisionAfterRotation), false);
                    },
                    $auditException,
                );
            }

            // Dispatch PSR-14 event
            $this->dispatchMutationEvent(
                new SecretRotatedEvent(
                    $identifier,
                    $secret->getVersion(),
                    $this->accessControlService->getCurrentActorUid(),
                    $reason,
                ),
            );
        } finally {
            // Securely wipe the plaintext even if an exception occurred
            sodium_memzero($newSecret);
        }
    }

    private function doSetEnabled(
        string $identifier,
        bool $enabled,
        string $reason = '',
    ): void {
        // The disabled-visible lookup: a secret that is already disabled must
        // remain reachable, or disabling would be a one-way door — the record
        // would vanish from every query that could re-enable it.
        $secret = $this->retrieveForWrite($identifier);
        if (!$secret instanceof Secret) {
            throw SecretNotFoundException::forIdentifier($identifier);
        }

        // Both gates, in the order the rest of the service uses them: the
        // per-secret tier answers "may this actor touch THIS secret", the
        // operation permission "may this actor change availability at all".
        if (!$this->accessControlService->canWrite($secret)) {
            $this->auditLogService->log(
                $identifier,
                AuditAction::AccessDenied->value,
                false,
                'Availability change access denied',
            );

            throw AccessDeniedException::forIdentifier(
                $identifier,
                'availability change permission denied',
            );
        }

        $this->assertOperationGranted(
            VaultPermission::SecretManagePolicy,
            $identifier,
            'Availability change',
        );

        // Asked for the state it already has: nothing mutates, so there is
        // nothing to audit. The gates above still ran, so an unauthorized
        // attempt is recorded whether or not it would have changed anything.
        if ($secret->isHidden() === !$enabled) {
            return;
        }

        $uid = $secret->getUid();
        if ($uid === null) {
            // A record resolved from storage always carries its UID. Without
            // one there is no row to address, and the write below would hit
            // nothing while the audit entry claimed a change.
            throw SecretNotFoundException::forIdentifier($identifier);
        }

        // A targeted write of the availability column — NOT `store()` of the
        // entity read above with its flag flipped. That would UPDATE every
        // scalar column from a snapshot taken moments earlier, so a
        // `retrieve()` that incremented `read_count` or a `rotate()` that
        // replaced the envelope in the meantime would be silently rolled back
        // by a call that only changes whether the secret is in service.
        $this->adapter->setHidden($uid, !$enabled);

        // The coordinated stock path rolls back its transaction on failure.
        // Legacy/custom constructions retain their compensating recovery.
        try {
            $this->auditLogService->log(
                $identifier,
                AuditAction::MetadataUpdate->value,
                true,
                null,
                $this->availabilityChangeReason($enabled, $reason),
                null,
                null,
                new GenericContext(
                    ['column' => 'hidden', 'enabled' => $enabled],
                ),
            );
        } catch (AuditWriteException $auditException) {
            $this->compensateAuditFailure(
                $identifier,
                function () use ($uid, $secret): void {
                    // The captured prior state, through the same targeted
                    // write: a revert that restored the whole entity would
                    // undo everything else that landed in the window too.
                    $this->adapter->setHidden($uid, $secret->isHidden());
                },
                $auditException,
            );
        }
    }

    /**
     * The secret as a write needs it: nobody else changes its row until the
     * transaction of the write ends.
     */
    private function retrieveForWrite(string $identifier): ?Secret
    {
        if ($this->adapter instanceof LocalEncryptionAdapter && $this->mutationTransaction?->isActive() === true) {
            $this->adapter->lockRows($identifier);
        }

        return $this->adapter->retrieveIncludingDisabled($identifier);
    }

    /**
     * @param callable():void $mutation
     *
     * Stock DI wiring participates; custom implementations and old direct
     * constructions keep their existing compensating behavior
     */
    private function mutate(callable $mutation): void
    {
        if ($this->mutationTransaction instanceof VaultMutationTransaction && $this->adapter instanceof LocalEncryptionAdapter && $this->adapter->usesLocalRepository() && $this->auditLogService instanceof AuditLogService) {
            if (!$this->auditLogService->usesMutationTransaction(
                $this->mutationTransaction,
            )) {
                throw new AuditWriteException(
                    'The local vault and audit writer must share the same mutation coordinator.',
                    1793180006,
                );
            }

            $connection = $this->mutationTransaction->sharedConnection();
            if (!$this->adapter->sharesConnection($connection) || !$this->auditLogService->sharesConnection($connection)) {
                throw new AuditWriteException(
                    'The local repository and audit writer must share the mutation transaction connection.',
                    1793180005,
                );
            }

            $this->mutationTransaction->run($mutation);

            return;
        }

        $mutation();
    }

    /**
     * The revision a store left the row at. An adapter that does not report it
     * returns the entity it was given: the contract is then one step.
     */
    private function revisionProduced(int $revisionSent, Secret $returned): int
    {
        return $returned->getRevision() === $revisionSent ? $revisionSent + 1 : $returned->getRevision();
    }

    private function dispatchMutationEvent(object $event): void
    {
        $dispatch = function () use ($event): void {
            try {
                $this->eventDispatcher?->dispatch($event);
            } catch (Throwable $e) {
                // The change is committed: the caller must be able to tell
                // this from a change that failed. The message of a foreign
                // listener is left out, it can hold anything.
                try {
                    $this->logger?->error('Vault change saved, but a listener of its event failed', [
                        'event'          => $event::class,
                        'exceptionClass' => $e::class,
                        'code'           => $e->getCode(),
                        'thrownIn'       => $e->getFile() . ':' . $e->getLine(),
                    ]);
                } catch (Throwable) {
                    // The caller must learn that the change is saved, logged or not.
                }

                throw MutationNotificationException::forListenerFailure($e);
            }
        };
        if ($this->mutationTransaction?->isActive() === true) {
            $this->mutationTransaction->afterCommit($dispatch);
        } else {
            $dispatch();
        }
    }
}
