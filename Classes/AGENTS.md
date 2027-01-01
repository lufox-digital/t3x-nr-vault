<!-- SPDX-License-Identifier: GPL-2.0-or-later -->
<!-- SPDX-FileCopyrightText: Lufox Digital GmbH -->
<!-- Managed by agent: keep sections and order; edit content, not structure -->
<!-- Last updated: 2026-08-19 | Last verified: 2026-08-19 -->

# AGENTS.md — Classes

## Overview
PHP sources for the nr-vault TYPO3 extension. PSR-4 namespace `Netresearch\NrVault\` rooted here.
Strict types, final classes, readonly properties, constructor promotion. DI via `Configuration/Services.yaml`.

## Key Files
| File | Purpose |
|------|---------|
| `Classes/Service/VaultService.php` | Core secret CRUD + rotation; binds vault adapters |
| `Classes/Service/VaultServiceInterface.php` | Public contract for store/retrieve/rotate/delete |
| `Classes/Crypto/EncryptionService.php` | libsodium envelope-encryption (plaintext ↔ ciphertext) |
| `Classes/Crypto/FileMasterKeyProvider.php` | Reads master key from filesystem (config-driven) |
| `Classes/Crypto/EnvironmentMasterKeyProvider.php` | Reads master key from env var |
| `Classes/Crypto/Typo3MasterKeyProvider.php` | Uses TYPO3 encryptionKey as fallback |
| `Classes/Audit/AuditLogService.php` | Tamper-evident audit log (HMAC hash chain); fans out to external sinks after the chain write |
| `Classes/Audit/Sink/AuditSinkRegistry.php` | Fan-out to external sinks; contains + counts per-sink failures |
| `Classes/Audit/Anchor/ChainTipAnchorService.php` | Publishes + verifies external chain-tip anchors (detects a full table reset) |
| `Classes/Audit/AuditChainAnchorStore.php` | In-DB chain tip in `sys_registry` (`tx_nrvault_audit_anchor`, ADR-034) |
| `Classes/Security/AccessControlService.php` | Per-secret tiers + operation permissions; sole admin-bypass seam |
| `Classes/Security/VaultPermission.php` | The operation enum every `isGranted()` call names |
| `Classes/Security/FrontendPlaceholderPolicy.php` | Frontend placeholder allow-set (ADR-035) |
| `Classes/Controller/SecretsController.php` | Backend module: list/create/rotate UI |
| `Classes/Controller/AjaxController.php` | AJAX reveal/copy endpoints |
| `Classes/Hook/FlexFormVaultHook.php` | Rewrites vault placeholders in FlexForms |
| `Classes/Hook/DataHandlerHook.php` | DataHandler integration for vault fields; fail-closed record copy/delete |
| `Classes/Hook/RecordDeleteCleanup.php` | Per-DataHandler state of record deletes; deletes the collected secrets once core has deleted the record |
| `Classes/Hook/WorkspaceDiscardCleanup.php` | Per-DataHandler state of workspace discards; deletes a discarded version's secret once no row holds it |
| `Classes/Hook/ReplacedSecretCleanup.php` | Deletes a secret that a record does not use any more: after a retype, after a new value or a clear of a shared secret, or after the record took over the identifier of the record it follows. It runs after the data map run and deletes only if no row of the same table and column holds the secret. Pass only an identifier the record itself stored, never a submitted one. |
| `Classes/Hook/SharedSecretDecision.php` | Whether a submitted change of a vault field would reach a record that has to keep the secret. Each data map path that rotates, replaces or clears the secret of a field has to ask it. Before you write or change such a path, read `DataHandlerHook::ownValueInsteadOfShared()` for TCA fields and `FlexFormVaultHook::processVaultSecretValue()` for FlexForm fields, and keep their order of questions and their answers in a workspace. Deletes of records and pages, discards and publishes do not ask this class: they have checks of their own. |
| `Classes/Hook/WorkspaceSecretDrafts.php` | What a workspace staged over a live secret (`tx_nrvault_workspace_draft`): creates, records and applies the drafts of TCA vault fields. `rotateLiveToDraft()` and `deleteDraft()` let `MutationNotificationException` through: wrap them in `runChange()`. `rotateTakingAccess()` and `stageScope()` return what their callable returns, in `DataHandlerHook` the error of a failed change: do not wrap them, `runChange()` returns nothing and would drop it. `WorkspacePublishScope` covers the publish, the creation of a draft, and its delete when that creation fails, never the rotation of a secret the version already holds: that runs under the rights of the editor. FlexForm fields have no drafts: such a change in a workspace is refused. |
| `Classes/Hook/PreparedVersionRows.php` | Writes the vault fields of a version for its publish and puts them back when the publish throws. Both hooks set a vault field of the version to the live identifier only through `write()`. Before `write()`, pass the column value you read to `heldBy()`. Use its result for the comparison with the live record and as `$held`, and the column value itself as `$stored`: after an earlier publish in the same PHP process failed and the row could not be put back, the column still holds the prepared value with the live identifier. When `write()` returns false, a later write changed the column: drop what you planned for the field. Core publishes the column as it is. So when the workspace recorded a clear and `heldBy()` returns `''` but the column is not empty, call `takeBack()` before you schedule the delete of the live secret. Schedule it only if `takeBack()` returns true. If it returns false or throws, catch and report that, do not schedule the delete, and call `write()` with the live identifier as for any other field. After the publish call `takeBack()` if the version is still there, or `forget()` if core removed it. Until then `holds()` keeps its secret. `TranslationSharedSecretResolver` asks `holds()` before a secret counts as unused |
| `Classes/Hook/VaultFailureReporter.php` | `report()` logs the cause and returns a message without it. Hooks run a vault change through `runChange()` or catch `MutationNotificationException` themselves: the change is saved. |
| `Classes/Hook/WorkspaceVersionLookup.php` | Stateless workspace questions of the hooks: target workspace, version of a live record, the versions holding an identifier, delete placeholder |
| `Classes/Hook/SecretTcaHook.php` | `tx_nrvault_secret` datamap guard; compensating rollback incl. MM ACL tiers |
| `Classes/Hook/PageSecretsHook.php` | Deletes the secrets that lie on a deleted page through the vault, or refuses the page delete. It moves them to the root for the time of the command, so a page with secrets can only be deleted through a command map. Do not read `pid` of a secret inside a page delete: it is 0 until the command ends. |
| `Classes/Hook/LanguageParentHook.php` | Leaves out a language parent or translation source the user may not edit, when translations of the table share vault fields. When core copies or translates a record on the page of the parent, the hook asks nothing, because core has asked for the right to edit the content of that page; a copy to another page needs the right to edit the parent, whatever its language. Core's own runs are recognised by the running command, not by the submitted data. The hook also drops a pointer that does not name exactly one record, and writes the checked value back into the data map. `DataHandlerHook` asks its `mayEditRecord()` before a synchronised TCA field takes over the identifier of the record it follows; never store it as the value of a secret. |
| `Classes/Hook/FlexFormSecretReferenceHook.php` | Leaves out a FlexForm column that would name a secret of another record. It must stay behind `FlexFormVaultHook` in `ext_localconf.php`. After a copy it empties what the copy still shares with the original where the kind of the record selects the data structure. A new way to write such a column through the DataHandler needs a case in `FlexFormSecretReferenceTest`. |
| `Classes/Utility/RecordId.php` | Reads the keys of data maps and command maps, the uid of a written record, and the uid a language parent or translation source names (`uidOfPointer()`), as core does. Hooks use it instead of `is_numeric($id)` or a `NEW` prefix: core takes every key of a data map that is no plain integer for a new record. |
| `Classes/Hook/NewRecordUidHook.php` | Makes the uid core reports for a new record the one it has created, which the clean-up of the other hooks relies on. It drops a submitted `uid` unless an administrator forces it. It must stay the first data map hook of the extension in `ext_localconf.php`. |
| `Classes/Command/VaultMigrateFieldCommand.php` | `vault:migrate-field` CLI |
| `Classes/Command/VaultRotateMasterKeyCommand.php` | `vault:rotate-master-key` CLI |
| `Classes/Upgrades/AuditHmacMigration.php` | Install-tool migration to HMAC chain (logic; version-neutral) |
| `Classes/Upgrades/AuditHmacMigrationWizard*.php` | Upgrade-wizard shells: TYPO3 14 (EXT:core API) and `…V13` (EXT:install API); `Configuration/Services.php` registers the one whose interface exists |

## Golden Samples
| Pattern | Reference |
|---------|-----------|
| Service with DI + interface | `Classes/Service/VaultService.php` |
| Crypto boundary (libsodium) | `Classes/Crypto/EncryptionService.php` |
| Controller (backend module) | `Classes/Controller/SecretsController.php` |
| Audit writer | `Classes/Audit/AuditLogService.php` |
| TYPO3 hook integration | `Classes/Hook/FlexFormVaultHook.php` |
| AJAX controller | `Classes/Controller/AjaxController.php` |
| Symfony Console command | `Classes/Command/VaultMigrateFieldCommand.php` |
| Upgrade wizard (both TYPO3 majors) | `Classes/Upgrades/AuditHmacMigration.php` + shells, registration in `Configuration/Services.php` |
| Interface-first API | `Classes/Service/VaultServiceInterface.php` |

## Setup
- `make up` — DDEV + TYPO3 v14 install
- `make shell` — container shell
- PHP `^8.2`, TYPO3 `^13.4 || ^14.3`

## Directory Structure
```
Classes/
├── Adapter/       # Vault backend adapters (LocalEncryptionAdapter, external)
├── Audit/         # AuditLogService, HashChainVerificationResult, AuditIntegrityReport
│   ├── Anchor/     # External chain-tip anchoring (ChainTipAnchorService, AnchorFileReader)
│   └── Sink/       # External audit sinks (syslog, NDJSON file, webhook) + registry
│                   #   + per-sink delivery state (SinkDeliveryStateRepository)
├── Command/       # Symfony Console commands (vault:*)
├── Configuration/ # ExtensionConfiguration wrapper
├── Controller/    # Backend module + AJAX controllers
├── Crypto/        # Encryption services + master-key providers
├── Domain/
│   ├── Dto/        # Filter + detail DTOs
│   ├── Model/      # Secret
│   └── Repository/ # SecretRepository
├── Event/         # PSR-14 events (SecretAccessed/Created/Rotated, BreakGlass*, …)
├── EventListener/ # TypoScriptVaultListener
├── Exception/     # OAuthException, AuditWriteException + domain exceptions
├── Form/          # FormEngine render types for vault fields
├── Hook/          # FlexFormVaultHook, DataHandlerHook, SecretTcaHook + their collaborators
├── Http/          # VaultHttpClient, OAuth token manager
├── Secret/        # Shared secret-pattern catalogue + redactor
├── Security/      # AccessControlService + VaultPermission, TechnicalActorContext,
│                  #   BreakGlassService, FrontendPlaceholderPolicy
├── Seeder/        # Demo data for vault:seed-demo (development only)
├── Service/       # VaultService, SecretDetectionService, VaultHealthService
│   └── Doctor/     # vault:doctor readiness checks (one class per control group)
├── TCA/           # VaultFieldHelper (TCA-time helpers)
├── Task/          # Scheduler tasks (OrphanCleanup, AuditAnchor, AuditVerify)
├── Upgrades/      # Install-tool upgrade wizards
├── Utility/       # IdentifierValidator, VaultFieldResolver
└── Widgets/       # Dashboard widgets (admin-only)
```

## Build/Tests
| Task | Command |
|------|---------|
| Lint | `make lint` |
| CS check | `make cgl` |
| CS fix | `make fix` |
| PHPStan | `make phpstan` |
| Rector (dry-run) | `make rector` |
| Unit tests | `make test-unit` |
| Functional tests | `make test-functional` |
| Mutation tests | `make test-mutation` |
| All CI | `make ci` |

## Code Style
- **PSR-12** + TYPO3 CGL (`.php-cs-fixer.dist.php`)
- `declare(strict_types=1);` on every file
- `final` classes by default; extend only where necessary
- `readonly` properties + constructor promotion
- No `@author` tags in docblocks
- DI via `Services.yaml` — avoid `GeneralUtility::makeInstance()`
- Doctrine QueryBuilder only — never `$GLOBALS['TYPO3_DB']`, never raw SQL
- Prefer `*Interface.php` seams at public boundaries (services, adapters, providers)
- Interfaces marked `#[ExtensionPoint]` are implemented by other extensions: never add a method or change a signature on one outside a major release — ship a separate interface instead (see `Documentation/Developer/Api.rst`, "Extension points"). A new extension point needs the mark, a sample in `Tests/Unit/Api/ExtensionPoints/` and an entry in that list

## Security
This directory contains the crypto + audit core. Review bar is high:
- **libsodium only** — no `openssl_*` fallbacks
- **Constant-time equality** — `hash_equals()`
- **Memory scrub** — `sodium_memzero()` once plaintext is consumed
- **No secrets in logs/exceptions** — pass `[REDACTED]` to context
- **Audit every access** — `AuditLogServiceInterface::log()` before returning plaintext
- **Identifier validation** — use `IdentifierValidator` (no path traversal, no control chars)
- **Access control** — per-secret tiers via `AccessControlServiceInterface::canRead/canWrite/canDelete/canCreate`; privileged *operations* (create, rotate, delete, manage_policy) additionally go through `isGranted(VaultPermission::…)`. Both before the mutation, never after
- **Local service mutation and audit share a transaction** — `VaultMutationTransaction` owns the stock local `store/rotate/delete/setEnabled` boundary from lookup through commit, and the copy of a live secret's access to a workspace draft (`WorkspaceSecretDrafts`; with `withLastStep()` in the transaction of the draft's rotation. A custom adapter without a shared transaction never runs that step: the caller must check whether it ran and do it afterwards), including both MM tiers and audit/registry on the same actual connection. Hold the chain lock until commit and publish sinks/events afterwards. Compensation on custom-adapter and DataHandler/TCA paths does not guarantee crash atomicity (ADR-050). A change that persists unaudited is a control failure, not a degraded success
- **A listener that throws after the commit is no failed change** — the service then throws `MutationNotificationException`, which is no `VaultException`. Commands, controllers, tasks and services such as `OAuthTokenManager` catch it separately, treat the change as done, and go on with the next row (`VaultMigrateFieldCommand`: the field still gets the identifier). A failed listener does not change the exit code of a command. Never undo or repeat the change, and never show the listener's message

### Audit log invariants
- `crdate` is bound into the entry hash and `log()` hardcodes `time()` — you cannot `log()` then `UPDATE crdate` without breaking `verifyHashChain()`. Backdated/historic rows require chain reconstruction in time order via the public static hashing API (`calculateHash()`/`calculateHashV2()`/`extractHashRow()`/`deriveHmacKey()`), mirroring `insertAndUpdateHash`; never delete rows (uid gaps are detected).
- Audit retention (`getAuditLogRetention()`, default 365d) is an advisory policy consumed by the Doctor audit check. Nothing automatically purges audit rows; `OrphanCleanupTask` touches only orphaned secrets. The configured policy does not prove that rows exist for a requested metrics window.
- `actor_type` separates manual reveals (`backend`) from automated (`cli`/`api`/`scheduler`); `AuditLogFilter` cannot filter on it — query the table directly.

### New backend submodule — completeness recipe
(1) register in `Configuration/Backend/Modules.php` (with its dedicated labels XLF); (2) add a card to the `submodules` list in `OverviewController::indexAction` (with localized title/description in `locallang_mod.xlf`); (3) add a `Documentation/Usage/Index.rst` section + a `Documentation/Images/*.png` screenshot; (4) exclude the controller in `Build/phpunit.xml` coverage (backend module render is E2E-covered) **or** unit-test its extractable logic. Not done = incomplete feature.

## Checklist
- [ ] `make ci` passes (cgl + phpstan + unit + fuzz) — and `make rector` run separately (not part of `make ci`, but a required CI gate)
- [ ] New public methods have interfaces + tests
- [ ] Audit log entry for any new secret operation
- [ ] TCA changes accompanied by `ext_tables.sql` update
- [ ] No new `GeneralUtility::makeInstance()` (use DI)
- [ ] PHPStan level untouched (check `phpstan.neon`)
- [ ] `ext_emconf.php` version bumped if publishable

## Examples
Look at real code — prefer Golden Samples above. No template snippets; copy from existing files.

## When Stuck
- Root AGENTS.md for project-wide rules
- ADRs: `Documentation/Developer/Adr/ADR-*.rst`
- TYPO3 v14 docs: <https://docs.typo3.org/m/typo3/reference-coreapi/main/en-us/>
- Invoke skill: `typo3-conformance` for extension standards
- Invoke skill: `php-modernization` for PHP 8.2+ patterns
