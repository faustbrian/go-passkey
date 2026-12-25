# Changelog

## Unreleased

- `ReadUserAnonymizePasskeyCompletion` wraps an absent checkpoint in
  `kernel.ErrUserAnonymizeCompletionPending`, keeping
  `ErrUserAnonymizeCheckpointAbsent` in the chain, so the kernel owner
  application's callers retry. Every other error is unchanged.

- Add `UserAnonymizeContributor`, the `passkey` consumer of user
  anonymization, and `UserAnonymizeMigrationSource`. In bounded batches under
  the kernel's pending admission and lawful-hold lock it deletes the user's
  enrollment and signin contexts and, when `Signup` is selected, the
  passkey-first signup contexts whose admission names the user, and clears
  every mapping's display label and last-used time, keeping the opaque user
  handle and the mapping, reference and credential IDs as pseudonymous
  tombstones. The final batch stores one signed `LifecycleAcknowledgementV1`
  (applied, or not-applicable when the user had no passkey handle or
  enrollment context), which `Status` and the trusted same-primary
  `ReadUserAnonymizePasskeyCompletion` authenticate.

- Record a WebAuthn clone verdict on signin. A genuine assertion that does not
  advance a non-backup-eligible credential's counter, for a ceremony issued
  after that counter was committed, runs the kernel credential-compromise
  command `identity.passkey.mark-compromised` (`clone-verdict-v1` schema): the
  ceremony is consumed, the protocol credential is marked compromised with its
  key erased, the mapping becomes `compromised`, the passkey generation
  advances, and the kernel disables the reference and advances the user version
  and credential epoch, which ends every session bound to it. It emits
  `passkey.compromised.v1` and one `identity.passkey.mark_compromised` audit
  record. The verdict's caller receives the ordinary signin denial; a
  concurrent loser can see Conflict, Unknown or Unavailable, as ordinary signin
  does. Management,
  enrollment and deletion assertions keep the plain denial. Install
  `CredentialCompromiseMigrationSource` from go-identity/postgres first.

- Pin go-identity/postgres at 7ed1c23b, which adds
  `Coordinator.TerminalReplayError`. No behaviour change here.

- Add `SigninConfig.LastLoginMethod` and `LastLoginMethodID`: a successful
  passkey signin records the method as the durable last-login observation
  inside its own commit. The policy must allow the method and both fields go
  together. The signup runtime and `NewMFASigninService` (with
  `NewMFASigninServiceWithCaptcha`) refuse them, since enrolled accounts
  complete in the MFA owner and never record.

- Report `passkey.ErrAlreadyDeleted` from password-proof `Delete` for the
  authenticated caller's own revoked reference with a fresh key, before proof
  preparation or consumption. The original key keeps its committed metadata;
  unowned, unknown and compromised references keep the generic denial.

- Report `passkey.ErrAlreadyDeleted` from current-session `DeleteOptions` when
  the authenticated caller's own reference is already revoked, before key
  admission and without a command, ceremony or effect. Unowned or unknown
  references keep the generic denial; the password-proof profile is unchanged.

- Allow explicit RS256 passkey profiles through the existing public WebAuthn
  owners, retaining ordered selection, the nil ES256 default and recovery-path
  eligibility. No algorithm fallback, new verifier or device trust is added.

- Bind opt-in packed self-attestation to original keyed-options intent while
  preserving legacy none digests. Consume the public WebAuthn owner for ES256
  enrollment and signin without adding device-provenance trust or another owner.

- Classify proven keyed-options rollback as `NotCommittedError` while retaining
  the original command and metadata-only recovery after a COMMIT disconnect.
  Unknown outcomes and current-policy failures remain fail closed.

- Opt into native CAPTCHA for identified and discoverable passkey sign-in,
  including MFA starts. Preserve original anonymous proof custody in the
  final transaction and apply the existing ceremony rate source.

- Verify an originally issued passkey session against the published native
  session-rotation adapter. Cover original authority, atomic rollback and
  committed recovery without changing passkey or session defaults.

- Advance the anonymization target's passkey authority across all existing
  RP namespaces without deleting credentials. Install the separate concurrent
  subject-prefix index before enabling this participant.
- Retain the current native MFA passkey mapping for the original investigator
  during exact protected Audit Export Work. No authentication or session
  authority is issued by the mapping check.

- Add the native `passkey` staged privacy contributor for complete retained
  subject metadata across every RP and mapping state. Export only safe reference
  IDs, passkey kind, creation time, optional label and last-use time; reject
  overflow instead of truncating. Require original registered tracking-enabled
  Work and a fully tracked native writer cohort; previously untracked history
  and direct SQL writers are not qualified by selecting the contributor.

- Ignore the deferred coordinator abort result explicitly, use a tagged
  stage switch and list every commit outcome in recovery for the Golib lint
  floor. Behavior is unchanged.
- Consume authentication v3 proof and assurance contracts while retaining
  stable v2 bearer credentials. Ceremony custody, original proof deadlines,
  session authority and durable passkey effects are unchanged.

- Admit explicitly selected completed passkey/TOTP sessions to resident-key
  removal. Retain original factor/enrollment authority, fresh action-bound UV,
  independent remaining-key safety and atomic session invalidation. The
  ordinary known-empty profile and default selection are unchanged.

- Explicitly select completed passkey/TOTP sessions for additional-key enrollment
  through the existing fresh-UV assertion, atomic registration authorization and
  credential creation phases. Retain original factor, session, credential and
  evidence deadlines without fallback. Key removal remains separately disabled.

- Explicitly select completed passkey/TOTP sessions for safe credential inventory
  and fresh action-bound UV label rename. Preserve original confirmed enrollment,
  factor generation, native mapping and session authority through protected
  mutation and final checks. Ordinary known-empty and other secondary-factor
  profiles do not become fallback paths; enrollment/removal are not enabled.

- Preserve original identified signin rate metadata for the explicitly selected
  passkey-primary/TOTP profile. Require the original canonical MFA selection and
  custody binding without account lookup, risk admission or consumption; a rate
  read still cannot issue a challenge or authenticate a user. Default and
  discoverable signin behavior is unchanged.

- Add an explicit native UV-passkey-primary to confirmed-TOTP challenge profile
  for identified and discoverable signin. Consume the genuine assertion and
  persist the original child atomically without any provisional session or
  CSRF credential. Retain original browser, remember, primary expiry and epochs
  through authenticated journal recovery; default enrolled-factor denial and
  known-empty signin/signup remain unchanged. Install the MFA owner's selected
  passkey-continuation migration and retain original journal envelope keys.

- Support explicitly selected Ed25519 and ordered mixed ES256/Ed25519 profiles
  through enrollment, passkey-only signup, signin and current-session key
  enrollment, rename and removal. Nil keeps ES256; empty, duplicate, unknown and
  RS256 selections deny. Original profile order remains bound to continuations.
  Last-key recovery counts only keys admitted by the current signin profile and
  finds a later selected key after earlier unselected mappings. Existing
  migrations, protocol verification and session/recovery custody are unchanged.

- Add explicit current-passkey-session UV removal with an independently usable
  resident ES256 key, atomic protocol/reference/mapping removal and affected
  passkey-session invalidation. Last-key removal and stale/substituted authority
  deny. Preserve original options/completion keys and metadata-only recovery
  under a newly authenticated surviving-key session. Install WebAuthn migration
  6 and selected kernel/MFA admissions before use; password-proof removal and
  independent password-session authority remain unchanged.

- Add `RegistrationOptionsForDelivery`, preserving the existing B API while
  exposing its genuine original UV authorization expiry alongside fresh options.
  B's later protocol TTL cannot substitute for that final delivery ceiling.
  Replays/errors return zero expiry and no options; no lease or proof is renewed.

- Expose original session-enrollment ceremony rate metadata through
  `SessionRegistrationRateSource`. Authenticate current session/CSRF and exact
  native intent against genuine assertion/registration records, without command
  admission, risk charging, consumption or expiry renewal. This is a read-only
  input to canonical HTTP verification throttling, not completion authority.

- Add explicitly selected additional resident-passkey enrollment under a current
  passkey session, without password proofs. Genuine action-bound UV consumes the
  assertion and creates registration options in one transaction; finalization
  atomically persists protocol/kernel/mapping and required lifecycle effects.
  Preserve original session/CSRF, intended label/origin/network, current factor
  and policy authority and the original assertion's absolute expiry. A/B retain
  distinct retry keys; C retains its stable original command without a key.
  Committed retries reveal metadata only, never another credential or session.
  Install WebAuthn migration 5; native mapping histories are unchanged. HTTP and
  reference selection remain separate work, and password-proof APIs are intact.

- Add opt-in current-passkey-session label management without a password
  credential or reusable proof. Original keyed options bind the session, target,
  metadata version, label, RP, origin and network; a genuine UV assertion is
  consumed atomically with the label CAS, protocol counter, current owners,
  protected risk and required audit/lifecycle. Matching retries and uncertain
  commits recover metadata only. Existing password-proof APIs remain unchanged;
  HTTP/reference selection and passkey-only deletion are separate work.

- Add explicit conditional assertion options, including keyed admission,
  through the existing discovery policy and protocol owners. Conditional
  presentation preserves original flow, UV, expiry, remember and reveal-once
  semantics and completes through genuine discoverable signin/session issuance.
  Ordinary discovery shares its original keyed command; identified admission
  remains distinct. No new migration, server protocol mode or browser-UI
  certification is introduced.
- Add read-only signup ceremony rate sources bound to genuine original browser
  custody, current directory and canonical prospective registration context.
  Return only anonymous-flow metadata with the original five-minute lifetime;
  reads neither expose prospective users nor admit risk or consume/create state.
- Add explicitly selected native passkey-only signup, original pre-auth cookie
  and remember custody, genuine resident/UV registration and atomic account,
  credential, RP mapping, known-empty MFA, authorization and session creation.
  Persist all three required lifecycle events; failures roll back together and
  only a newly acknowledged winner receives bearer/CSRF. Append selected owner
  migrations and native `SignupMigrationSource` before use; old histories remain
  unchanged. No email, password or recovery factor is invented.
- Add opt-in keyed signup options through the existing request-key owner and
  original-browser metadata recovery for options/completion. Matching retries,
  consumed/expired flows and ambiguous commits do not reconstruct challenges,
  repeat effects or redeliver authentication. Reference/HTTP and conditional
  signin remain separate composition work.

- Add native keyed self-user deletion through genuine signed delete proof and
  the configured password-reset recovery owner. Proof consumption, current
  factors/recovery, protocol key erasure, disabled reference, separate metadata
  and passkey authority successors, and exact removal audit/lifecycle share one
  transaction. Passkey sessions lose authority; the independent password
  session retains metadata-only original-key retry. Install the password
  deletion proof suffix after all selected histories and use the pinned kernel,
  MFA and WebAuthn removal owners. Removed IDs remain reserved, and inventory
  excludes their tombstones before bounded pagination.
- Add keyed self-user passkey label rename through a genuine fresh signed
  update action proof and the existing request-key/coordinator owners. Safe
  reference IDs and expected metadata versions bind one original command;
  matching retries return metadata only. Proof consumption, current authority,
  mutation risk, label CAS and exact required rename audit/outbox effects share
  one Work. Install the password management proof suffix, request-key history
  and explicitly allocated `MetadataVersionMigrationSource` before enabling
  this API or updated inventory. Preserve installed mapping/signin histories;
  append the next free version (3 after mapping1/signin2). Inventory versions
  now track label metadata separately from unchanged authenticating credential
  versions; old signin remains compatible, while inventory readers need the
  updated projection after a rename.

- Retain existing transport data names as exact root-module aliases, including
  the password owner's adapter-neutral primary request. Fields, native method
  signatures, diagnostic labels and serialization errors remain compatible;
  reflection now reports the defining root package.
- Add authenticated original-ceremony rate metadata reads for registration,
  identified signin and identifier-free signin. They preserve original browser,
  mode, identifier and expiry binding without account lookup, risk admission,
  challenge regeneration or proof consumption. Historical metadata is not a
  current-validity lease: native completion still revalidates and consumes once.
- Add opt-in keyed native registration and identified/discoverable signin
  options through the existing kernel request-key and recovery owners.
  Exact original input and browser/session possession retain one random
  command; matching retries return metadata only, never another challenge.
  Configure dedicated correlation digest keys and install the kernel's
  request-key history before enabling the additive APIs. Existing keyless
  methods and one-use completion semantics remain unchanged.
- Add explicitly selected identifier-free resident UV/ES256 signin with genuinely
  account-independent options and the risk owner's trusted anonymous-profile
  opt-in. The root-verified credential and opaque handle jointly select the
  current native identity/factor authority before atomic session issuance.
  Preserve original browser/remember/expiry custody, reveal-once issuance,
  metadata-only recovery and existing identified admission; ceremonies cannot
  switch between those modes.
  Reuse the existing installed signin context history. Signup, conditional UI
  and secondary-MFA fallback remain outside this selected profile.
- Add forward-only RP/handle/credential mapping history with RP-wide
  uniqueness and exact tenant/user partitions. Add current passkey session
  authority using the existing MFA owner, without adopting newer generations.
  Add selected existing-account resident/UV enrollment through genuine native
  action proofs and WebAuthn participation, with atomic initial references,
  retained original options context, exact creation events and metadata-only
  original-command recovery.
- Add explicitly selected native identified signin through the original
  preauthentication browser/remember flow, counted risk, genuine WebAuthn and
  atomic session effects. Add safe session-authenticated credential inventory.
  Keep anonymous options account-independent through the protocol owner's
  resident discovery, retaining the original private identifier admission and
  current-owner fences before session issuance. Signin checks active presence
  and one exact credential rather than applying enrollment's descriptor bound
  to all stored keys. These experimental APIs do
  not enable passkey-first signup, identifier-free login, MFA fallback or
  complete release-qualified workflow composition.
