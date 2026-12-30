# Independent production authorization

> **Historical status.** AD-37 through AD-41 in [architecture](architecture.md) now govern production delivery. Where they conflict, AD-38 supersedes the signed-authorization and sequence requirements (AD-19, AD-21, AD-23), the separate apply controller (AD-28), E5 and the "no unsigned fallback" rule below. OPEN-02 is retired as superseded. The text below is kept because it still describes the retained verifier. Signing material, signer policy, replay state and the operating timer are preserved unmodified.

CI success, candidate retention and GitHub attestation do not authorize production deployment. Production apply requires a separately signed authorization of the exact tested bytes.

This document describes the local authorization, verification and promotion-preflight foundation. It does not provision production keys, publish releases or deploy the host.

## Approved decisions

- AD-19: production authorization uses OpenSSH Ed25519 SSHSIG in namespace `production-approval@personal.ai.platform`.
- AD-20: the future production signing key is dedicated, passphrase-protected, held primarily on DEV, backed up offline in encrypted form, excluded from ssh-agent, separate from SSH authentication keys, and absent from GitHub, Actions, repositories and deployment hosts.
- AD-21: authorizations carry a monotonically increasing signed sequence. Highest accepted sequence, currently deployed release, last known-good release and pending verified authorization are distinct. Rollback requires a new higher sequence.
- AD-22: production releases will be immutable. Local preflight requires that policy. Immutability is not enabled by this increment.
- AD-23: maximum authorization lifetime is seven days. Expiration prevents a new deployment. It does not invalidate an existing successful deployment or required recovery.
- AD-24: promotion requires the candidate commit to be current `main`. A published valid authorization remains applicable after `main` advances.
- AD-25: live provenance verification uses the official GitHub CLI. Trusted roots refresh every 24 hours and may be reused for at most seven days. Trust-root freshness is independent of the seven-day production approval lifetime.
- AD-26: the host owns a systemd-triggered verification cycle every five minutes. Accepted host installation left the service inactive and the timer disabled.
- AD-27: release discovery, verification and staging run unprivileged.
- AD-28: privileged apply is a separately protected controller. It is not implemented yet.
- AD-29: authoritative replay and deployment state remain independently protected.
- AD-30: discovery cache and rate-limit state persist across invocations and are never authoritative.
- AD-31: new verification requires an explicit trustworthy-clock check.
- AD-32: verification-controller logic is qualified before systemd, IaC and host integration.
- AD-33: operational host GitHub CLI execution uses only `/srv/platform/verifier/gh/gh` and the root-owned pin `/etc/personal-ai-platform/verifier/gh.sha256`. Readiness and invocation share one integrity contract. Workstation release tooling remains separate.
- AD-34: production verification accepts one independently approved dedicated Ed25519 public key for principal `production-approver@personal.ai.platform` in namespace `production-approval@personal.ai.platform`. The logical principal is a verification parameter and is not embedded in signed approval content. Signed approval content continues to bind `signer_key_id`. Production signing and publication remain disabled.
- AD-35: authenticated operational trust-root acquisition is possible without production replay state, candidate discovery, candidate retrieval, an operational verification cycle, timer activation or production authorization. Trust acquisition reuses AD-25 freshness policy and AD-33 executable integrity enforcement, remains credential-independent for public trust material, and does not establish production readiness by itself.
- AD-36: authoritative replay state is initialized only by an explicit privileged create-once bootstrap of the empty sequence-zero history at `/etc/personal-ai-platform/verifier/authorization-state.json`. Operational readiness and verification require that protected state. Installation, activation, discovery and ordinary verification never create or reset it. A durable initialization record blocks routine reinitialization after state loss. Sequence allocation remains independent under OPEN-02.

Option B remains in force: a successful merge or push to `main` never authorizes production by itself.

OPEN-01 is closed. Production approval remains independent OpenSSH Ed25519 SSHSIG in namespace `production-approval@personal.ai.platform`. The approved production principal is `production-approver@personal.ai.platform`. The future operator workflow may select a qualified candidate, review a concise summary, deliberately approve and unlock the signing key, then automate later signing and publication. The dedicated key, encrypted offline recovery, host verification and existing signature contract stay unchanged. Production signing and publication remain disabled. No unsigned fallback is permitted. The production public key is established. Private-key custody remains on the operator workstation.

OPEN-02 remains open. Production sequence allocation and durable issuance history are unresolved. This increment does not add a workstation ledger, host reservation mechanism or sequence reset.

## Trust boundaries

- Candidate bytes, manifests, attestations and release prose are untrusted until independently verified.
- Trust policy, allowed signers, revocation data and verification tools are supplied from outside the candidate.
- Structural candidate validity, cryptographic provenance, production authorization and promotion eligibility are separate verdicts.
- `ops/platform_authorization.py` verifies canonical approval bytes and reconciles candidate identity.
- `ops/platform_promotion.py` evaluates sequence policy and read-only promotion preflight.
- Live GitHub CLI attestation verification is implemented by `ops/platform_provenance.py`. Synthetic sealed provenance fixtures live under `tests/` and are not a production construction path.
- The trusted verifier process is the security boundary. Naming, private members and sealed objects do not isolate arbitrary code already executing inside that process. Candidate-controlled code is never executed.

## Authorization contract

Canonical JSON uses the existing sorted-key UTF-8 encoding with a trailing newline. Only schema version 1 is accepted. Duplicate keys, unexpected fields, non-canonical bytes, Boolean integers, invalid digests, ambiguous timestamps and inputs larger than 16 KiB are rejected.

Directly signed fields:

- `schema_version`, `kind`, `repository`, `repository_id`, `channel`
- `release_tag`, `action`, `sequence`, `approval_id`
- `source_commit`, `source_tree`, `source_ref`
- `workflow_path`, `workflow_run_id`, `workflow_run_attempt`
- `bundle_filename`, `bundle_byte_size`, `bundle_sha256`
- `manifest_filename`, `manifest_sha256`
- `attestation_filename`, `attestation_sha256`
- `issued_at`, `expires_at`, `signer_key_id`
- `previous_bundle_sha256`

Transitively bound through independently verified immutable content:

- Manifest workflow, event, run, attempt, tree and bundle identity, because the manifest digest is signed
- Bundle commit and tree, because the bundle digest is signed
- Portable attestation subjects, because the attestation digest is signed

Independently trusted policy, never taken from the candidate:

- Expected repository, repository ID, channel, namespace and signer identity
- Allowed-signers and revocation files
- OpenSSH public-key fingerprint of the independently approved production public key, used only for operator confirmation
- Application `signer_key_id`, the SHA-256 hex digest of the ASCII string `ssh-ed25519 <base64-key>`
- Trusted workflow, source ref and push event
- GitHub-hosted runner requirement
- Seven-day lifetime and five-minute clock skew
- Current `main` identity at promotion time
- Immutable-release requirement and production asset allowlist

Numeric GitHub release IDs, asset IDs and publication timestamps are excluded because they do not exist at signing time. Release tag `prod-<sequence>` is signed.

## Verification

Detached SSHSIG verification uses `ssh-keygen -Y verify` with an explicit identity, namespace, allowed-signers file and optional OpenSSH KRL revocation file. Verification does not read private keys or use ssh-agent. Missing tools, invalid trust files, timeouts and non-zero results fail closed.

Live provenance verification uses an explicitly selected official GitHub CLI executable. Operational host execution additionally requires the protected integrity pin and refuses PATH fallback. The adapter verifies the exact bundle and manifest, requires one shared SLSA provenance v1 statement covering both subjects, and reconciles authenticated certificate claims for repository, repository ID, signer workflow, source commit, source ref, event, runner, workflow run and attempt. Predicate contents are not treated as authenticated policy. Structural candidate validity, verified provenance, production authorization, publication eligibility and deployment eligibility remain separate. Successful provenance verification does not authorize production.

Trust roots are supplied independently of candidate assets. `gh attestation trusted-root` retrieves public Sigstore and GitHub trust material through TUF. An exported `trusted_root.jsonl` file has no built-in freshness expiration, so local policy records retrieval time separately from cryptographic verification. A validated cache may be reused for 24 hours. After 24 hours a refresh is due. A successful authenticated refresh replaces the cache as one recoverable generation. A failed refresh preserves previously validated roots and the original retrieval timestamp, and may continue to use them until the seven-day maximum age. Missing, malformed, untrusted, mixed, partial or expired roots block new trusted verification. File copies, modification timestamps and failed refresh attempts do not reset freshness. An unreliable clock fails closed. Candidate-supplied trust roots are rejected. Existing successful deployments remain operational if a later refresh fails.

Independent operational trust-root acquisition uses `ops/platform_provenance.py --acquire-trust-roots` and `ansible/playbooks/acquire-verification-trust-roots.yml`. That path observes clock health, reuses the AD-25 cache contract and, for operational host execution, the AD-33 protected GitHub CLI. It does not load signer policy, replay state, candidate discovery or the verification timer. Live host trust-root acquisition remains a later authorized check.

Credential-free portable verification is supported when a portable attestation, explicit trusted root and isolated GitHub CLI configuration are supplied. Hosted verification may use existing read authentication to fetch attestations. Network-assisted trust retrieval is distinct from verification with an already prepared trusted root.

Reconciliation reuses `ops/platform_candidate.py` for structural bundle and manifest checks, then requires sealed verified provenance for repository ID, workflow, source, run, attempt, runner and jointly attested subjects. An altered positive run ID in a structurally valid manifest is rejected once authorization and provenance are compared. Manifest provenance prose is not an authorization control.

Verification never executes candidate-supplied Python, shell or Git hooks.

## Sequence, rollback and expiration

Policy evaluation uses an injectable trusted UTC clock and explicit trusted state. Missing state is not treated as first-time initialization unless bootstrap is explicit.

Authorization ordering is independent of consecutive delivery. A valid authenticated sequence only needs to be greater than the trusted high-water mark. Intermediate sequence numbers do not need to have been received, accepted or deployed. Deployment compatibility, rollback preconditions and expiration remain enforceable across a gap.

Untrusted sequence claims in an unverified document are not authorization state. Policy evaluation consumes an approval that has already passed signature verification. An invalid, expired or unauthenticated higher sequence cannot advance trusted state and cannot prevent later consideration of an independently valid release. A newer ineligible authorization does not fall back to an older release.

Accepted outcomes include a new authorization, exact pending retry, already completed authorization, replay, conflicting sequence reuse, unauthorized downgrade and newly authorized rollback. A failed deployment does not lower the high-water mark. An invalid higher sequence cannot poison trusted state.

Initial host persistence is an explicit create-once bootstrap of empty sequence-zero state. Future privileged apply must update that state atomically under the existing host-local mutation lock. Evaluation and local test serialization remain separate from operational bootstrap.

## Promotion preflight

Unsigned candidate eligibility and signed publication eligibility are separate, so publication does not depend on circular prerequisites.

Expected production assets:

- `personal.ai.platform-<commit>.bundle`
- `personal.ai.platform-<commit>.manifest.json`
- `attestation.sigstore.json`
- `approval.json`
- `approval.json.sig`

Signed preflight verifies the detached SSHSIG with independently supplied trust policy. A Boolean success flag is not accepted as signature or provenance evidence. Preflight can report verification success. It never authorizes a GitHub write. A future publisher must recheck live `main` and draft bytes immediately before publication and verify published state afterward. Independent GitHub operations are not atomic. Host-side authorization verification does not require the candidate commit to remain current `main`.

## Operator release preparation

Read-only inspection:

```
python ops/platform_release.py inspect
python ops/platform_release.py inspect --historical
```

The command discovers the current `main` candidate, or the accepted historical candidate when `--historical` is used, retrieves that retained candidate, validates structure, verifies provenance and reports publication blockers. Source-tree identity is taken from the selected commit, including when `main` has advanced past a historical candidate. When several successful runs match the selected commit, the highest successful run ID is used. Multiple matching artifacts are rejected. It does not create a production approval, sign bytes or publish a release. Full digests remain available in the summary. Untrusted display text is sanitized.

Approval preparation, sequence allocation, ephemeral signing and dry-run publication planning are implemented for synthetic qualification. Production signing remains disabled. The ordinary coding-agent environment must not hold the production signing key. Future interactive signing belongs in a separate trusted operator environment and must revalidate the exact reviewed bytes immediately before signing. An interactive prompt alone does not protect a signing key from a compromised process.

Sequence allocation uses trusted operator history. Missing history does not reset the sequence to one unless first production initialization is explicit. GitHub tags, editable release metadata and unverified sequence claims are not trusted history. Sequence gaps remain permitted.

The dry-run publication plan lists future steps without performing GitHub writes. `github_write_authorized` and `publication_authorized` remain false. Disabled or unknown release immutability is a publication blocker.

## Anonymous consumer discovery

The host-facing consumer is `ops/platform_consumer.py`. One bounded cycle discovers public releases anonymously, retrieves lightweight approval metadata first, independently verifies the signed authorization contract, then retrieves and verifies the exact candidate bytes.

```
python ops/platform_consumer.py --discover-only
python ops/platform_consumer.py --allowed-signers <allowed-signers> --signer-identity <identity> --trusted-root <trusted-root.jsonl> --trusted-root-retrieved-at <utc> --staging-dir <disposable-dir>
```

Discovery does not use GitHub tokens, GitHub CLI authentication or workstation credentials. TLS verification and hostname checks remain required. On Windows, the consumer loads currently valid server-authentication roots from the local store because expired intermediate certificates in that store can otherwise cause OpenSSL to reject a valid GitHub chain. That Windows path uses the public `ssl.enum_certificates` API and the private `ssl._ssl._test_decode_cert` helper solely to skip expired roots. Linux continues to use the default certificate verification path. GitHub `latest`, titles, notes, publication order and unverified sequence claims are not authorization. Drafts, prereleases and non-`prod-<sequence>` tags are ignored. Incomplete pagination fails closed.

The publisher verifies repository release immutability before publication. The anonymous consumer verifies the `immutable` property of each published release being evaluated. The administrative immutability endpoint is not used during ordinary discovery. Missing, malformed or false release immutability is rejected. The actual tagged commit is resolved from the Git tag reference, including bounded annotated-tag dereferencing. `target_commitish` alone is not proof of the tagged commit.

The approved polling interval remains five minutes. Unauthenticated REST requests are limited to 60 per hour per IP. Conditional ETag requests still count against that unauthenticated quota. After repository identity is cached, an unchanged in-process cycle uses one conditional releases request. Twelve unchanged in-process cycles therefore use about twelve requests per hour, plus the initial identity check. A future host timer that starts a new process every five minutes uses two requests per unchanged cycle unless repository identity, ETag and inventory cache are persisted: one identity request and one releases request. Twelve such process starts therefore use about twenty-four requests per hour. Worst case remains bounded by five release pages and twenty requests per cycle. HTTP 304 reuses cached discovery metadata only as a hint and cannot authorize a changed or expired release. The consumer keeps a small remaining-quota reserve before asset retrieval. Local exponential backoff remains between 60 seconds and one hour. A valid numeric `Retry-After` or quota-reset delay is honored for as long as the resulting eligibility timestamp remains representable. Malformed guidance falls back to the local backoff. An unrepresentable server restriction defers verification. Persisted future eligibility is honored across restarts. Corrupted persisted eligibility defers rather than authorizing an early retry. Because the discovery cache is untrusted, a writer of that cache can also suppress discovery until a recorded future time. Rate limits honor `Retry-After`, reset time and bounded backoff. Empty inventory is not a deployment failure. Concurrent discovery in one staging directory is excluded by a PID lock. A leftover lock whose recorded process is no longer running is recovered; an unreadable lock fails closed.

Expected assets remain the five production files. Approval and signature are retrieved before the bundle. Redirects must stay on documented GitHub HTTPS hosts. Credentials are never forwarded.

A newer authenticated authorization that is expired, incomplete or conflicting blocks selection. The consumer does not fall back to an older release in that case. An unauthenticated higher sequence claim cannot poison host state. Sequence gaps remain permitted. Discovery does not advance trusted deployment state.

Verified handoff is a sealed in-process result bound to exact staged digests. It is not deployment authorization. Future apply must revalidate bytes, signature and freshness under the host mutation lock.

This consumer continues to verify the existing signed contract and does not introduce an unsigned fallback or a workstation authorization database. Host replay state remains independent of the operator workstation.

## Verification-only controller

`ops/platform_controller.py` performs one bounded verification cycle suitable for a later systemd oneshot service. It does not sleep, poll continuously, deploy, execute candidate code or authorize apply.

```
python ops/platform_controller.py --work-dir <dir> --state-file <state> --trust-dir <trust> --allowed-signers <allowed-signers> --signer-identity <identity> --clock-status reliable
```

`--clock-status` must be supplied as `reliable`, `unreliable` or `unknown` for a manual cycle. A UTC timestamp alone is not treated as proof of synchronized time. Unreliable, unknown or backward-moving time defers new verification. Discovery-cache timestamps cannot establish or revoke clock health.

The operational systemd invocation uses `--operational`. That mode observes clock health through `/usr/bin/timedatectl show --property=NTPSynchronized --value`, records the current host time under the same assessment, and enables authenticated trust-root refresh. It rejects a caller-supplied `--clock-status`. Missing `timedatectl`, timeouts, permission failures and unexpected responses are treated as unknown time and defer new verification.

The controller reads authoritative replay state and never writes it. It may persist an untrusted discovery cache, rate-limit backoff and a non-authoritative staging record. After restart it revalidates exact staged bytes with current policy, trust, clock and replay state. A staged success marker cannot bypass verification. Repeated HTTP 403/429 or exhausted-quota failures increase bounded backoff from the persisted consecutive-failure count. Local exponential delay remains capped at one hour. Valid representable `Retry-After` or reset metadata replaces that delay, including values longer than one hour. Malformed guidance does not replace local backoff. An unrepresentable restriction or corrupted persisted eligibility defers verification. The untrusted discovery cache cannot both honor long server restrictions across restart and independently prove that a future eligibility timestamp was not written locally.

Structured outcomes are `no-eligible-release`, `verification-completed`, `previously-verified`, `deferred`, `rejected`, `invalid-local-state` and `controller-failure`. Exit codes are `0` for a completed or empty cycle, `2` for deferral and `1` for rejection or controller failure. Output is sanitized JSON. `deployment_authorized` and `apply_authorized` remain false. `requires_revalidation_before_apply` remains true.

Trusted inputs remain the allowed-signers file, signer identity, optional revocation file, trusted-root cache and authoritative replay state. Untrusted persisted values include repository identity hints, ETag, inventory, quota metadata and staging records. Cache manipulation cannot change the approved GitHub destination or establish production approval.

### Trust maintenance during discovery deferral

Discovery eligibility governs release discovery, asset retrieval and staged-candidate revalidation. When refresh is enabled, which `--operational` always does, the controller still evaluates trust freshness and attempts a due refresh before it returns a discovery deferral. This applies to future eligibility of any length, corrupted eligibility and unrepresentable server restrictions. Manual cycles without `--refresh-roots` keep deferring immediately.

The separation follows the upstream services. Discovery restrictions come from the GitHub REST API at `api.github.com` and from GitHub release-download hosts. For `github.com`, `gh attestation trusted-root` needs no credentials and retrieves trust from the TUF repositories `tuf-repo-cdn.sigstore.dev` and `tuf-repo.github.com`. GitHub documents its primary and secondary rate limits for the REST and GraphQL APIs. That documentation does not apply them to the TUF hosts. Discovery continues to honor every recorded restriction in full.

Clock health and protected prerequisites take precedence. An unreliable, unknown or backward clock prevents refresh and discovery. Refresh during deferral also requires the same signer policy, GitHub CLI integrity and valid replay state as an eligible cycle. The independent `--acquire-trust-roots` path is unchanged.

A successful refresh replaces the trust generation and records the new retrieval time. The cycle still returns `deferred` with zero discovery requests and leaves the discovery restriction and failure count unchanged. Corrupted and unrepresentable restrictions stay on disk until controlled recovery. If replay state is invalid or no usable trust is available, the deferral reason also names that problem. Once discovery is eligible again, the next cycle rechecks the clock, replay state and trust before resuming. Both the restriction and the retrieval time persist across restarts.

Each cycle makes at most one acquisition attempt, bounded by the 60-second GitHub CLI timeout. The CLI itself tries each TUF download up to three times. After a failure the previous generation and retrieval time remain, and the next scheduled cycle tries again, so failures cost at most about twelve attempts per hour. Roots younger than seven days stay usable. At seven days or older, verification waits for a successful refresh.

Limitations: the TUF client does not expose `Retry-After` guidance, so the controller cannot honor a longer delay requested by a TUF host. A failed refresh that retains usable roots is not reported in the structured outcome. GitHub does not document whether an undisclosed service-wide restriction could cover both the API and its TUF host.

## Systemd and infrastructure definitions

The verification-only service is `personal-ai-platform-verify.service`. The timer is `personal-ai-platform-verify.timer`. Accepted host installation left the service inactive and the timer disabled. Production deployment is not enabled.

The timer starts one oneshot cycle about two minutes after boot and then every five minutes after the previous cycle becomes active. `Persistent=false` avoids a catch-up burst after downtime. systemd does not start a second copy of the same oneshot while a cycle is still running. If a cycle lasts longer than five minutes, the next timer elapse waits. The Python process does not sleep or poll. The controller still decides whether persisted backoff currently allows discovery. That backoff does not suspend trust-root maintenance.

The service runs as the dedicated `platform-verify` identity. It uses an explicit protected Python runtime, isolated interpreter mode, a fixed `PATH` of `/usr/bin:/bin`, and no operator home, GitHub token or sudo. Hardening is limited to controls compatible with Python, Git, OpenSSH, GitHub CLI, DNS, TLS and `timedatectl`: `NoNewPrivileges`, `PrivateTmp`, `PrivateDevices`, `ProtectSystem=strict`, `ProtectHome`, empty capability sets, and `ReadWritePaths` limited to the verifier state directory. Exit status `2` is treated as a successful deferral.

Installation and activation are separate. Ordinary platform deployment does not install or enable this timer. Installation copies verifier modules only from a clean checkout of the approved revision. A completed matching revision and runtime are reused. An incomplete selected revision is not rewritten in place. `current` and `venv` are switched together only after the revision is validated, and an interrupted switch is restored to the previous selection. Identical reapplication of an already valid matching selection preserves the existing selector symlinks, including inode and modification time. A mismatched selection cannot pass readiness. Installation readiness does not require production signer policy, replay state or a GitHub CLI integrity pin. An empty protected `gh` directory remains valid for installation. Activation requires a trusted verifier revision, the protected GitHub CLI executable, the protected integrity pin, successful shared integrity validation, signer policy, initialized authoritative replay state, clock-health adapter and writable cache and trust directories. Missing prerequisites stop and disable the timer. Installation does not create production keys, fake trust roots or initialized replay state.

The unprivileged verifier identity may refresh authenticated public trust roots in the verifier trust directory by running the existing official GitHub CLI TUF retrieval path. That cache is trusted only inside the verification process. Allowed-signers policy, signer identity, revocation material and authoritative replay state remain root-owned and read-only to the service. Retrieval age is stored only with the authenticated root metadata written by a successful refresh. A failed refresh preserves the previous roots and original retrieval time. Discovery cache cannot establish trust freshness. The future privileged apply controller must independently establish its own required trust. It must not rely solely on the unprivileged verifier's writable trust material, staging record or successful verification result. That independent trust establishment is a mandatory later requirement and is not implemented here.

Runtime protection sets ownership and mode on the installed runtime directory only. It does not recurse through virtual-environment contents and does not follow interpreter or directory symlinks. Legitimate `venv` interpreter links to system Python are preserved. System Python and other shared operating-system resources are not installation targets. Ordinary runtime files keep their existing executable or non-executable modes. A later ownership or mode check fails closed if the runtime tree is missing, not root-controlled, or writable by group or other.

The shared platform state parent `/var/lib/personal-ai-platform` is created explicitly as `root:root` `0755` before any verifier-owned descendant. Installation does not rely on implicit intermediate-directory ownership. An existing root-controlled parent is preserved. An unexpected owner, symlink or non-directory parent is rejected rather than rewritten.

| Resource | Owner | Group | Mode | Writer | Purpose |
|---|---|---|---|---|---|
| `/srv/platform/verifier/revisions/<commit>` | root | root | 0755 | root | Protected verifier source |
| `/srv/platform/verifier/venvs/<commit>` | root | root | 0755 | root | Isolated verifier runtime |
| `/var/lib/personal-ai-platform` | root | root | 0755 | root | Shared platform state parent |
| `/srv/platform/verifier/gh/gh` | root | root | 0755 | root | Official GitHub CLI after independent provisioning |
| `/etc/personal-ai-platform/verifier/gh.sha256` | root | root | 0644 | root | Authoritative GitHub CLI SHA-256 pin |
| `/etc/personal-ai-platform/verifier/allowed_signers` | root | root | 0644 | root | Independently provisioned signer policy |
| `/etc/personal-ai-platform/verifier/signer-identity` | root | root | 0644 | root | Verification identity |
| `/etc/personal-ai-platform/verifier/authorization-state.json` | root | root | 0644 | future apply only | Authoritative replay state |
| `/etc/personal-ai-platform/verifier/authorization-initialized` | root | root | 0644 | bootstrap only | Durable initialization record |
| `/var/lib/personal-ai-platform/verifier/trust` | platform-verify | platform-verify | 0750 | platform-verify | Authenticated public trust-root refresh |
| `/var/lib/personal-ai-platform/verifier/work` | platform-verify | platform-verify | 0750 | platform-verify | Discovery cache, backoff, staging |
| `/etc/systemd/system/personal-ai-platform-verify.*` | root | root | 0644 | root | Unit definitions |

A writable cache or staging directory is never an executable or policy search path. The service cannot rewrite installed verifier source, signer policy, authoritative replay state, controller revisions, model storage or unit files.

## Remaining boundaries

The protected pin contains exactly one lowercase SHA-256 digest and may end with a single newline. It is established only from independently verified distribution evidence supplied during authorized provisioning. Hashing whatever executable happens to be installed does not create trust. Archive digests and extracted executable digests are distinct. Operational invocation and production readiness require the authorized executable and pin locations and revalidate the pin immediately before GitHub CLI execution. Alternative matching resources are not accepted by those operational entry points. Shared integrity validation remains available to disposable native fixtures. A compromised root identity is outside the protection offered by a root-owned digest pin. The unprivileged verification identity cannot replace the executable or pin under the documented root-controlled layout.

GitHub CLI provisioning is a separate playbook from verifier installation, activation, ordinary deployment, trust-root acquisition and signer-policy provisioning. Identical reapplication preserves existing bytes. Replacement and interrupted-state recovery require explicit authority. The accepted host GitHub CLI installation remains in force. This increment does not replace that protected executable.

Protected signer policy lives only at `/etc/personal-ai-platform/verifier/allowed_signers` and `/etc/personal-ai-platform/verifier/signer-identity`. Both files are root-owned `0644` regular files. The allowed-signers file contains exactly one line: the approved principal, `namespaces="production-approval@personal.ai.platform"` and one Ed25519 public key. The identity file contains exactly the approved principal. Operational readiness and operational verification require those authorized locations, root ownership, protected ancestry, semantic policy validation and service-identity readability without service-identity write authority. A transient `--signer-identity` override cannot replace the protected identity. Provisioning consumes an independently approved public-only key and OpenSSH fingerprint. Hashing or accepting whatever file happens to be present does not create trust. Identical reapplication preserves bytes, inode and modification times. Replacement and interrupted-state recovery require explicit authority. Accepted host signer-policy provisioning remains in force.

Authoritative replay state lives only at `/etc/personal-ai-platform/verifier/authorization-state.json`. The durable initialization record is `/etc/personal-ai-platform/verifier/authorization-initialized`. Both are root-owned `0644` regular files. Sequence zero is an empty production acceptance history, not a valid release sequence. The first possible production sequence is one. Bootstrap writes only the accepted canonical `bootstrap_state()` bytes: initialized true, highest accepted sequence zero, and null pending, deployed and last-known-good records. It does not allocate a sequence, create an approval identifier or reinterpret the ordinary deployment as a signed production release. Publication is create-once: the temporary file is written, synchronized, assigned final root ownership and `0644` mode, synchronized again, then linked into place and cannot replace an existing destination. The parent directory is synchronized after staging cleanup. Identical reapplication preserves bytes, inode and modification times. Existing nonzero, pending or completed history is preserved. Corrupt, unsupported, unsafe or symlink state fails closed. If the initialization record exists and the state file is missing, routine bootstrap refuses. Loss of both local files cannot be distinguished from a never-initialized host and requires independent recovery evidence. Do not delete and recreate authoritative state as routine recovery. Installation, activation, trust acquisition and verification never bootstrap replay state. Future privileged apply remains responsible for authorized durable state transitions.

An OpenSSH fingerprint and an application `signer_key_id` are related but not interchangeable. The fingerprint is the operator-facing identity of public-key material, typically `SHA256:<base64>` from `ssh-keygen -lf` on a public-only key. The `signer_key_id` is the SHA-256 hex digest of the ASCII string `ssh-ed25519 <base64-key>`, implemented by `signer_key_id_from_public_key_line`, embedded in signed approval content and compared after successful SSHSIG verification. Neither value is derived from a private key.

Production signing, GitHub publication, immutable-release enablement, live replay-state initialization, timer activation, notification and deployment apply remain later increments. Manual SSH recovery remains available. OPEN-02 remains open.

## Future host polling contract

Source defines a host timer that can schedule one controller process every five minutes. That process must receive independently provisioned trust material and must not treat discovery cache as authorization. Accepted host installation left the timer disabled and inactive.

Trusted persistent host state:

- Allowed-signers file, signer identity and optional revocation file
- Trusted-root file and separately recorded retrieval time
- Host authorization replay state: initialized flag, highest accepted sequence, pending, deployed, last known-good and completed approval identities

Untrusted persistent cache, optional and never authoritative:

- Repository identity already verified
- Releases URL, ETag, completeness and inventory hint
- Rate-limit remaining, reset and consecutive failure count

Each new process without that cache performs repository identity discovery and one releases listing. After cache initialization, an unchanged invocation targets one conditional releases request. Asset retrieval occurs only after an eligible immutable `prod-<sequence>` hint is present. Interrupted discovery must leave trusted replay state unchanged. No daemon or database is required.

Future inspection uses `systemctl status personal-ai-platform-verify.timer` and the sanitized journal identifier `platform-verify`. Disablement stops the timer and leaves durable verifier state, signer policy, replay state and the existing manual recovery path in place. Offline qualification uses `python tests/run_offline.py`. Hosted Linux CI also renders the verification units, checks playbook syntax, starts the isolated verifier entry points and qualifies the shared verifier filesystem tasks against a disposable fixture. Live idempotency and host acceptance remain later authorized checks.
