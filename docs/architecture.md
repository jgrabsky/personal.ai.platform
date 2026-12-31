# Architecture

These decisions govern infrastructure work in this repository. They supersede earlier assumptions that DEV would act as an Ansible controller.

## Roles

- The platform host is the Personal AI Platform.
- DEV and Surface are clients.
- The platform operates independently of its clients.
- Administration is available from any authorized client through standard SSH.
- GitHub is the authoritative source of infrastructure definitions.

## Execution model

Current operational capability remains operator-initiated:

- Ansible runs locally on the platform host.
- Deployment is operator-initiated through SSH.
- No continuously running deployment agent is required.
- Clients do not need Ansible, WSL, or BIOS changes.
- Privileged tasks use interactive sudo. Permanent passwordless sudo is not required.
- Deployment uses an explicitly approved full Git commit SHA and a clean isolated checkout of that revision.
- Manual recovery remains available from an approved checkout or Git bundle.

## Delivery architecture

The approved production delivery architecture is **Operator-Initiated Push Deployment with Host-Local Ansible**, accepted in 03C-05-ADR-01. It replaces the earlier "Option B — Approved Continuous Delivery" design. A successful merge, CI run, candidate artifact or attestation still does not authorize production.

- AD-37: DEV-initiated push deployment uses the existing PowerShell launcher, verified SSH and the existing GEEKOM host-local Ansible runtime.
- AD-38: Explicit operator confirmation plus interactive SSH and sudo authentication authorizes a production deployment. Normal deployment is forward-only; downgrade requires explicit rollback.
- AD-39: The deployment input is the existing CI-generated candidate, bound to an exact commit and tree, with protected CI eligibility and DEV-side provenance verification.
- AD-40: Deployment runs as a bounded host-local transient job with durable history, deployment-wide mutation exclusion, health validation and controlled recovery. Health validation includes the active operational baseline: service state, endpoint, required model presence, and for the ROCm profile current-invocation GPU discovery. A managed configuration change that requires a service transition is accepted only after the running invocation matches the installed startup contract. Installed files, systemd's loaded unit and the running process are distinct; daemon-reload alone does not prove that the current invocation executed the new contract.
- AD-41: Continuous polling is retired reversibly, only after successful acceptance of the replacement and under separate authorization.

### Disposition of earlier decisions

AD-01 through AD-14 come from the 03C-05B authorization record. AD-19 through AD-36 are defined in [authorization](authorization.md).

| Decision | Subject | Disposition |
|---|---|---|
| AD-01 | Publish reviewed source before production deployment | Retained |
| AD-02 | GitHub-hosted Actions for CI | Retained |
| AD-03 | Independent signed authorization of an exact release | Superseded by AD-38 |
| AD-04 | Immutable GitHub Releases | No longer required for delivery |
| AD-05 | Anonymous outbound HTTPS retrieval from GEEKOM | No longer required for delivery |
| AD-06 | Host-owned systemd deployment service | Amended by AD-40: transient job |
| AD-07 | Five-minute deployment polling | No longer required for delivery |
| AD-08 | Defer deployment during busy or uncertain inference | Amended: the deployment refuses immediately |
| AD-09 | Automated recovery of verified reversible changes | Amended by AD-40: one bounded reapplication |
| AD-10 | Private email notification and local deployment history | Amended: local history and direct reporting |
| AD-11 | Protected main branch with required CI checks | Retained |
| AD-12 | Native Cursor Bugbot review with explicit manual fallback | Retained |
| AD-13 | No additional spending initially | Retained |
| AD-14 | Reusable deployment conventions in this repository | Retained |
| AD-15 | Wording unavailable | Unknown; no conflicting requirement identified |
| AD-16 to AD-18 | Wording unavailable; PR #2 implemented them as candidate generation | Candidate generation retained under AD-39 |
| AD-19, AD-21, AD-23 | Signed authorization, sequence, approval lifetime | Superseded by AD-38 where they conflict |
| AD-20 | Signing-key custody | Retained |
| AD-22, AD-26 | Immutable releases, five-minute timer | No longer required for delivery |
| AD-24 | Current main at promotion | Amended: checked on DEV after operator confirmation and before dispatch |
| AD-25 | Provenance and trust freshness | Amended by AD-39: verified on demand on DEV |
| AD-27, AD-30, AD-31, AD-33, AD-35 | Verifier operation | Continue to govern the retained verifier while it operates |
| AD-28 | Separate privileged apply controller | Superseded with E5 |
| AD-29 | Protected deployment state | Amended by AD-40: root-controlled deployment record |
| AD-32 | Qualify logic before host integration | Retained in principle |
| AD-34, AD-36 | Signer policy and replay state | Preserved unmodified |

AD-38 also supersedes the OPEN-01 "no unsigned fallback" rule where it conflicts with AD-37 through AD-41. OPEN-02 is retired as superseded by AD-38. E5-OBS-01 and 05G-OBS-01 do not apply to this architecture. E4-OBS-03 and E4C-04-OBS-02 apply to staging. The E4 workstream is closed and E4C-DEF-04 is accepted. Signing material is preserved, and the operating verification timer stays in place until separately authorized retirement. E4C-05-OBS-06 is incidental bytecode hygiene in an installed revision.

The deployment record under `/var/lib/personal-ai-platform/deployment` is operational history. It is separate from the AD-36 authorization replay state, which push deployment never reads or writes.

Repository visibility: DEV uses authenticated GitHub CLI access and the host needs no GitHub access. Candidate generation still depends on public visibility, because GitHub artifact attestations for private repositories require GitHub Enterprise Cloud and `ops/platform_candidate.py` checks `main` with anonymous `git ls-remote`. Making the repository private would stop new candidates, and deployment would refuse them until that dependency is resolved.

### Trust and residual risk

The host orchestrator, `ops/platform_push_host.py`, is read from the committed launcher checkout on accepted `main` and pinned by SHA-256 in root-controlled storage. It is never loaded from the candidate. Privileged playbooks run from root-controlled checkouts. Recovery logic comes from that pinned orchestrator, and recovery reapplies the root-controlled copy of the last good revision, so it does not depend on the failed revision.

Root-run commands get a fixed environment and `PATH`, the `ansible.cfg` of the verified checkout and a private temporary directory per run. Git runs without system or user configuration, hooks or ownership exceptions.

The controller virtual environment and private baseline remain operator-owned, as before, and root executes that environment. The orchestrator refuses inputs owned by another identity or writable by others. Group write access is accepted only for the operator's private group.

The deployment job carries `--lock-anchor=ansible-playbook`. Every retained `ops/platform_lock.py` assigns nested acquisition to the outermost ancestor whose command line contains that name, so nested playbooks share the job's lock and cannot release it. The job passes its own PID explicitly and refuses lock content it cannot classify.

The operator holds general sudo authority and is a trusted administrator. These controls guard against mistakes, other local identities and accidental substitution. They do not separate the operator from root and do not contain a compromised DEV or a malicious administrator. A candidate that passed protected `main` runs its playbooks as root.

## Scope

Infrastructure-as-code in this repository is limited to Personal AI Platform infrastructure.

Applications that consume the platform keep independent repositories and infrastructure definitions.

This increment manages the pinned Ollama runtime and a pinned standalone llama.cpp runtime on native `/srv/ai` storage. Ollama ROCm remains the default production profile. Ollama Vulkan, llama.cpp HIP and llama.cpp Vulkan are independently selectable alternate profiles. Ordinary deployment installs the standalone runtime, keeps it stopped, and restores the Ollama ROCm profile. Only one inference runtime is active at a time. Routine playbooks never partition or format disks. Model acquisition, backend switching and explicit GPU qualification are separate operator actions and are not part of ordinary deployment. Infrastructure readiness, runtime readiness, model readiness and inference qualification are independent states. Conflicting host mutations take one host-local lock.

The reusable implementation checks mount presence, filesystem type, independence from root, reviewed identity, and both device and usable capacity. Host-specific identities and capacities stay outside Git.

## Data boundaries

The public repository may contain reusable automation, sanitized examples, tests, architecture decisions, and bootstrap or recovery instructions.

Keep these off the Git checkout:

- Real host inventory
- Filesystem UUIDs and disk identifiers
- Credentials and private keys
- Installation evidence, logs, fact caches, diagnostic reports and backups
- Generated operational state

## Server-local layout

Minimal bootstrap identity lives on the root filesystem:

```
/etc/personal-ai-platform/bootstrap.expected.json
```

That directory is owned by root. The identity file is root-owned and readable by the deployment operator.

Ollama runtime files live on the native AI filesystem:

```
/srv/ai/runtimes/ollama/<version>/
/srv/ai/runtimes/ollama/current
/srv/ai/runtimes/llamacpp/<version>/hip/
/srv/ai/runtimes/llamacpp/<version>/vulkan/
/srv/ai/runtimes/llamacpp/<version>/rocm/
/srv/ai/models/ollama/
/srv/ai/models/llamacpp/
/srv/ai/cache/ollama/
/srv/ai/cache/llamacpp/
```

The `/srv/ai` mount root remains root-owned. Runtime binaries stay root-owned. The dedicated `ollama` service account owns the Ollama model and cache directories. The dedicated `llamacpp` service account owns the llama.cpp cache directory and receives read-only access to the approved Qwen4 weight blob. `/mnt/models` is unused by this increment.

Ordinary controller layout, used only after `/srv/platform` matches that reviewed identity:

```
/srv/platform/controller/
  revisions/<commit>/   Clean detached checkout of the approved commit
  venvs/<commit>/       Revision-specific Ansible controller environment
  venv/                 Symlink to the selected working environment
  managed/active-revision  Applied platform revision, recorded only after successful configuration
  private/
    inventory.yml
    expected.yml
    controller-freeze.txt
```

Recovery is explicit and uses:

```
~/.platform-controller/
```

Ordinary deployment does not fall back to the recovery controller. Controller-root overrides, symlinks and alternate paths cannot bypass the storage checks.

DEV private notes, if needed, belong under `D:\AI-Platform\private`. Disposable DEV files belong under `D:\AI-Platform\temp`.

## Identity enrollment

A new installation does not trust whatever filesystem is currently mounted at `/srv/platform`. Discover the live identity, review it, then enroll the reviewed UUID. Bootstrap compares the live mount with that enrolled value before writing beneath `/srv/platform`.

## Source access

The controller needs read access to the approved commit. It does not need Git write permission.

- If the repository is publicly readable, clone over HTTPS.
- If the repository is private, copy a Git bundle or an existing checkout from an authorized client, or use a server-local read-only deploy key.
- Offline bundle deployment is explicit. Fetch failures are not ignored.
- After successful trusted `main` CI, the repository may stage a self-contained Git bundle and manifest as a release candidate. Staging, digest verification and GitHub-native attestation do not authorize production execution.
- Production execution requires provenance verified on DEV and explicit operator authorization under AD-38.
- Do not embed credentials in this repository.

## Controller packages

The platform needs `git`, `python3` and `python3-venv`. `python3-venv` provides `ensurepip`, so a virtual environment can install the pinned controller packages without system-wide `python3-pip`. Each approved commit gets its own environment, created directly in its permanent directory. The active symlink is replaced only after that environment is verified, and execution is checked through the symlink. Python package installation needs network access unless the packages are already cached.

## Completed baseline

Ubuntu installation and storage configuration were completed and verified on 22 December 2026. That installation is the accepted baseline. Preserve the layout and the existing fstab.

Public mount intent:

| Mount | Role | Filesystem |
|---|---|---|
| `/boot/efi` | EFI | vfat |
| `/boot` | Kernel and initrd | ext4 |
| `/` | System | ext4 |
| `/srv/platform` | Platform data and controller | ext4 |
| `/srv/ai` | AI runtime data | ext4 |
| `/mnt/models` | Portable model storage | ntfs-3g |

`/var` remains on the root filesystem. Swap is a file on root. LVM reserve stays unused.

Filesystem identities, device capacity and usable capacity are private expected values. Discover and review them on the server before accepting them as the trusted baseline. `fuseblk` alone does not prove NTFS identity. A `fuseblk` mount is accepted only when the underlying device type is `ntfs` or `ntfs3`.

## Recovery when `/srv/platform` is unavailable

1. Keep using SSH and the root filesystem.
2. Bootstrap with `--recovery` from an approved commit.
3. Run discovery and validation. Validation fails closed while required mounts are missing.
4. Restore the missing filesystem from the accepted baseline. Do not recreate mountpoint contents on the root filesystem.
5. After `/srv/platform` matches the enrolled identity again, bootstrap the ordinary controller path.
