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

Approved future direction, not yet implemented on the host:

- Production authorization is an independent signed approval of exact tested bytes. See [authorization](authorization.md). Read-only release inspection and dry-run publication planning do not authorize publication.
- Production releases will be immutable GitHub Releases.
- The platform host will retrieve published releases anonymously and poll on a host-owned five-minute schedule. See AD-26 through AD-33 in [authorization](authorization.md).
- Discovery, verification and staging are unprivileged. Privileged apply remains a separately protected later controller.
- Host apply, recovery automation, live systemd installation and notification remain later increments. Verification-only systemd and Ansible definitions may exist in source before any host installation.
- A successful merge, CI run, candidate artifact or attestation still does not authorize production.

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
- Production execution requires independently verified provenance and a separately signed authorization of those exact bytes.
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
