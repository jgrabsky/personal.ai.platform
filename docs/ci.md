# Continuous integration

CI proves that a candidate revision passes the repository checks. A successful workflow run, merge, candidate build, digest, attestation or artifact upload does not authorize production deployment.

## Local commands

From the repository root, using `python` on Windows and Linux:

```
python tests/run_offline.py
python tests/run_dependency_checks.py
```

On Linux, require the POSIX cases that Windows may skip:

```
python tests/run_offline.py --require-posix
```

Hosted Linux CI also runs native infrastructure qualification after installing the pinned Ansible tooling:

```
python tests/run_infra.py
```

That command requires Linux, `systemd-analyze` and `ansible-playbook`. It is not part of the SURFACE offline suite. Native qualification also applies the shared verifier directory and runtime-protection tasks to a disposable fixture, checks symlink-target preservation, shared-parent ownership and a second identical application. Those filesystem tasks are the same definitions used by the installation role. Native qualification also applies the shared GitHub CLI provisioning tasks to a disposable root-controlled fixture, checks service-identity execution, write denial, digest refusal, symlink rejection, replacement, interrupted-state recovery, stale-pin refusal and identical reapplication. Native qualification also provisions disposable synthetic signer policy, checks service-identity readability, write denial, replacement authority, interrupted-state recovery and identical reapplication, then acquires fixture trust roots without signer policy or replay state. Native qualification also bootstraps disposable synthetic replay state through the shared Ansible tasks, checks create-once publication, service-identity read access, write denial, existing-state preservation, state-loss refusal and identical reapplication, and confirms identical verifier installation preserves selector inode and modification time. Native qualification also executes the operational replay-state playbook and CLI wrapper in fail-closed and isolated chroot checks without creating host operational replay resources. Native qualification also renders the Ollama unit, verifies it with `systemd-analyze`, exercises GPU readiness and discovery classification against disposable synthetic fixtures, and checks privileged helper execution plus bounded start-limit exhaustion on disposable systemd units. Native qualification also applies the production Ollama notification, handler, activity-recheck and lifecycle verification tasks to a disposable systemd fixture, including a stale healthy invocation, identical reapplication, busy-activity refusal, omitted-transition detection and failed-start refusal. Hosted runners do not provide the production AMD GPU. The same chroot, isolated from the network, runs the operational controller as the service identity and confirms that due trust refresh proceeds while discovery stays deferred. The fixtures never use system Python, the runner GitHub CLI, production key material or operating-system directories as mutable targets. Live host installation, signer-policy provisioning, trust-root acquisition and replay-state bootstrap remain later authorized checks.

The offline suite needs PyYAML, which is already pinned in `ansible/requirements.txt`. CI installs that pin from `ansible/requirements-offline.txt` with pip hash verification. The offline suite must not need network access, GitHub credentials, SSH, GEEKOM, inference, a GPU, private inventory or model downloads. Verification-controller tests use synthetic transports, ephemeral test keys and isolated temporary directories.

Local candidate packaging, using a disposable output directory outside the working tree:

```
python ops/platform_candidate.py generate --repo . --output-dir <disposable-dir> --commit <40-character-sha>
python ops/platform_candidate.py validate --bundle <bundle> --manifest <manifest> --commit <40-character-sha> --context local
```

A locally generated bundle is useful for packaging checks. It is not a retained CI candidate and is not production authorization.

## Supported assumptions

- GitHub-hosted `windows-2025` and `ubuntu-24.04` runners.
- Python 3.12, matching the Ubuntu 24.04 controller. Local Windows development may use a newer CPython if the offline suite still passes.
- Version-controlled text files, including `.gitattributes` and `.gitignore`, must remain LF in the working tree. `.gitattributes` sets `eol=lf` so Git for Windows `core.autocrlf=true` checkouts do not rewrite those policy files to CRLF.
- Windows may skip directory-symlink, file-symlink and POSIX marker-mode tests when the filesystem does not support those semantics. Windows also skips directory-symlink replacement cases because `os.replace` cannot overwrite an existing directory symlink.
- Linux CI fails if any of the six previously mandatory POSIX cases, the installed current-selector readiness case, the verifier selection case, the POSIX signer-policy cases, the trust-cache recovery and independent acquisition cases, or the replay-state symlink and ownership cases are missing or skipped.

## Jobs and check names

| Job / check name | Purpose |
|---|---|
| `windows-offline` | Deterministic offline tests on Windows |
| `linux-infra` | Native systemd, Ansible syntax, template rendering, isolated verifier startup and disposable Ansible filesystem qualification on Linux |
| `linux-offline` | Deterministic offline tests on Linux, including POSIX enforcement. It always evaluates `linux-infra` and fails unless that job succeeded |
| `dependency-integration` | Bounded PyPI pin and resolution checks |
| `release-candidate` | Trusted main-push packaging, validation, attestation and 90-day artifact staging |

Required merge checks remain `windows-offline` and `linux-offline`. `linux-offline` uses `if: always()` and fails unless `linux-infra` concluded `success`. A failed, cancelled or skipped native qualification therefore fails the required Linux check instead of skipping it. GitHub treats a skipped required check as successful, so the required job must conclude `failure` in those cases. `dependency-integration` and `linux-infra` remain mandatory for candidate generation. `release-candidate` is skipped on pull requests and is not a merge check.

## Candidate generation

After a push to `main`, the existing `ci` workflow may generate a release candidate only when all of the following are true:

- The repository is `jgrabsky/personal.ai.platform`.
- The event is `push`.
- The ref is `refs/heads/main`.
- `windows-offline`, `linux-infra`, `linux-offline` and `dependency-integration` each concluded `success`.
- The workflow has not been cancelled.
- The source checkout resolves to the event SHA.
- Live `main` still equals that SHA, checked before generation, after validation and again immediately before attestation and retention.

Pull requests, forks, feature branches, tags, `workflow_dispatch` and unsuccessful prerequisite jobs do not generate an eligible candidate. The candidate job uses the existing CI workflow as the source of trust. It does not use `workflow_run` or `pull_request_target`.

The candidate contains:

- A self-contained Git bundle named `personal.ai.platform-<commit>.bundle`, advertising only `refs/heads/main` and including the reachable history of the eligible commit.
- A versioned JSON manifest named `personal.ai.platform-<commit>.manifest.json`.
- Portable GitHub attestation material named `attestation.sigstore.json`.

The bundle is built from Git objects in an isolated temporary repository. Untracked files, ignored files and unrelated local branches are excluded. Byte-for-byte reproducibility of independent `git bundle` runs is not assumed. After a candidate is retained, later promotion must preserve those exact bytes.

The manifest records schema version, repository identity, source commit, source tree, source ref, workflow identity, event, run ID, run attempt, artifact format, bundle filename, byte size and SHA-256. Canonical JSON uses sorted keys, UTF-8 and a trailing newline. Attestation identifiers are issued after the manifest is written and are not embedded in it. The GitHub artifact archive digest is not the bundle digest. The bundle SHA-256 is the production content identity.

## Integrity and provenance

Independent downloaded-artifact validation first checks manifest structure, types, repository identity, source identity, workflow identity, filename, byte size and SHA-256. Only after those checks succeed does it inspect Git bundle integrity, cloneability, commit and tree identity, required entry points, executable modes, LF policy files and content hygiene. Standalone validation treats candidate content as untrusted and does not execute candidate-supplied Python, shell or Git hooks. Generation-time smoke testing uses the trusted source checkout, not downloaded candidate code. Static inspection does not prove complete deployment compatibility.

GitHub-native provenance uses `actions/attest` v4.2.2 pinned at `1e69f48acb82d1966a394da916b4c1698aa569d6`. The attestation subjects are the bundle and the manifest. Verify a downloaded candidate with GitHub CLI, constraining repository, signer workflow, source digest and source ref:

```
gh attestation verify personal.ai.platform-<commit>.bundle --repo jgrabsky/personal.ai.platform --signer-workflow jgrabsky/personal.ai.platform/.github/workflows/ci.yml --source-digest <commit> --source-ref refs/heads/main
gh attestation verify personal.ai.platform-<commit>.manifest.json --repo jgrabsky/personal.ai.platform --signer-workflow jgrabsky/personal.ai.platform/.github/workflows/ci.yml --source-digest <commit> --source-ref refs/heads/main
```

Verify the retained portable attestation material the same way:

```
gh attestation verify personal.ai.platform-<commit>.bundle --repo jgrabsky/personal.ai.platform --bundle attestation.sigstore.json --signer-workflow jgrabsky/personal.ai.platform/.github/workflows/ci.yml --source-digest <commit> --source-ref refs/heads/main
gh attestation verify personal.ai.platform-<commit>.manifest.json --repo jgrabsky/personal.ai.platform --bundle attestation.sigstore.json --signer-workflow jgrabsky/personal.ai.platform/.github/workflows/ci.yml --source-digest <commit> --source-ref refs/heads/main
```

Both subjects must verify against the same trusted workflow, source digest and source ref. The implemented adapter also requires one shared provenance statement, authenticated certificate claims and independently supplied trust policy. An attestation from an unrelated workflow in the same repository is not sufficient. An unattested checksum file is not proof of authenticity. Manifest self-consistency is not trusted authenticity. Successful provenance verification is not production authorization.

The candidate job permissions are `contents: read`, `id-token: write`, `attestations: write` and `actions: read`. `actions: read` is used only to detect an existing artifact for the same workflow run. Pull-request jobs remain read-only. The workflow does not grant `contents: write`.

## Retention, retries and stale candidates

Verified candidates are uploaded with `actions/upload-artifact` v7.0.2 pinned at `cf430e030ddbb5b0abf93d22962f4752f3646cd9`. Retention is 90 days. The artifact name is `release-candidate-<commit>`. Upload uses an explicit allowlist and fails if a required asset is missing. Overwrite is disabled.

If a candidate artifact already exists for the same workflow run, generation fails closed and preserves the previous evidence. A rerun after a partial failure may produce a new bundle; Git bundle bytes are not assumed to be identical across attempts. An incomplete, stale or failed build is not eligible for later promotion merely because an artifact exists.

Concurrency does not by itself prove freshness. Future production promotion must re-check that the selected bundle digest, manifest, attestation and source commit still match the independently approved revision. There remains a short race between the final live-main check and artifact upload; promotion must treat a superseded commit as ineligible.

No GitHub Release, draft release or production tag is created by this workflow.

## Content hygiene

Candidate screening reuses the repository prohibitions against live inventory, expected host configuration, credentials and live identifiers in the current tree. Reachable history is screened by path and by unique Git blob identity. Text blobs are inspected once for UUID, private-network address and private-key markers. Reachable history may contain the reviewed historical blob `config/host.json` at Git object `1648677dcc0a7354061be51f53d3b130df75b398`. Any other `config/host.json` blob is rejected. The current tracked successor remains `docs/history/reference-host.json`. History is not rewritten.

Screening cannot prove the absence of every possible secret format. It does not use an external scanning service. Suspected credential values are not printed.

## Timeouts

- Offline suite deadline: 480 seconds, plus a 15-minute job timeout.
- Dependency job deadline: 300 seconds, plus a 10-minute job timeout.
- Candidate job timeout: 20 minutes.
- Each PyPI request: 15 seconds, with two retries.
- Isolated pip resolution: 120 seconds. Timed-out process trees are terminated.

## Failure diagnosis

Offline failures are product or repository defects. Dependency-check output begins with `DEPENDENCY_CHECK` and a category such as `timeout`, `dns_or_connection_failure`, `tls_or_certificate_failure`, `remote_service_failure`, `missing_dependency_version` or `dependency_resolution_conflict`.

Candidate failures are fail-closed. Typical causes are an ineligible event, a superseded `main` SHA, a prerequisite that did not succeed, bundle or manifest mismatch, hygiene rejection, an existing artifact for the same run, or attestation/upload failure. Reproduce packaging locally with the generate and validate commands above. Do not use private host data.

Existing manual recovery remains available: copy an approved checkout or Git bundle and bootstrap with `bash ops/bootstrap-controller.sh --offline --bundle /path/to/platform.bundle <approved-40-character-git-commit>`.

## Reuse

Keep offline tests, bounded external checks, pinned actions, least-privilege workflow permissions and stable check names. Do not treat CI success, candidate retention or attestation as deployment approval. Trusted `main` candidate generation and attestation are implemented. Under AD-39 the candidate is the deployment input after DEV verifies every CI job, including `linux-infra`, and its provenance. An expired candidate is refused and never replaced by a local bundle. Production authorization is described in [architecture](architecture.md).

Actions artifacts require authentication and expire. Structural candidate validation alone does not prove trusted provenance. Operator inspection of a retained candidate, anonymous consumer verification and the verification-only controller are described in [authorization](authorization.md). Offline tests cover clock-health, operational refresh, repeated backoff, trust maintenance during backoff and static verification IaC inspection. Hosted Linux CI also renders the verification units, runs `systemd-analyze verify`, checks verification playbook syntax, starts the isolated verifier entry points and applies the shared verifier filesystem tasks twice against a disposable fixture. That qualification does not install units, enable the timer or prove live host idempotency. Hosted Linux CI also qualifies push deployment in `tests/native_push_deploy.py` with a disposable fixture, real transient systemd units and real Ansible.
