# Operate the platform

Ansible runs locally on the platform host. Use SSH from any authorized client. Do not install Ansible on DEV or Surface.

Export these values after bootstrap. Ordinary deployment uses:

```
export CONTROLLER_ROOT=/srv/platform/controller
export REVISION=<approved-40-character-git-commit>
export ANSIBLE_CONFIG=$CONTROLLER_ROOT/revisions/$REVISION/ansible/ansible.cfg
export PLATFORM_PRIVATE_DIR=$CONTROLLER_ROOT/private
```

Recovery uses `CONTROLLER_ROOT=$HOME/.platform-controller` and the same exported variables.

Python dependency installation requires network access to the package index unless the required packages are already cached. Controller installs verify the published artifact hashes in `ansible/requirements.txt`. A complete offline package distribution mechanism is outside the current scope. Offline Git operation disables network clone and fetch.

## Initial bootstrap

The controller does not need to exist yet. Start from an approved checkout or Git bundle on the root filesystem.

1. Copy or clone the approved revision onto the server.
2. If `git`, `python3` or `python3-venv` is missing, install those packages with interactive sudo.
3. Discover storage identities and review them.
4. Enroll the reviewed `/srv/platform` identity:

```
bash ops/enroll-bootstrap-identity.sh --reviewed --platform-uuid <reviewed-uuid>
```

The enrolled file is `/etc/personal-ai-platform/bootstrap.expected.json`, owned by root and readable by the deployment operator.

5. Bootstrap ordinary deployment:

```
bash ops/bootstrap-controller.sh <approved-40-character-git-commit>
```

Offline bundle deployment:

```
bash ops/bootstrap-controller.sh --offline --bundle /path/to/platform.bundle <approved-40-character-git-commit>
```

A retained CI candidate bundle is compatible with this offline bootstrap path. Using that bundle still requires explicit operator authorization of the exact commit. Candidate generation, artifact retention and attestation do not authorize deployment.

Explicit recovery:

```
bash ops/bootstrap-controller.sh --recovery <approved-40-character-git-commit>
```

Ordinary deployment writes beneath `/srv/platform` only after the enrolled identity matches the live filesystem.

## Discovery

```
export CONTROLLER_ROOT=/srv/platform/controller
export REVISION=<approved-40-character-git-commit>
export ANSIBLE_CONFIG=$CONTROLLER_ROOT/revisions/$REVISION/ansible/ansible.cfg
export PLATFORM_PRIVATE_DIR=$CONTROLLER_ROOT/private

$CONTROLLER_ROOT/venv/bin/ansible-playbook \
  -i $PLATFORM_PRIVATE_DIR/inventory.yml \
  $CONTROLLER_ROOT/revisions/$REVISION/ansible/playbooks/discover-storage.yml
```

Before the controller exists, run the same discovery from the approved checkout:

```
python3 ops/platform_storage.py discover
```

Review UUID, block-device capacity, filesystem capacity and usable capacity. Do not commit those values.

## Validation

```
export CONTROLLER_ROOT=/srv/platform/controller
export REVISION=<approved-40-character-git-commit>
export ANSIBLE_CONFIG=$CONTROLLER_ROOT/revisions/$REVISION/ansible/ansible.cfg
export PLATFORM_PRIVATE_DIR=$CONTROLLER_ROOT/private

$CONTROLLER_ROOT/venv/bin/ansible-playbook \
  -i $PLATFORM_PRIVATE_DIR/inventory.yml \
  $CONTROLLER_ROOT/revisions/$REVISION/ansible/playbooks/validate.yml
```

Validation is read-only, requires a complete reviewed baseline, and remains read-only in check mode.

## Deployment

After validation passes, apply managed configuration from the same approved revision checkout. Check mode, a second unchanged run, and independent validation are required before treating a change as accepted.

Ollama installation is part of ordinary deployment. Ordinary deployment installs the Ubuntu Vulkan loader, Mesa RADV drivers and `vulkan-tools`, then keeps the ROCm profile active. Privileged tasks use interactive sudo. The service listens only on `127.0.0.1:11434`.

New and recovery bootstraps copy `ansible/inventory/localhost.example.yml` only when the server-local inventory is absent. That example does not set `ansible_become`. Privileged Ollama playbooks set `ansible_become: true` themselves, so a leftover host-level `ansible_become: false` cannot silently keep those tasks unprivileged. Ordinary validation and controller playbooks remain unprivileged.

Ordinary Ollama validation checks the HTTP service, the ROCm profile, ROCm GPU discovery and retained Vulkan prerequisites. It does not acquire models, switch to Vulkan or run inference.

Managed Ollama changes that affect the running service are applied only after an activity recheck. The restart task reports a change so the handler can run. Helper, unit, profile and runtime changes, and a healthy invocation that has not executed the installed startup contract, each require one managed transition. An inactive intended service is started without a redundant restart. An already current invocation is preserved. Check mode and status do not restart the service. Installed files, the unit loaded by systemd and the process that is actually running are separate facts: `NeedDaemonReload=no` does not prove that the current invocation executed a newly installed startup helper. After a required restart, deployment verifies a new invocation identity and current-invocation startup evidence before health acceptance. Successful activation is recorded in root-owned `/var/lib/personal-ai-platform/ollama-activation.json` only after health validation. Identical reapplication does not restart a current service or rewrite that record. A missing required transition fails the deployment. Recovery to a historical revision that cannot restart a stale invocation fails closed rather than recording success. Live existing-host reconciliation, no-op and cold-boot qualification remain later authorized checks.

The ROCm service waits for `/dev/kfd` and the matching AMD DRM render device identified from KFD topology and DRM vendor data. Render-node names and PCI addresses are discovered at runtime. Device wait runs as the Ollama identity and is bounded to 45 seconds. After the process starts, a root-owned helper under `/usr/lib/personal-ai-platform` qualifies current-invocation ROCm discovery. systemd runs that post-start helper with the `+` prefix, so it executes as root without granting the Ollama account journal access. The helper is invoked as `/usr/bin/python3 -I -B` and loads only the sibling root-owned module. CPU-only discovery fails the start. Discovery wait is bounded to 30 seconds. Each start is limited to 90 seconds and each stop to 90 seconds. systemd may start the unit at most three times in 600 seconds. That interval covers three worst-case start, stop and restart cycles, including a process that ignores `SIGTERM` until `TimeoutStopSec`. After the start limit is reached, the unit remains failed. Expiration of the interval does not restart it automatically. Vulkan keeps its previous startup path. These source checks do not replace later live cold-boot qualification.

Privileged playbooks must prompt for the sudo password with `--ask-become-pass`. Do not rely on a previous `sudo -v` timestamp. The only approved exception is the single deployment command below, where one fresh interactive sudo authentication starts a bounded transient job.

The selected controller revision is the `venv` symlink target. The applied platform revision is `managed/active-revision` and is recorded only after Ollama and llama.cpp management and validation succeed. Ordinary deployment preserves an already-correct inference-profile marker and reports a change only when that marker is written. Ansible play recaps are cumulative when several playbooks run in one invocation.

```
cd $CONTROLLER_ROOT/revisions/$REVISION/ansible
$CONTROLLER_ROOT/venv/bin/ansible-playbook -i $PLATFORM_PRIVATE_DIR/inventory.yml --become --ask-become-pass --check playbooks/manage-platform.yml
$CONTROLLER_ROOT/venv/bin/ansible-playbook -i $PLATFORM_PRIVATE_DIR/inventory.yml --become --ask-become-pass playbooks/manage-platform.yml
$CONTROLLER_ROOT/venv/bin/ansible-playbook -i $PLATFORM_PRIVATE_DIR/inventory.yml --become --ask-become-pass playbooks/validate-ollama.yml
$CONTROLLER_ROOT/venv/bin/ansible-playbook -i $PLATFORM_PRIVATE_DIR/inventory.yml --become --ask-become-pass playbooks/validate-llamacpp.yml
```

Acquire the approved model separately. Routine deployment does not download or update models. Ordinary deployment and runtime validation succeed when the approved model is absent and report `model-not-acquired`. After acquisition, the supported model playbook verifies the weights and establishes the restricted llama.cpp GGUF exposure. Inference qualification fails with an actionable model-unavailable message until that model is present.

```
$CONTROLLER_ROOT/venv/bin/ansible-playbook -i $PLATFORM_PRIVATE_DIR/inventory.yml --become --ask-become-pass $CONTROLLER_ROOT/revisions/$REVISION/ansible/playbooks/acquire-ollama-model.yml
```

If the published model digest differs from the approved pin, stop. Do not accept a replacement model.

After the approved model is present, qualify GPU inference explicitly. This check is not part of ordinary deployment. It fails when the selected profile falls back entirely to CPU execution, or when a Vulkan qualification silently selects ROCm or a software Vulkan device.

```
$CONTROLLER_ROOT/venv/bin/ansible-playbook -i $PLATFORM_PRIVATE_DIR/inventory.yml --become --ask-become-pass $CONTROLLER_ROOT/revisions/$REVISION/ansible/playbooks/qualify-ollama-rocm.yml
```

Vulkan uses the same Ollama installation and model store. Enabling `OLLAMA_VULKAN` is not sufficient on this host: Ollama prefers ROCm when both backends see the same GPU, and the Radeon 8060S is an integrated GPU that Vulkan drops unless `OLLAMA_IGPU_ENABLE=1`. The Vulkan profile therefore sets `OLLAMA_VULKAN=1`, `OLLAMA_IGPU_ENABLE=1`, `ROCR_VISIBLE_DEVICES=-1` and an explicit `GGML_VK_VISIBLE_DEVICES` index. Do not set `OLLAMA_LLM_LIBRARY`.

From an authorized Windows client:

```
.\ops\Invoke-PlatformOllama.ps1 -Revision <approved-40-character-git-commit> -Target <user@platform-host> -Action EnableVulkan
```

`EnableVulkan` qualifies ROCm, collects matched observations, switches to Vulkan, qualifies Vulkan, restores ROCm even after failure, and qualifies ROCm again. Individual actions are `ValidateVulkanEnv`, `SwitchVulkan`, `SwitchRocm`, `QualifyVulkan`, `QualifyRocm`, `ObserveVulkan`, `ObserveRocm` and `RestoreRocm`. Ordinary deployment returns the service to ROCm if a previous operator action left Vulkan active.

Vulkan memory reporting can be approximate for the unprivileged service identity. Qualification then uses independent GPU telemetry. Do not grant `CAP_PERFMON` or run Ollama as root without separate approval.

Standalone llama.cpp uses the same approved Qwen4 GGUF through a read-only exposure. Ordinary deployment installs the pinned HIP and Vulkan archives and a framework-private ROCm 10.0 userspace, then leaves llama.cpp stopped. From an authorized Windows client:

```
.\ops\Invoke-PlatformLlamaCpp.ps1 -Revision <approved-40-character-git-commit> -Target <user@platform-host> -Action EnableLlamaCpp
```

`EnableLlamaCpp` qualifies Ollama ROCm, switches to llama.cpp HIP, qualifies and observes HIP, switches to llama.cpp Vulkan, qualifies and observes Vulkan, then restores Ollama ROCm even after failure. Standalone startup waits for a bounded `/health` readiness deadline of 180 seconds. Profile switches refuse active, queued, resident-Ollama or unknown runtime activity and record the inference profile only after readiness succeeds. A failed or empty `systemctl is-active` probe fails closed and is not treated as an inactive runtime. Pending unit changes are applied before the service is started, so readiness wait is not interrupted by a later handler restart. Ollama 0.40.26 `/api/ps` reports residency and cannot distinguish generation from an idle loaded model. Ordinary switches, ordinary deployment, restoration and enablement therefore preserve a resident Ollama model until `/api/ps` reports no loaded model. After an enablement workflow completes its own qualification request, it may release that owned residency before switching or restoring. Restoration of a failed standalone startup is allowed when llama.cpp is unready. After qualification, wait until Ollama has unloaded the model before the next ordinary deployment. Individual actions are `SwitchHip`, `SwitchVulkan`, `SwitchRocm`, `QualifyHip`, `QualifyVulkan`, `ObserveHip`, `ObserveVulkan`, `RestoreRocm` and `Rollback`. Ordinary deployment returns the host to Ollama ROCm if a previous operator action left a standalone profile active.

To roll back Vulkan configuration, restore the ROCm profile and redeploy the accepted previous revision if needed. Leave the Vulkan packages installed unless a later authorized change removes them. Do not remove pre-existing packages, models or the accepted ROCm runtime.

## Rollback

If a replacement controller environment fails, the previous environment remains selected. To return to an earlier successful revision:

```
ln -sfn "$CONTROLLER_ROOT/venvs/<previous-commit>" "$CONTROLLER_ROOT/venv"
export REVISION=<previous-commit>
export ANSIBLE_CONFIG=$CONTROLLER_ROOT/revisions/$REVISION/ansible/ansible.cfg
```

Do not delete previous revisions automatically. Do not discard uncommitted operator changes in a deployment checkout.

Ollama runtime rollback restores the previous versioned runtime when one exists. The first installation rollback deactivates `current` and leaves models in place.

```
$CONTROLLER_ROOT/venv/bin/ansible-playbook -i $PLATFORM_PRIVATE_DIR/inventory.yml --become --ask-become-pass $CONTROLLER_ROOT/revisions/$REVISION/ansible/playbooks/rollback-ollama.yml
```

Failed downloads, checksum mismatches and interrupted extraction leave the active runtime unchanged. Remove only the incomplete staging or mismatched artifact, then rerun installation.

## Recovery

If `/srv/platform` is unavailable, bootstrap with `--recovery` and keep using the root filesystem. Restore the missing mount from the accepted baseline before ordinary deployment. Do not recreate mountpoint contents on the root filesystem.

## Single deployment command

Run from a clean checkout of accepted `main`, after bootstrap, the reviewed private baseline and an initial applied revision exist:

```
.\ops\Invoke-PlatformDeploy.ps1                  # deploy current qualified main
.\ops\Invoke-PlatformDeploy.ps1 -Revision <sha>  # require that main equals <sha>
.\ops\Invoke-PlatformDeploy.ps1 -Check           # eligibility, preflight and Ansible check mode; changes nothing
.\ops\Invoke-PlatformDeploy.ps1 -Status          # read-only, unprivileged, works without GitHub
.\ops\Invoke-PlatformDeploy.ps1 -Rollback        # return to the previous good revision, works without GitHub
```

Store `{"target": "<user@platform-host>"}` in `~/.config/personal-ai-platform/deploy.json`. `PLATFORM_DEPLOY_CONFIG` may name another file outside the repository. `target` is the only accepted key; do not put secrets there. `-Target <user@platform-host>` overrides the file for one run. The client needs Python, Git, OpenSSH and an authenticated GitHub CLI.

The command runs in this order:

1. Verify the CI candidate and its provenance on the workstation.
2. Upload to a private directory under `~/.platform-deploy-staging` and inspect host state.
3. Show the exact target, current revision, proposed revision and tree, and ask for confirmation.
4. Check again that `main` and the eligible candidate are unchanged. If not, stop.
5. Open an interactive session. One sudo authentication starts the transient `platform-deploy` unit.
6. The job takes the mutation lock, rechecks host state and records the transaction before bootstrap changes the controller selector.

A merge after step 4 does not affect the confirmed deployment. `-Check` runs the read-only preflight and `manage-platform.yml` in Ansible check mode with the installed controller environment, then evaluates the active operational baseline. Check mode skips locking, runtime installation and service changes, and `-Check` does not build the new controller environment. A successful `-Check` is not authorization for a later mutation; the deployment job revalidates health under the mutation lock. `-Status` is unprivileged and reports deployment revision and transaction state, service availability, inference endpoint availability, expected profile, GPU device and discovery qualification, runtime health, recovery requirement and rollback eligibility. Unverified evidence is reported as unverified. Routine health does not load a model or claim inference qualification. If the revision is already applied, the command changes nothing, reports actual operational health, and refuses when that health is degraded or unverified. It does not convert a no-op into a repair.

The job continues if SSH disconnects and is limited to about 2 hours 10 minutes. Logs are in `journalctl -u platform-deploy`. State, history and verified sources live in `/var/lib/personal-ai-platform/deployment`.

| Exit code | Meaning |
|---|---|
| 0 | Success, or already at the revision |
| 2 | Refused; the platform was not changed |
| 3 | Failed; the last good revision was reapplied and validated |
| 4 | Operator action required; run `-Status` |

| Failure | Result |
|---|---|
| Refusal before apply, including busy inference, held lock or bootstrap failure that left the selector unchanged | Exit 2, no recovery |
| Bootstrap failure after the selector changed | Exit 4, no automatic recovery |
| Ansible task failure during apply or health validation | One attempt to reapply the last good revision |
| Timeout, killed process, other Ansible exit, lost lock | Exit 4, no automatic recovery |
| Failure recording `active-revision` or saving deployment state | Exit 4, no automatic recovery |
| Missing recovery resources, damaged package database, unrelated failed unit, busy inference or failed reapplication | Exit 4 |
| Host restart or job stopped by systemd | Interrupted transaction; the next run asks what to do |

Recovery reapplies `manage-platform.yml` from the last good revision and then validates health. If that historical revision cannot establish that the running invocation matches the installed startup contract, recovery does not report success. It is not atomic: packages, accounts, installed runtime versions and models remain. After any exit 4, the next deployment asks whether to resume or roll back, and `-Rollback` offers only the last good revision. If GitHub is unavailable, only `-Status` and `-Rollback` work.

If the outcome of a dispatch is unclear, run `-Status`. A second deployment is refused while the job runs.

The first deployment adopts the existing `active-revision` after confirming that the controller selector, retained checkout, services and active operational baseline agree. The health evaluation uses the launcher orchestrator and existing host interfaces, so a legacy revision can be qualified before the new helpers are installed. A refused first adoption publishes neither the initialization marker nor last-known-good history. The command refuses when established history is missing or corrupt, or when a manual deployment changed `active-revision`. Ordinary forward deployment likewise refuses an unhealthy or unverified active baseline. Explicit rollback, interrupted-transaction recovery and supported resume may start from an unhealthy runtime and must still validate health before recording success. To adopt the host again deliberately, move both `/var/lib/personal-ai-platform/deployment` and `deployment.initialized` aside as root. An interruption at any point from bootstrap onward leaves an open transaction, and `-Rollback` restores the last good revision without running the failed candidate. Forward deployment refuses when the selector was changed outside this command.

`-Rollback` does not need the current deployment to be healthy or its controller environment to be intact. It checks storage, the package database, unrelated failed units and inference activity with the previous revision's tools, and may stop an inference service that is unresponsive. It still refuses busy or resident inference, and a responsive service whose activity cannot be determined.

Use the manual [Deployment](#deployment), [Rollback](#rollback) and [Recovery](#recovery) procedures when no previous revision is recorded, history or the previous revision's resources are lost, storage or packages need repair, or the host is otherwise in a state this command cannot classify. Those cases need an operator's judgment.

If ROCm discovery fails after boot, inspect `systemctl status ollama` and the current invocation journal. A failed start after the bounded readiness window is expected when the AMD compute device or ROCm discovery never becomes ready. Do not treat a later manual restart as a substitute for that startup contract. After the corrected revision is applied, live cold-boot qualification is still required before treating startup resilience as accepted.

Declining confirmation leaves that run's private staging directory. The next run removes such directories after 24 hours when they contain only the two staged files.

The manual commands above remain available for recovery. The retained signed-release design is described in [authorization](authorization.md). Read-only release inspection uses `python ops/platform_release.py inspect`. Anonymous consumer discovery uses `python ops/platform_consumer.py --discover-only`. One verification-only cycle uses `python ops/platform_controller.py`. Source definitions for the verification-only systemd timer are in `ansible/playbooks/install-verification.yml`, `ansible/playbooks/activate-verification.yml` and `ansible/playbooks/disable-verification.yml`. GitHub CLI provisioning is a separate playbook, `ansible/playbooks/provision-verification-gh.yml`. Signer-policy provisioning is `ansible/playbooks/provision-verification-signer-policy.yml`. Independent trust-root acquisition is `ansible/playbooks/acquire-verification-trust-roots.yml`. Authoritative replay-state bootstrap is `ansible/playbooks/bootstrap-verification-state.yml`. Those playbooks are not part of ordinary deployment. Installation does not acquire GitHub CLI, signer policy, trust roots or replay state. Live replay-state initialization, timer activation and automated apply are not authorized by this source increment. Manual recovery remains available.

A future authorized GitHub CLI provisioning run supplies an independently verified executable, its approved SHA-256 digest and an optional version label for operator records. The playbook validates the source bytes, promotes them onto the protected path and writes `/etc/personal-ai-platform/verifier/gh.sha256`. It does not download upstream material, modify system `PATH` or execute the unverified source. Verification units must be inactive and the timer disabled. Operational controller invocation and production readiness accept only `/srv/platform/verifier/gh/gh` and `/etc/personal-ai-platform/verifier/gh.sha256`. Identical reapplication preserves the existing executable and pin. Replacement requires `platform_verify_gh_replace=true`. Interrupted states fail closed until `platform_verify_gh_recover=true` classifies the remaining resources against the approved digest. Do not derive a new pin by hashing an unexpected installed executable.

A later authorized signer-policy provisioning run supplies an independently approved public-only Ed25519 key and its OpenSSH fingerprint. The playbook writes `/etc/personal-ai-platform/verifier/allowed_signers` and `/etc/personal-ai-platform/verifier/signer-identity` for principal `production-approver@personal.ai.platform`. It does not generate a production key, read a private key or treat an OpenSSH fingerprint as `signer_key_id`. Identical reapplication preserves the existing policy. Replacement requires `platform_verify_signer_replace=true`. Interrupted states fail closed until `platform_verify_signer_recover=true`.

A later authorized trust-root acquisition run retrieves public Sigstore and GitHub trust material with the protected GitHub CLI and writes only the verifier trust directory. It does not require signer policy, replay state, candidate discovery or timer activation. Failed refresh preserves the last valid generation and the original retrieval timestamp.

A later authorized replay-state bootstrap run uses `ansible-playbook --become ansible/playbooks/bootstrap-verification-state.yml` from a clean approved checkout with `REVISION` unset or unused. Confirm the verification service is inactive and the timer is disabled and inactive. Confirm `/etc/personal-ai-platform/verifier` is a root-owned `0755` directory and that neither `authorization-initialized` nor `authorization-state.json` exists unless this is an identical reapplication of already valid state. The playbook writes those two root-owned `0644` files only when both are absent. Identical reapplication preserves existing valid state and reports no change. If the initialization record exists and the state file is missing, stop and use a separately authorized recovery decision based on independent evidence. Do not delete the record or recreate empty state as routine recovery. If both files are missing after a host was previously initialized, treat that as state loss rather than first initialization.

## Recovery from a clean installation

1. Install Ubuntu from verified media and preserve the accepted storage layout.
2. Check out the approved commit.
3. Enroll the reviewed bootstrap identity.
4. Run `bash ops/bootstrap-controller.sh <approved-commit>`.
5. Restore only the server-local private expected values. If the private inventory is missing, bootstrap copies the public example, which does not disable privilege escalation.
6. Run validation.

If the controller environment is missing but the checkout remains, rerun bootstrap for that same commit. If a deployment fails before the new environment is selected, continue using the previous `venv` symlink and the previous revision checkout.

## Adding another administration client

1. Create or reuse an SSH key on the new client.
2. Install the public key for the operator account on the platform host.
3. Verify host identity on first connect.
4. Confirm SSH login and interactive sudo.
5. Do not install Ansible on the client.
