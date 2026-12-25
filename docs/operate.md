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

Python dependency installation requires network access to the package index unless the required packages are already cached. A complete offline package distribution mechanism is outside the current scope. Offline Git operation disables network clone and fetch.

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

Ollama ROCm installation is part of ordinary deployment. Privileged tasks use interactive sudo. The service listens only on `127.0.0.1:11434`.

New and recovery bootstraps copy `ansible/inventory/localhost.example.yml` only when the server-local inventory is absent. That example does not set `ansible_become`. Privileged Ollama playbooks set `ansible_become: true` themselves, so a leftover host-level `ansible_become: false` cannot silently keep those tasks unprivileged. Ordinary validation and controller playbooks remain unprivileged.

Ordinary Ollama validation checks the HTTP service and ROCm GPU discovery. It does not acquire models or run inference.

Privileged playbooks must prompt for the sudo password with `--ask-become-pass`. Do not rely on a previous `sudo -v` timestamp.

The selected controller revision is the `venv` symlink target. The applied platform revision is `managed/active-revision` and is recorded only after Ollama management and validation succeed.

```
cd $CONTROLLER_ROOT/revisions/$REVISION/ansible
$CONTROLLER_ROOT/venv/bin/ansible-playbook -i $PLATFORM_PRIVATE_DIR/inventory.yml --become --ask-become-pass --check playbooks/manage-ollama.yml
$CONTROLLER_ROOT/venv/bin/ansible-playbook -i $PLATFORM_PRIVATE_DIR/inventory.yml --become --ask-become-pass playbooks/manage-ollama.yml
$CONTROLLER_ROOT/venv/bin/ansible-playbook -i $PLATFORM_PRIVATE_DIR/inventory.yml --become --ask-become-pass playbooks/validate-ollama.yml
```

Acquire the approved model separately. Routine deployment does not download or update models.

```
$CONTROLLER_ROOT/venv/bin/ansible-playbook -i $PLATFORM_PRIVATE_DIR/inventory.yml --become --ask-become-pass $CONTROLLER_ROOT/revisions/$REVISION/ansible/playbooks/acquire-ollama-model.yml
```

If the published model digest differs from the approved pin, stop. Do not accept a replacement model.

After the approved model is present, qualify GPU inference explicitly. This check is not part of ordinary deployment. It fails when the pinned ROCm profile falls back entirely to CPU execution.

```
$CONTROLLER_ROOT/venv/bin/ansible-playbook -i $PLATFORM_PRIVATE_DIR/inventory.yml --become --ask-become-pass $CONTROLLER_ROOT/revisions/$REVISION/ansible/playbooks/qualify-ollama-rocm.yml
```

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

From an authorized Windows client, after bootstrap and the reviewed private baseline exist:

```
.\ops\Invoke-PlatformDeploy.ps1 -Revision <approved-40-character-git-commit> -Target <user@platform-host>
```

The command uses OpenSSH with a remote TTY. It does not install Ansible or WSL on the client. Use `-Check` for check-mode validation. Privileged Ollama tasks prompt for the interactive Ansible become password.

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
