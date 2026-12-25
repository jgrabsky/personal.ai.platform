# Rebuild contract

The OS comes from verified media. Keep Ansible narrowly scoped to the installed OS and execute it locally on the platform host. Resolve secrets separately. Never partition or format a disk from a routine playbook.

1. Confirm the accepted storage layout and reviewed filesystem identities.
2. Bootstrap the local controller from an approved Git commit.
3. Run read-only validation. Missing or unexpected mounts fail closed.
4. Apply managed configuration twice and confirm the second run makes no changes.
5. Install the pinned Ollama runtime and the pinned standalone llama.cpp runtime on `/srv/ai`. Ordinary deployment keeps the Ollama ROCm profile and leaves llama.cpp stopped. Acquire approved models separately. Qualify GPU inference with the explicit runtime check. Switch to an alternate profile only through the managed operator action, then restore Ollama ROCm. Keep the shared NTFS model store unused.

Current architecture is in [architecture](architecture.md). Historical rebuild notes, including deferred inference and application checks, are in [history/rebuild.md](history/rebuild.md).
