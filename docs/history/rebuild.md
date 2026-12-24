# Historical rebuild contract

This document preserves the earlier rebuild notes, including deferred runtime and application work. Current infrastructure scope is in [architecture](../architecture.md) and [rebuild](../rebuild.md).

The OS comes from verified media. Keep Ansible narrowly scoped to the installed OS. Record the tested kernel, GPU driver, runtime, service definitions and accepted model manifest in Git. Resolve secrets separately. Never partition or format a disk from a routine playbook.

1. Check host identity, actual mounts and free space. Configure LAN administration, security updates and service accounts. Keep inference loopback-only and use the DEV SSH tunnel initially.
2. Verify GPU support for the running kernel and Secure Boot before selecting the driver. Verify actual GPU offload under load. Keep the present memory reservation until measured.
3. Provision Ollama and private Linux runtime storage on ext4. Use the Windows reference in the historical host profile for comparison. Verify release availability before pinning Linux software. Treat a changed digest as a different model.
4. Use MODELS for portable weights. Record per-file hashes, format, origin and license. The Ollama manifest digest is distinct from a weight file checksum. Keep each OS's managed store separate. Imports may consume extra space. Check the mount before any write. Test a disposable file on Ubuntu and Windows, compare hashes before and after, then try a compatible model in each runtime. Do not share writable runtime databases.
5. Rebuild indexes from project-specific inputs. Keep unpushed changes, LFS objects, credentials and unique drafts independently recoverable. GitHub hosts committed source. Keep an independent mirror including LFS content on DEV. Never rely on scratch space as a backup.
6. Run provisioning twice. Check for unexpected changes on the second run, cold boot with scratch absent, test DEV access and run one fresh local Unreal task. Build and test independently on DEV. Keep protected cases private. No paid inference. Record the result in the existing change.

Defer MCP deployment, distributed builds and the public SDLC export until this path works. The earlier hardware evaluation remains closed.
