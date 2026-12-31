# Personal AI Platform

Public reference implementation for a local AI server. The platform host operates independently of its clients and is administered over standard SSH.

**Start with [architecture](docs/architecture.md) and [operations](docs/operate.md).** Ubuntu installation and storage configuration were completed and verified on 22 December 2026. Do not repeat that installation or redesign the storage layout.

Local and hosted checks are described in [continuous integration](docs/ci.md). CI success is not production authorization. After a successful trusted `main` CI run, the same workflow may stage a verified Git bundle candidate. Candidate retention is not production authorization. Delivery uses Operator-Initiated Push Deployment with Host-Local Ansible (AD-37 through AD-41 in [architecture](docs/architecture.md)). The retained, superseded signed-release design, including read-only release inspection, anonymous consumer verification, the verification-only controller, protected signer-policy provisioning, independent trust-root acquisition and create-once replay-state bootstrap are described in [authorization](docs/authorization.md).

## Work in order

- [x] Install Ubuntu Server and apply the approved storage layout.
- [x] Enroll the reviewed `/srv/platform` identity on the root filesystem.
- [x] Bootstrap the local Ansible controller from an approved Git commit.
- [x] Discover and review filesystem identities, then store them only in server-local private configuration.
- [x] Run read-only infrastructure validation.
- [x] Apply the first managed configuration, prove check mode, idempotence and rollback.
- [x] Provide one operator command that starts deployment through SSH.

Pinned Ollama installation, the default ROCm profile, the explicit Vulkan profile and standalone llama.cpp HIP and Vulkan runtimes are the current runtime increment. Ordinary deployment keeps Ollama ROCm active. Application repositories keep their own infrastructure definitions.

Use this checklist until an item becomes a GitHub issue. Replace that line with its issue link. Track status in one place. No project board required.

## Working agreement

Use the [change template](.github/pull_request_template.md) once per material change. For a routine edit, a commit with the outcome and check is enough. Link evidence in the existing change. Ask before modifying disks, exposing services, sending private data externally or incurring charges. Keep private inventory, filesystem identities, credentials and machine logs outside the repository. Report suspected vulnerabilities through the [security policy](SECURITY.md).

Current recovery starts from [installation and recovery](docs/install.md). Historical installation and evaluation notes are under `docs/history/`. The [read-only host check](ops/check-host.sh) inspects live mounts. Ansible definitions live under `ansible/` and execute locally on the server.
