# Personal AI Platform

Private first adopter of a reusable AI-assisted SDLC. DEV owns editing, source control and independent builds. GEEKOM provides local inference and stores only reconstructable data. Keep Windows available for experiments. Ubuntu is the default 24×7 host.

**Start with [installation and recovery](docs/install.md).** The first outcome is an independently bootable Ubuntu server with a working Windows fallback. The Inland purchase is confirmed. Physical installation, USB verification, boot tests, partitioning and provisioning remain unverified.

## Work in order

- [ ] Prepare and test recovery media. Verify the Ubuntu download and the physical disk identity.
- [ ] Boot Ubuntu independently twice, including once without USB. Check storage, network, GPU visibility and Secure Boot. Confirm Windows still boots independently before resizing it.
- [ ] Apply the [rebuild contract](docs/rebuild.md) with Ansible. Prove local accelerated inference and a second unchanged run.
- [ ] Validate portable weights on both operating systems and a fresh Unreal task on DEV. Rehearse recovery before declaring the host replaceable.

Use this checklist until an item becomes a GitHub issue. Replace that line with its issue link. Track status in one place. No project board required.

## Working agreement

Use the [change template](.github/pull_request_template.md) once per material change. For a routine edit, a commit with the outcome and check is enough. Link evidence in the existing change. Ask before modifying disks, exposing services, sending private data externally or incurring charges. Keep private test fixtures outside agent access. Publication of the reusable template is a later, separate sanitized export.

The approved storage intent is in [the machine profile](config/host.json). The [read-only validation](ops/check-host.sh) runs with bash on the installed Ubuntu host. This repository contains planning and verification tools. It does not provision the stack yet.
