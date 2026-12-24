# Historical GEEKOM installation record

This document preserves the earlier planned installation procedure. It is not a current operational instruction. The accepted 22 December 2026 baseline is recorded in [architecture](../architecture.md). Do not reapply the planned partition table below.

The original record follows.

Use this guide in phases. The physical SSD work is covered separately. At the current planning stage stop before erasing any USB or disk.

## 1. Prepare on DEV

Use PowerShell 7 in the repository. Run the following only when ready to download about 3.2 GB. An existing download is checked in place.

    & .\ops\Get-Ubuntu.ps1

The script compares the ISO with the SHA-256 value recorded from [Canonical](https://releases.ubuntu.com/24.04/SHA256SUMS). [Download manually](https://releases.ubuntu.com/24.04/ubuntu-24.04.4-live-server-amd64.iso) if needed. A different point release requires a new review. For independent publisher verification, follow [Canonical's signed checksum procedure](https://documentation.ubuntu.com/security/software-integrity/image-verification/). A hash comparison alone checks file integrity.

Use Ubuntu Server amd64 without a desktop. [AMD lists the 395 and 24.04.4 for ROCm 7.2.1](https://rocm.docs.amd.com/projects/radeon-ryzen/en/latest/docs/compatibility/compatibilityryz/native_linux/native_linux_compatibility.html). This is our starting combination. Confirm the actual kernel and driver after security updates. A bootable ISO does not demonstrate GPU acceleration.

## 2. Establish recovery before disk changes

- Preserve the original Crucial and its EFI, Microsoft Reserved and WinRE partitions. With the original disk already removed, keep it labeled and protected. Do not alter it to proceed with media preparation.
- Check for unique local files and copy any to DEV. Confirm access to Windows credentials and private repositories independently of GEEKOM. Keep the known Windows model installation intact.
- For the fallback test, boot the Crucial alone via UEFI and confirm Windows sign-in and local Ollama version and model digest against the profile. If already removed, test it at the next planned reconnection before any Windows resize. If no recovery path was tested before removal, establish a bootable external recovery option before committing the Ubuntu installation.
- On DEV prepare separate official [Windows 11 installation media](https://www.microsoft.com/software-download/windows11) for repair or clean reinstallation, or use a [GEEKOM Windows recovery USB](https://support.microsoft.com/en-us/windows/experience/backup-recovery/recovery-drive) created from that machine while Windows is available. Boot the chosen USB on GEEKOM in UEFI mode, confirm the recovery menu and exit without applying repairs or resetting. If no internal disk is installed, media boot only proves the menu is accessible. Verify disk visibility before resizing Windows.
- A clean reinstall loses existing settings and installed programs. If exact restoration is required, verify an independent image on DEV before resizing. WinRE resides on the original SSD and cannot recover it following physical failure.

## 3. Ubuntu USB and dry run

Use a separate empty USB of at least 8 GB. [Rufus](https://rufus.ie/) will erase the selected device. Disconnect unrelated removable drives. Match its capacity and label, choose the verified ISO, GPT and UEFI where offered, then write the USB only with authorization. Label both USBs.

Connect Ethernet, monitor and keyboard. Keep Secure Boot enabled. Use the firmware one-time UEFI boot menu. Boot Ubuntu with only the Inland connected internally. At the installer shell check:

    lsblk -d -o NAME,MODEL,SIZE,TRAN
    test -d /sys/firmware/efi && echo UEFI

Expect one internal 4 TB NVMe (roughly 3.64 TiB) plus the USB. If the Crucial appears, identity is ambiguous, or firmware mode is wrong, stop. Return to the installer. Verify the Ethernet lease. No remote desktop is required.

## 4. Manual installation after disk approval

Select normal Ubuntu Server, wired DHCP, default mirror and custom storage. Choose the Inland as the GPT boot disk. [Installer storage reference](https://canonical-subiquity.readthedocs-hosted.com/en/latest/howto/configure-storage.html). Never choose guided whole-disk installation for this design.

| Order | Allocation | Action |
|---|---:|---|
| 1 | 1 GiB target | Use the installer-created FAT32 EFI partition at /boot/efi. Accept its generated size if different. Do not create a duplicate. |
| 2 | 2 GiB | ext4 at /boot |
| 3 | 2048 GiB | Reserve one unformatted partition for MODELS. No mount, no LVM. If the UI cannot preserve it, leave equivalent free space by explicitly sizing the LVM partition and verify the remaining space. |
| 4 | Remaining ~1674 GiB | Create one physical volume for vg_ai using only this partition. |
| LV | 128 GiB | root, ext4 at / |
| LV | 256 GiB | var, ext4 at /var |
| LV | 1000 GiB | ai, ext4 at /srv/ai |
| Free | ~290 GiB | Keep unused inside vg_ai. No logical volume here. |

Review the displayed sizes in binary units, the installer USB, EFI location, model reservation and every format action before committing. If they differ materially, stop and capture the storage summary. Disk writes begin at confirmation. Keep Windows disconnected. Use a local administrator with a unique password, suggested hostname a9-mega, OpenSSH server and a DEV public key if available. Keep local console access until remote login works. Skip optional server snaps. Reboot without the USB.

## 5. Verify and preserve

Boot twice without Windows or USB. Run the following from the checkout or copy only the script from DEV with scp. It reads system status.

    sudo bash ops/check-host.sh

Inspect the output. Confirm independent UEFI boot, correct Inland mounts, Secure Boot enabled, Ethernet, SSH from DEV, the AMD GPU and free LVM space. Recheck after updates. Do not install GPU software blindly if the running kernel differs from the supported combination.

Reconnect the original drive powered off. Verify both UEFI entries separately. Set Ubuntu first. If Ubuntu fails, boot Windows via the firmware menu with only the original drive connected. Never initialize a Linux disk when prompted in Windows.

## 6. Later storage work

Only after independent boot tests, identify the reserved 2048 GiB area by parent disk, size and partition identity. Create a Microsoft Basic Data partition there if only free space exists, or set that type on the verified unused reservation. Format that partition alone as NTFS, label MODELS. Use M: if free and /mnt/models by UUID. Disable Windows hibernation and Fast Startup before Linux writes. Test first with disposable weights and both systems fully shut down between boots. See [Ubuntu NTFS guidance](https://manpages.ubuntu.com/manpages/jammy/man8/ntfs-3g.8.html).

Windows resize is a separate operation. On GEEKOM in elevated PowerShell check only:

    $limits = Get-PartitionSupportedSize -DriveLetter C -ErrorAction Stop
    [pscustomobject]@{MinimumGiB=$limits.SizeMin/1GB; TargetSupported=($limits.SizeMin -le 400GB -and $limits.SizeMax -ge 400GB)}

If supported, after recovery checks and separate disk approval, resize C to a final 400 GiB in Windows. The shrink amount is the difference from current size. Preserve WinRE. Verify Windows and reagentc /info again. Later create ext4 scratch only in the newly freed ~1461 GiB on the Crucial. Mount by UUID at /srv/scratch with nofail. Require an actual mount before scratch jobs run.

## Recovery drill

For a working Inland with OS failure, preserve MODELS and other surviving data. Use custom storage and review every format flag. Never repeat the blank-disk layout against surviving partitions. For a failed Inland, boot Windows if needed, replace the drive and repeat the clean installation. If the Crucial fails, Ubuntu must still boot and skip scratch jobs. Restore the stack from the private repository and independent secrets. Only a successful clean restore and inference check demonstrate rebuild readiness.
