#!/usr/bin/env bash
set -eu
test -d /sys/firmware/efi || { echo 'UEFI missing'; exit 1; }
lsblk -o NAME,MODEL,SIZE,FSTYPE,MOUNTPOINTS
for path in / /boot /boot/efi /var /srv/ai; do
  findmnt --mountpoint "$path" -o SOURCE,TARGET,FSTYPE || { echo "Missing $path"; exit 1; }
done
for cmd in vgs mokutil lspci; do
  command -v "$cmd" >/dev/null || { echo "Missing $cmd, verify manually"; exit 1; }
done
vgs --units g
mokutil --sb-state
lspci -nnk | grep -Ei -A3 'VGA|Display controller'
ip -br address
uname -r
systemctl is-active ssh
echo 'Inspect disk identity, sizes, free extents, GPU driver, Secure Boot and LAN address. Check remote access from DEV separately.'
