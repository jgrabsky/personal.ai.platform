#!/usr/bin/env bash
set -eu
test -d /sys/firmware/efi || { echo 'UEFI missing'; exit 1; }
for path in / /boot /boot/efi /srv/platform /srv/ai /mnt/models; do
  findmnt --mountpoint "$path" --bytes -o SOURCE,TARGET,FSTYPE,UUID,SIZE,OPTIONS,MAJ:MIN || { echo "Missing $path"; exit 1; }
  df -B1 --output=source,fstype,size,target "$path"
  source=$(findmnt --mountpoint "$path" -n -o SOURCE)
  if [ -n "$source" ] && [ -b "$source" ]; then
    lsblk --bytes --nodeps -o NAME,SIZE,FSTYPE "$source"
  else
    majmin=$(findmnt --mountpoint "$path" -n -o MAJ:MIN)
    lsblk --bytes --nodeps -o NAME,SIZE,FSTYPE "$majmin"
  fi
done
var_target=$(findmnt --target /var -n -o TARGET)
if [ "$var_target" != "/" ]; then
  echo "/var is not on the root filesystem"
  exit 1
fi
swapon --bytes --show=NAME,TYPE,SIZE
echo 'Inspect identities privately. Compare block-device capacity with filesystem and usable capacity. Check remote access from an authorized client separately.'
