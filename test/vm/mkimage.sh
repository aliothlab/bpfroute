#!/bin/bash
# mkimage.sh DIR: DIR/guest.img, an Arch Linux as its mirrors have it today,
# that runs /mnt/host/job at boot, and DIR/vmlinuz. As root, on Arch Linux whose
# pacman trusts the key of the repository that shadowsocks-rust-git comes from.
set -e
dir=$(mkdir -p "$1" && realpath "$1")
root=$dir/root
mkdir -p "$root"
cp /etc/pacman.conf "$dir/pacman.conf"
grep -q '^\[aliothlab\]' "$dir/pacman.conf" || cat >> "$dir/pacman.conf" <<-'F'

	[aliothlab]
	SigLevel = Required
	Server = https://github.com/aliothlab/archrepo/releases/download/$arch
F
pacstrap -c -C "$dir/pacman.conf" "$root" base linux nftables iproute2 python strace bpf ethtool iw iwd hostapd make \
	libbpf shadowsocks-rust-git wireguard-tools radvd kea python-cryptography libblake3
echo bpfroute-test > "$root/etc/hostname"
echo '/dev/vda / ext4 rw,noatime 0 1' > "$root/etc/fstab"
mkdir -p "$root/mnt/host"
cat > "$root/etc/systemd/system/job.service" <<-F
[Unit]
After=multi-user.target systemd-resolved.service
[Service]
Type=oneshot
ExecStartPre=/usr/bin/mount -t virtiofs host /mnt/host
ExecStart=/usr/bin/bash /mnt/host/job
StandardOutput=append:/dev/ttyS0
StandardError=inherit
ExecStopPost=/usr/bin/systemctl --no-block poweroff
[Install]
WantedBy=multi-user.target
F
systemctl --root="$root" enable job.service systemd-networkd.service systemd-resolved.service
systemctl --root="$root" mask systemd-networkd-wait-online.service systemd-firstboot.service
cp "$root"/usr/lib/modules/*/vmlinuz "$dir/vmlinuz"
# made just now: ldconfig, the catalogue and the like need not run at every boot
touch "$root/etc/.updated" "$root/var/.updated"
truncate -s 6G "$dir/guest.img"
mkfs.ext4 -q -F -d "$root" "$dir/guest.img"
