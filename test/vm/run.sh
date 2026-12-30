#!/bin/bash
# run.sh IMAGE KERNEL OUT COMMAND [seconds]: boot a disposable virtual machine from
# IMAGE (see mkimage.sh) with this tree in /root/repo and run COMMAND. Sets up the
# network environment first, unless COMMAND starts with "bare ". The output is
# written to OUT/log.
set -e
image=$(realpath "$1") kernel=$(realpath "$2") command=$4 seconds=${5:-1800}
mkdir -p "$3"
out=$(realpath "$3")
tree=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
accel=tcg,thread=multi
[ -w /dev/kvm ] && accel=kvm

rm -rf "$out/repo" "$out/log"
mkdir "$out/repo"
tar -C "$tree" --exclude=.git -cf - . | tar -C "$out/repo" -xf -
printf '%s\n' "$command" > "$out/command"
cp "$tree/test/vm/job" "$out/job"
qemu-img create -q -f qcow2 -F raw -b "$image" "$out/disk.qcow2"
/usr/lib/virtiofsd --socket-path="$out/fs.sock" --shared-dir "$out" --sandbox none --cache never \
	> "$out/virtiofsd.log" 2>&1 &
for i in $(seq 50); do [ -S "$out/fs.sock" ] && break; sleep 0.1; done
timeout "$seconds" qemu-system-x86_64 -machine q35 -accel $accel -cpu max -smp "${CPUS:-2}" -m "${MEM:-2048}" \
	-object memory-backend-memfd,id=mem,size="${MEM:-2048}"M,share=on -machine memory-backend=mem \
	-kernel "$kernel" -append 'root=/dev/vda rw console=ttyS0 quiet systemd.show_status=no net.ifnames=0 preempt=full' \
	-drive file="$out/disk.qcow2",if=virtio -chardev socket,id=fs,path="$out/fs.sock" \
	-device vhost-user-fs-pci,chardev=fs,tag=host -nographic -no-reboot -nic none \
	> "$out/console" 2>&1 < /dev/null || true
rm -f "$out/disk.qcow2" "$out/fs.sock"
grep -E '^(ok|not ok|1\.\.|Bail out!|# (Totals|  FAIL|FAIL))' "$out/log"
! grep -qE '^(not ok|Bail out!)' "$out/log"
