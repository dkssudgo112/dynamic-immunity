#!/bin/busybox sh
# PID 1 inside the disposable, NIC-free guest only. Never run against the host's system services.
[ "$$" -eq 1 ] || exit 1
set -eu
export PATH=/usr/sbin:/usr/bin:/bin:/sbin HOME=/root
b=/bin/busybox
$b mount -t proc proc /proc
$b grep -q 'di.libvirt-lab=1' /proc/cmdline || exit 1
trap '$b poweroff -f' EXIT
$b mount -t sysfs sys /sys
$b mount -t devtmpfs dev /dev
[ "$($b ls /sys/class/net)" = lo ] || exit 1
$b mkdir -p /dev/pts /dev/shm /run/dbus /run/lock /run/polkit-1/actions /run/polkit-1/rules.d \
  /usr/local/share/polkit-1/actions /usr/local/share/polkit-1/rules.d /run/libvirt /var/log/libvirt/qemu \
  /var/lib/libvirt/qemu /var/lib/dbus /var/cache/libvirt/qemu /var/empty /home/east /home/west
$b mount -t devpts devpts /dev/pts
$b mount -t tmpfs tmpfs /dev/shm
$b hostname lab
$b ip link set lo up
$b chown east:operators /home/east
$b chown west:operators /home/west
echo LAB_BOOT
$b uname -a
dbus-uuidgen --ensure=/etc/machine-id
dbus-uuidgen --ensure=/var/lib/dbus/machine-id
cat >/etc/libvirt/qemu.conf <<'EOF'
user = "libvirt-qemu"
group = "libvirt-qemu"
cgroup_controllers = []
namespaces = []
EOF
cat >/etc/libvirt/libvirtd.conf <<'EOF'
auth_unix_rw = "polkit"
access_drivers = ["polkit"]
unix_sock_rw_perms = "0777"
EOF
dbus-daemon --system --fork
/usr/lib/polkit-1/polkitd > /tmp/polkit 2>&1 &
virtlogd > /tmp/virtlog 2>&1 &
libvirtd > /tmp/libvirt 2>&1 &
$b sleep 2
cd /di
if PYTHON_COLORS=0 PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=/di/src python3 -B /di/scripts/guest_libvirt.py; then
    echo LAB_DONE
else
    $b tail -16 /tmp/polkit /tmp/virtlog /tmp/libvirt
    echo LAB_FAILED
    exit 1
fi
