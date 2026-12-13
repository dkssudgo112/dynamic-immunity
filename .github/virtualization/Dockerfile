# Assemble a ramdisk only. No VM devices, privileges or host service directories enter the build.
FROM debian:trixie-slim AS guest
ENV DEBIAN_FRONTEND=noninteractive
RUN set -eu; \
    apt-get -o Acquire::Retries=3 update; \
    apt-get -o Acquire::Retries=3 install -y --no-install-recommends \
      busybox-static cpio dbus dmidecode libvirt-clients libvirt-daemon libvirt-daemon-driver-qemu \
      openssl openssh-client polkitd python3 python3-libvirt qemu-system-x86 qemu-utils \
      seabios util-linux; \
    mkdir /archive; cd /tmp; \
    kernel="$(apt-cache depends linux-image-cloud-amd64 | awk '/Depends: linux-image-[0-9]/{print $2; exit}')"; \
    test -n "$kernel"; apt-get -o Acquire::Retries=3 download "$kernel"; \
    dpkg-deb -x linux-image-*.deb /tmp/linux; cp /tmp/linux/boot/vmlinuz-* /archive/kernel; \
    chmod 644 /archive/kernel; \
    groupadd operators; useradd -M -g operators east; useradd -M -g operators west; useradd --system -M di-relay; \
    getent group libvirt-qemu || groupadd --system libvirt-qemu; \
    getent passwd libvirt-qemu || useradd --system -M -g libvirt-qemu libvirt-qemu; getent passwd polkitd
COPY .github/virtualization/init.sh /init
COPY .github/virtualization/90-fixture.rules /etc/polkit-1/rules.d/90-fixture.rules
COPY src/dynamic_immunity /di/src/dynamic_immunity
COPY scripts/*.py /di/scripts/
RUN set -eu; cd /; chmod 755 /init; \
    find init bin lib lib64 sbin etc usr var root home run tmp dev sys proc di -xdev \
      \( -path var/lib/apt -o -path var/cache/apt -o -path var/lib/dpkg -o -path usr/share/doc \
         -o -path usr/share/man -o -path usr/share/locale -o -path tmp -o -path dev -o -path proc -o -path sys \
         -o -name __pycache__ \) -prune -o -print0 >/tmp/contents; \
    printf 'dev\0proc\0sys\0tmp\0' >>/tmp/contents; \
    cpio -o -0 -H newc </tmp/contents >/archive/initramfs
FROM scratch
COPY --from=guest /archive/ /
