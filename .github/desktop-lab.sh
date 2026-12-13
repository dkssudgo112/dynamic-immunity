#!/usr/bin/env bash
# Build in a new, private directory as the unprivileged test user. No system daemon or installed app is used.
set -euo pipefail
umask 077
test "$(id -u)" -ne 0
root="$(mktemp -d)"
trap 'rm -rf -- "$root"' EXIT
export TMPDIR="$root"

fetch_verified() {
    local expected="$1" artifact="$2" url
    shift 2
    for url in "$@"; do
        if curl -fsSL --proto '=https' --retry 2 --max-time 90 "$url/$artifact" -o "$root/$(basename "$artifact")" &&
                echo "$expected  $root/$(basename "$artifact")" | sha256sum -c -; then
            return 0
        fi
    done
    return 1
}

apache=(https://downloads.apache.org https://dlcdn.apache.org https://archive.apache.org/dist)
maven=(https://repo.maven.apache.org/maven2 https://maven-central.storage-download.googleapis.com/maven2)
fetch_verified b41ceb1e2df010b54db563e0b00edb8d5fe9f073c6168462e4c978df0fc6e716 \
    guacamole/1.6.0/binary/guacamole-1.6.0.war "${apache[@]}"
fetch_verified 97bc5fd3d67d25c0e98a475d1dfd308a037859f549fac47171c723b7a7039366 \
    guacamole/1.6.0/binary/guacamole-auth-jdbc-1.6.0.tar.gz "${apache[@]}"
fetch_verified 8bc45675da96d7b6f39728160181e3d4ff3c08f460f6d26de5805b642bf13f2b \
    guacamole/1.6.0/source/guacamole-server-1.6.0.tar.gz "${apache[@]}"
fetch_verified cdde875a3114caf1138dd24c83cc97e7c4a45d23e6954d71b538fb4607f211e0 \
    tomcat/tomcat-9/v9.0.125/bin/apache-tomcat-9.0.125.tar.gz "${apache[@]}"
fetch_verified 9776fca62dfc84f312d5c1aff9791f6f3cf56d518a8eca4a3a8dca7a95ef8881 \
    org/postgresql/postgresql/42.7.15/postgresql-42.7.15.jar "${maven[@]}"
fetch_verified cef70caf532833c9ab8f41f74773ce22c08bf503fad215c9c2ee1e9db87e759e \
    com/mysql/mysql-connector-j/26.10.0/mysql-connector-j-26.10.0.jar "${maven[@]}"

(
    cd "$root"
    tar -xzf guacamole-server-1.6.0.tar.gz
    cd guacamole-server-1.6.0
    ./configure --prefix="$root/local" --without-pango --without-terminal --with-vnc \
        --without-telnet --without-rdp --without-ssh --without-webp --without-pulse \
        --disable-guacenc --disable-guaclog --disable-kubernetes
    make -j2
    make install
)
cc -O2 scripts/desktop_canvas.c -lvncserver -o "$root/canvas"
python scripts/desktop_lab.py --assets "$root" --jdbc "$root" --guacd "$root/local/sbin/guacd" \
    --canvas "$root/canvas" --postgres-bin "$(pg_config --bindir)" --mysql-base /usr
