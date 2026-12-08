#!/bin/sh
# Run as the machine user reached by podman machine ssh.
set -eu
uid=$(id -u)
[ "$uid" != 0 ]
case "${1#unix://}" in "/run/user/$uid/podman/podman.sock") ;; *) exit 1 ;; esac
service=$(systemctl --user show --property=ExecStart --value podman.service)
case "$service" in
    *--default-mounts-file*) echo "Custom Podman service mount files are unsupported." >&2; exit 1 ;;
    *podman*system*service*) ;;
    *) echo "Cannot verify the Podman Machine service configuration." >&2; exit 1 ;;
esac
pid=$(systemctl --user show --property=MainPID --value podman.service)
case "$pid" in ''|0|*[!0-9]*) echo "Podman service is unavailable." >&2; exit 1 ;; esac
if [ -e /proc/sys/crypto/fips_enabled ]; then
    [ "$(cat /proc/sys/crypto/fips_enabled)" = 0 ] || {
        echo "Podman Machine FIPS mounts are unsupported." >&2
        exit 1
    }
fi
LC_ALL=C awk '
    BEGIN { RS = sprintf("%c", 0) }
    /^--default-mounts-file(=|$)/ { unsafe = 1 }
    END { exit (unsafe || NR == 0) }
' "/proc/$pid/cmdline" || {
    echo "Cannot verify live Podman service arguments." >&2
    exit 1
}
# Read only HOME from the live process environment and never print the environment.
service_home=$(LC_ALL=C awk 'BEGIN { RS = sprintf("%c", 0) } /^HOME=/ { print substr($0, 6) }' "/proc/$pid/environ")
case "$service_home" in /*) ;; *) echo "Cannot determine Podman service HOME." >&2; exit 1 ;; esac
case "$service_home" in *'
'*) exit 1 ;; esac
for file in "$service_home/.config/containers/mounts.conf" /etc/containers/mounts.conf /usr/share/containers/mounts.conf; do
    [ -e "$file" ] || continue
    [ -f "$file" ] && [ -r "$file" ] || exit 1
    if ! awk '/^[[:space:]]*\// { fail = 1 } END { exit fail }' "$file"; then
        printf 'Podman Machine has default mounts in %s. Configure an empty user mounts.conf.\n' "$file" >&2
        exit 1
    fi
    break
done
[ "$(systemctl --user show --property=MainPID --value podman.service)" = "$pid" ] || exit 1
printf '%s\n' saac-podman-mounts-verified
