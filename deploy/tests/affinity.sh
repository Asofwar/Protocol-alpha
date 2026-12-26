#!/usr/bin/env bash
# Test the managed launch path without privileges, live units or host CPU changes.
set -euo pipefail
umask 077
cd "$(dirname "$0")/../.."
root=$(mktemp -d /tmp/alpha-affinity.XXXXXXXXXX)
trap 'rm -rf --one-file-system -- "$root"' EXIT
for script in alphactl network; do
    sed -e '/^((EUID==0))/d' -e "s|^export PATH=.*|export PATH=$root|" \
        -e "s|^conf=.*|conf=$root|" -e "s|^run=.*|run=$root|" \
        -e "s|/usr/local/lib/alpha-console|$root|g" -e "s|/run/lock/alpha-console.lock|$root/lock|g" \
        -e "s|/proc/|$root/proc/|g" -e "s|/sys/|$root/sys/|g" "deploy/$script.sh" >"$root/$script.sh"
    grep -Fxq "export PATH=$root" "$root/$script.sh"
    grep -Fxq "conf=$root" "$root/$script.sh"
done
cd "$root"
for tool in awk grep flock touch rm; do ln -s "$(command -v "$tool")" "$tool"; done
cat >taskset <<'TASKSET'
#!/bin/bash
[[ $# == 3 && $1 == -pc && $3 == "$PPID" && ! -e deny ]] || exit 1
echo "$2" >cpu
TASKSET
cat >systemctl <<'SYSTEMCTL'
#!/bin/bash
[[ $1 == show ]] || { touch unexpected; exit 1; }
case "${!#}" in
    alpha-managed@pa-up.service|alpha-managed@pa-users.service) echo 42 ;;
    alpha-managed@pa-down.service) echo 43 ;;
    *) exit 1 ;;
esac
SYSTEMCTL
printf '#!/bin/bash\necho "$*"\n' >alpha
chmod 700 taskset systemctl alpha
echo alpha-network >services
role() { echo "$1 10.84.0.0/24 fd00::/64 1 0 0" >network; }
ctl() { bash alphactl.sh affinity "$@"; }
launch() {
    local expected="up $root/$1.toml --interface $1"
    if [[ $1 == pa-users ]]; then expected=managed-clients; fi
    if [[ $1 == pa-spare ]]; then expected="up $root/reserve/pa-down.toml --interface pa-spare"; fi
    rm -f cpu
    [[ $(bash network.sh run "$1") == "$expected" ]]
    if [[ $# == 2 ]]; then [[ -f cpu && $(<cpu) == "$2" ]]; else [[ ! -e cpu ]]; fi
}

cg=sys/fs/cgroup
mkdir -p "$cg/slice/unit" proc/{self,42,43}
echo 'cpu cpuset' >"$cg/cgroup.controllers"
echo '0::/slice/unit' >proc/self/cgroup
echo 'max 100000' >"$cg/slice/unit/cpu.max"
echo '200000 100000' >"$cg/slice/cpu.max"
echo 'Cpus_allowed_list: 2' >proc/42/status
echo 'Cpus_allowed_list: 7' >proc/43/status
mask() {
    echo "$1" >"$cg/slice/cpuset.cpus.effective"
    echo "Cpus_allowed_list: $1" >proc/self/status
}
mask 2-3,7
for cpu in 2 3 7; do
    dir=sys/devices/system/cpu/cpu$cpu/topology
    mkdir -p "$dir"
    echo 0 >"$dir/physical_package_id"
    if ((cpu == 7)); then echo 1; else echo 0; fi >"$dir/core_id"
done
role relay
launch pa-up
ctl on
ctl on
launch pa-up 2
launch pa-down 7
ctl status | grep -F 'pa-up' | grep -F '2'
ctl status | grep -F 'pa-down' | grep -F '7'
if ctl other || ctl off extra; then exit 1; fi
role entry
launch pa-users 2
launch pa-down 7
launch pa-spare
role exit
launch pa-up
if ctl on; then exit 1; fi
role server
launch pa-users
role relay
mask 2-3
launch pa-up
mask 7
launch pa-down
mask 2-3,7
echo 'Cpus_allowed_list: 2-3' >proc/self/status
launch pa-down
mask 2-3,7
echo '150000 100000' >"$cg/slice/cpu.max"
launch pa-up
echo 'max 100000' >"$cg/slice/cpu.max"
echo '50000 100000' >"$cg/slice/unit/cpu.max"
launch pa-down
echo '100000 100000' >"$cg/slice/unit/cpu.max"
launch pa-down 7
echo -1 >"$dir/physical_package_id"
launch pa-up
echo 1 >"$dir/physical_package_id"
echo 0 >"$dir/core_id"
launch pa-down 7
mv taskset hidden
launch pa-up
mv hidden taskset
touch deny
launch pa-down
rm deny
launch pa-down 7
echo '5:cpu:/slice/unit' >proc/self/cgroup
launch pa-down
echo '0::/slice/unit' >proc/self/cgroup
echo 'stale flag' >relay-affinity
launch pa-down
if ctl off; then exit 1; fi
[[ $(<relay-affinity) == 'stale flag' ]]
: >relay-affinity
ctl off
ctl off
launch pa-down
[[ ! -e unexpected ]]
echo 'Managed CPU placement, limits and fallback OK'
