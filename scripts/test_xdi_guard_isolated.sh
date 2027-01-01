#!/usr/bin/env bash
# Run only under a new network namespace; never enumerate or change host rules.
set -euo pipefail
[[ $(id -u) == 0 && $(readlink /proc/self/ns/net) != "$2" ]] || { echo 'Isolated root network namespace required' >&2; exit 1; }
bin=$1
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
umask 077
ip link set lo up
for af in 4 6; do
 if [[ $af == 4 ]]; then tool=iptables; host=127.0.0.1; proto=icmp; else tool=ip6tables; host='[::1]'; proto=ipv6-icmp; fi
 "$tool" -A INPUT -i lo -p "$proto" -m comment --comment ci-unrelated -j ACCEPT
 "$tool" -S > "$work/baseline"
 for role in server client; do
  addr=remote_addr; expected=1; [[ $role != server ]] || { addr=bind_addr; expected=2; }
  printf '[%s]\n%s = "%s:9000"\ntransport = "xdi"\ntoken = "ci-guard-unique-token-0123456789-%s-%s"\n' "$role" "$addr" "$host" "$af" "$role" > "$work/engine.toml"
  "$bin" mekrov-xdi-guard install "$work/engine.toml"
  "$tool" -S > "$work/installed"
  [[ $(grep -c 'backpack-xdi-' "$work/installed") == "$expected" ]]
  "$bin" mekrov-xdi-guard install "$work/engine.toml"
  "$tool" -S > "$work/reinstalled"
  cmp "$work/installed" "$work/reinstalled"
  "$bin" mekrov-xdi-guard cleanup "$work/engine.toml"
  "$bin" mekrov-xdi-guard cleanup "$work/engine.toml"
  "$tool" -S > "$work/restored"
  cmp "$work/baseline" "$work/restored"
 done
 done
printf 'Isolated IPv4/IPv6 scoped guard lifecycle passed.\n'
