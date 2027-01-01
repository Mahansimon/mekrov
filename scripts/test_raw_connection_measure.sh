#!/usr/bin/env bash
# Real carrier + exact production measurement helper. Private net/mount
# namespace only; do not run against installed tunnel instances.
set -euo pipefail
[[ ($# == 4 || $# == 5) && $(id -u) == 0 && $(readlink /proc/self/ns/net) != "$2" ]] || { echo 'Isolated root namespace required' >&2; exit 1; }
bin=$1; fixtures=$3; helper=$4; gate=${5:-full}
[[ -x $bin && -x $helper && -d $fixtures ]]
mount -t tmpfs none /run
mkdir -p /run/netns
ip netns add raw-iran;ip netns add raw-kharej
ip link add vi type veth peer name vk
ip link set vi netns raw-iran;ip link set vk netns raw-kharej
ip -n raw-iran addr add 192.0.2.10/24 dev vi;ip -n raw-kharej addr add 192.0.2.20/24 dev vk
for n in raw-iran raw-kharej;do ip -n "$n" link set lo up;done
ip -n raw-iran link set vi up;ip -n raw-kharej link set vk up
work=$(mktemp -d)
server= client= backend=
stop_pid(){ local p="$1";if [[ -n $p ]];then kill -TERM "$p" 2>/dev/null || true;wait "$p" 2>/dev/null || true;fi; }
cleanup(){
 local status=$?
 if [[ $status != 0 ]];then for f in "$work"/*.log;do echo "--- $(basename "$f")";tail -20 "$f";done;fi
 stop_pid "$server";stop_pid "$client";stop_pid "$backend"
 ip netns del raw-iran 2>/dev/null||true;ip netns del raw-kharej 2>/dev/null||true;rm -rf "$work"
}
trap cleanup EXIT
good=$(printf '11%.0s' {1..32});bad=$(printf '22%.0s' {1..32})
start_backend(){
 stop_pid "$backend";backend=
 printf '{"mode":"serve","address":"127.0.0.1:19012","protocol":"%s","key":"%s"}\n' "$proto" "$1" > "$work/backend.json"
 ip netns exec raw-kharej "$helper" mekrov-measure < "$work/backend.json" > "$work/backend.log" 2>&1 &
 backend=$!
 for i in {1..100};do if grep -q '"type":"ready"' "$work/backend.log";then return;fi;sleep .1;done
 echo 'Backend never became ready';return 1
}
measure(){
 local mode=$1 stage=${2:-}
 # Each test uses the same authenticated payload protocol as the actual
 # Connection Test and measures the configured forwarding protocol.
 if [[ -z $stage ]];then
  printf '{"mode":"%s","address":"127.0.0.1:19011","protocol":"%s","key":"%s"}\n' "$mode" "$proto" "$good"
 else
  printf '{"mode":"%s","stage":"%s","address":"127.0.0.1:19011","protocol":"%s","key":"%s"}\n' "$mode" "$stage" "$proto" "$good"
 fi | ip netns exec raw-iran "$helper" mekrov-measure
}
for mode in ethernet xdi-tcp xdi-udp;do
 proto=tcp;[[ $mode != xdi-udp ]] || proto=udp
 start_backend "$good"
 if [[ $mode == ethernet ]];then
  ip netns exec raw-iran "$bin" daemon --config "$fixtures/ethernet/server.json" --socket "$work/iran.sock" > "$work/iran.log" 2>&1 & server=$!
  ip netns exec raw-kharej "$bin" daemon --config "$fixtures/ethernet/client.json" --socket "$work/kharej.sock" > "$work/kharej.log" 2>&1 & client=$!
 else
  ip netns exec raw-kharej "$helper" -c "$fixtures/$mode/client.toml" > "$work/kharej.log" 2>&1 & client=$!
  sleep .5
  ip netns exec raw-iran "$helper" -c "$fixtures/$mode/server.toml" > "$work/iran.log" 2>&1 & server=$!
 fi
 ready=0
 for i in {1..25};do if measure probe > "$work/probe.log" 2>&1;then ready=1;break;fi;sleep .5;done
 [[ $ready == 1 ]] || { echo "$mode never passed actual authenticated probe";exit 1; }
 start_backend "$bad"
 if measure probe > "$work/wrong.log" 2>&1;then echo "$mode FALSE POSITIVE on wrong backend";exit 1;fi
 start_backend "$good"
 ready=0
 for i in {1..12};do if measure probe > "$work/reprobe.log" 2>&1;then ready=1;break;fi;sleep .25;done
 [[ $ready == 1 ]] || { echo "$mode never recovered correct backend";exit 1; }
 if [[ $gate == probe-only ]];then
  echo "RESULT OK $mode: real carrier; wrong backend rejected; correct authenticated echo verified"
  stop_pid "$server";server=;stop_pid "$client";client=;stop_pid "$backend";backend=
  rm -f "$work/iran.sock" "$work/kharej.sock"
  continue
 fi
 measure measure stability > "$work/stability-$mode.log"
 python3 - "$work/stability-$mode.log" "$proto" <<'PY'
import json,sys
r=[json.loads(l) for l in open(sys.argv[1])][-1]
assert r['type']=='result' and r['ok']==r['tried']==r['total']==60,r
assert (r['status']=='ok' if sys.argv[2]=='udp' else r.get('phase')=='speed-queued'),r
PY
 if [[ $proto == tcp ]];then
  measure measure speed > "$work/speed-$mode.log"
  python3 - "$work/speed-$mode.log" <<'PY'
import json,sys
r=[json.loads(l) for l in open(sys.argv[1])][-1]
assert r['status']=='ok' and r['down_mbps']>0 and r['up_mbps']>0 and r['down_peak_mbps']>=r['down_mbps'] and r['up_peak_mbps']>=r['up_mbps'],r
PY
 fi
 echo "RESULT OK $mode: real carrier, wrong backend rejected, 60/60 authenticated replies; TCP measured both ways"
 stop_pid "$server"; server=;stop_pid "$client";client=;stop_pid "$backend";backend=
 rm -f "$work/iran.sock" "$work/kharej.sock"
done
