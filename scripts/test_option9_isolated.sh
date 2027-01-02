#!/usr/bin/env bash
# Real Linux AF_PACKET and TCP integration test. The complete fixture requires
# an isolated disposable outer network AND mount namespace on the CI runner.
set -euo pipefail
[[ $# == 3 && $(id -u) == 0 && $(readlink /proc/self/ns/net) != "$2" ]] || { echo 'Isolated root network namespace required' >&2; exit 1; }
bin=$1; fixtures=$3
[[ -x $bin && -d $fixtures ]] || exit 1
# Private /run mount makes ip netns handles local to this invocation.
mount -t tmpfs none /run
mkdir -p /run/netns
ip netns add option9-iran
ip netns add option9-kharej
ip link add vi type veth peer name vk
ip link set vi netns option9-iran
ip link set vk netns option9-kharej
ip -n option9-iran link set lo up
ip -n option9-kharej link set lo up
ip -n option9-iran addr add 192.0.2.10/24 dev vi
ip -n option9-kharej addr add 192.0.2.20/24 dev vk
ip -n option9-iran link set vi up
ip -n option9-kharej link set vk up
export PYTHONUNBUFFERED=1
work=$(mktemp -d)
server_pid= client_pid= backend_pid=
stop_daemons() {
 for p in "$server_pid" "$client_pid"; do if [[ -n $p ]]; then kill -TERM "$p" 2>/dev/null || true; fi; done
 for p in "$server_pid" "$client_pid"; do if [[ -n $p ]]; then wait "$p" 2>/dev/null || true; fi; done
 server_pid= client_pid=
}
cleanup() {
 local status=$?
 if [[ $status != 0 ]]; then for f in "$work"/*.log; do [[ -f $f ]] && { echo "--- $(basename "$f")"; tail -30 "$f"; } || true; done; fi
 stop_daemons
 if [[ -n $backend_pid ]]; then kill -TERM "$backend_pid" 2>/dev/null || true; wait "$backend_pid" 2>/dev/null || true; fi
 ip netns delete option9-iran 2>/dev/null || true
 ip netns delete option9-kharej 2>/dev/null || true
 rm -rf "$work"
}
trap cleanup EXIT
ip netns exec option9-kharej python3 -I - <<'PY' > "$work/backend.log" 2>&1 &
import socket,threading
s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind(('127.0.0.1',19012));s.listen(128)
def serve(c):
    with c:
        while True:
            data=c.recv(65536)
            if not data:return
            c.sendall(data)
while True:
    c,_=s.accept();threading.Thread(target=serve,args=(c,),daemon=True).start()
PY
backend_pid=$!
for mode in ethernet tcp; do
 # Ethernet runs first so neighbor caches start cold; real ARP resolution is
 # part of the test. No static neighbor or firewall rules are installed.
 ip netns exec option9-iran "$bin" daemon --config "$fixtures/$mode/server.json" --socket "$work/server.sock" > "$work/$mode-server.log" 2>&1 &
 server_pid=$!
 ip netns exec option9-kharej "$bin" daemon --config "$fixtures/$mode/client.json" --socket "$work/client.sock" > "$work/$mode-client.log" 2>&1 &
 client_pid=$!
 ip netns exec option9-iran python3 -I - "$work" "$mode" <<'PY'
import concurrent.futures,json,os,socket,sys,time
from pathlib import Path
work,mode=Path(sys.argv[1]),sys.argv[2]
def api(side,action='status',timeout=6):
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(timeout);s.connect(str(work/(side+'.sock')));s.sendall((json.dumps({'action':action})+'\n').encode())
        with s.makefile('rb') as f:return json.loads(f.readline())
def wait_for(test,seconds,label):
    end=time.monotonic()+seconds
    while time.monotonic()<end:
        try:
            if test():return
        except (OSError,ValueError):pass
        time.sleep(.15)
    raise RuntimeError(label)
def lanes():
    for side in ('server','client'):
        stat=api(side)
        if stat.get('peer_state')!='Connected' or not any(r.get('lanes')==4 for r in stat['routes']):return False
    return True
wait_for(lanes,35,'four authenticated carriers never established')
for side in ('server','client'):
    assert api(side).get('stream_slots_used',0)==0,'idle carrier falsely counted slots'
# Hold 64 real simultaneous application sockets, check exact request/response
# bytes, then assert real slot accounting on both API endpoints.
size=32768;n=64
def exchange(i):
    s=socket.create_connection(('127.0.0.1',19011),timeout=10);s.settimeout(20);payload=os.urandom(size);s.sendall(payload);got=b''
    while len(got)<len(payload):
        data=s.recv(len(payload)-len(got));assert data,'application socket closed';got+=data
    assert got==payload,'payload corruption'
    return s
with concurrent.futures.ThreadPoolExecutor(max_workers=32) as pool:
    held=list(pool.map(exchange,range(n)))
# The gate snapshot, bridge count and payload counters are independent
# observations. Require ALL the same invariants together while the sockets
# are held, rather than assuming a slot-only sample updates every counter.
last_live={}
def live_counters():
    for side in ('server','client'):
        stat=api(side)
        last_live[side]={k:stat.get(k,0) for k in ('stream_slots_used','connections','upload_bytes','download_bytes')}
    return all(st['stream_slots_used']==n and st['connections']==n and st['upload_bytes']>0 and st['download_bytes']>0 for st in last_live.values())
def verify_live(label):
    try:
        wait_for(live_counters,15,label)
    except RuntimeError as err:
        raise AssertionError(f'{label}: {last_live}') from err
try:
    verify_live('live slot, connection or payload counter mismatch')
    b=api('server','benchmark',55);assert b.get('upload_mbps',0)>0 and b.get('download_mbps',0)>0 and not b.get('error'),b
    verify_live('application slots or counters not preserved after benchmark')
    if mode=='ethernet':assert b.get('carrier')=='Ethernet / AF_PACKET',b
    print(f'{mode}: {n} live verified slots, {2*n*size} bidirectional payload bytes, benchmark reported both directions')
finally:
    for s in held:s.close()
wait_for(lambda:all((lambda st: st.get('stream_slots_used',0)==0 and st.get('connections',0)==0)(api(side)) for side in ('server','client')),20,'slots or connections not reclaimed')
print(f'RESULT OK {mode}: 4 lanes, payload/slot/benchmark verified, all slots reclaimed')
PY
 stop_daemons
 rm -f "$work/server.sock" "$work/client.sock"
done

# Run the additional actual Connection Test authentication gate inside the
# already-disposable namespace used by the existing CI workflow. Limit this
# automatic gate to probes; the full raw 60-echo/speed fixture is separate.
if [[ -d "$fixtures/xdi-tcp" && -d "$fixtures/xdi-udp" ]]; then
 [[ -x "$(dirname "$bin")/mekrov-xdirvs-test" ]] || { echo "Missing real measurement helper for raw gate"; exit 1; }
 stop_daemons
 if [[ -n $backend_pid ]]; then kill -TERM "$backend_pid" 2>/dev/null || true; wait "$backend_pid" 2>/dev/null || true; backend_pid=; fi
 ip netns delete option9-iran 2>/dev/null || true
 ip netns delete option9-kharej 2>/dev/null || true
 "$(dirname "$0")/test_raw_connection_measure.sh" "$bin" "$2" "$fixtures" "$(dirname "$bin")/mekrov-xdirvs-test" probe-only
fi
