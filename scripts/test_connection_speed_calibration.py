#!/usr/bin/env python3
"""Calibrate the released measurement adapter against a private, independently
byte-paced asymmetric loopback path. No production service is touched."""
import asyncio, json, os, sys, time, socket
from collections import defaultdict
BIN=os.path.abspath(sys.argv[1])
KEY='a6'*32
rates={'down':20e6/8,'up':8e6/8}
next_at=defaultdict(float); counts=defaultdict(int); stamps=defaultdict(list)
def freeport():
    with socket.socket() as s:
        s.bind(('127.0.0.1',0));return s.getsockname()[1]
async def pump(reader,writer,dir):
    try:
        while True:
            data=await reader.read(8192)
            if not data: break
            now=time.monotonic()
            due=max(now,next_at[dir])+len(data)/rates[dir]
            next_at[dir]=due
            await asyncio.sleep(max(0,due-time.monotonic()))
            writer.write(data)
            await writer.drain()
            counts[dir]+=len(data)
            stamps[dir].append((time.monotonic(),len(data)))
    except (OSError,asyncio.CancelledError): pass
async def main():
    port,target=freeport(),freeport()
    while port==target:target=freeport()
    async def proxy(r,w):
        w2=None
        try:
            r2,w2=await asyncio.open_connection('127.0.0.1',target)
            tasks=[asyncio.create_task(pump(r,w2,'up')),asyncio.create_task(pump(r2,w,'down'))]
            _,pending=await asyncio.wait(tasks,return_when=asyncio.FIRST_COMPLETED)
            for t in pending:t.cancel()
            await asyncio.gather(*tasks,return_exceptions=True)
        finally:
            w.close()
            if w2 is not None:w2.close()
    cfg=lambda mode,p: {'mode':mode,'address':'127.0.0.1:'+str(p),'protocol':'tcp','key':KEY}
    back=await asyncio.create_subprocess_exec(BIN,'mekrov-measure',stdin=asyncio.subprocess.PIPE,stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.DEVNULL)
    back.stdin.write(json.dumps(cfg('serve',target)).encode()+b'\n');await back.stdin.drain();back.stdin.close()
    assert json.loads(await asyncio.wait_for(back.stdout.readline(),5))['type']=='ready'
    srv=await asyncio.start_server(proxy,'127.0.0.1',port)
    try:
        req=cfg('measure',port);req['stage']='speed'
        p=await asyncio.create_subprocess_exec(BIN,'mekrov-measure',stdin=asyncio.subprocess.PIPE,stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.DEVNULL)
        out,_=await asyncio.wait_for(p.communicate(json.dumps(req).encode()),100)
        events=[json.loads(line) for line in out.splitlines()]
        res=events[-1]; print('helper final',json.dumps(res,sort_keys=True))
        print('independent transferred wire bytes',dict(counts))
        for d,k in [('down','down_mbps'),('up','up_mbps')]:
            exp=rates[d]*8/1e6
            val=res[k]
            # independently identify a busy 2-second observed window.
            ts=stamps[d]; right=0; n=0; peak=0
            for i,(t,b) in enumerate(ts):
                while right<len(ts) and ts[right][0]<t+2:
                    n+=ts[right][1];right+=1
                if right<len(ts) and ts[right-1][0]-t>1.8:peak=max(peak,n*8/2/1e6)
                n-=b
            print(d,'configured',exp,'verified helper avg',round(val,3),'independent best 2s wire rate',round(peak,3))
            assert abs(val-exp)/exp<.15 and abs(val-peak)/exp<.15
        assert res['status']=='ok'
        print('PASS: independently calibrated asymmetric rates')
    finally:
        srv.close();await srv.wait_closed()
        back.terminate();await back.wait()
asyncio.run(main())
