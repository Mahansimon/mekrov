import type {Snapshot,Tunnel,TunnelState,Family} from "./model";
export type RecordData=Record<string,any>;
export async function api<T=RecordData>(path:string,body?:RecordData):Promise<T>{
 const response=await fetch("/api/"+path,{credentials:"same-origin",cache:"no-store",method:body===undefined?"GET":"POST",headers:body===undefined?{Accept:"application/json"}:{Accept:"application/json","Content-Type":"application/json","X-Mekrov-Request":"1"},body:body===undefined?undefined:JSON.stringify(body)});
 const data=await response.json();if(!response.ok){if(response.status===401&&path!=="login")window.dispatchEvent(new Event("mekrov-session-expired"));throw new Error(data.error||"HTTP "+response.status)}return data;
}
const finite=(x:unknown)=>typeof x==="number"&&Number.isFinite(x)?x:null;
export const identity=(x:Tunnel)=>({name:x.id,family:x.family});
export const query=(x:Tunnel)=>new URLSearchParams(identity(x)).toString();
export function snapshot(o:RecordData):Snapshot {
 const h=o.host||{};const tunnels:Tunnel[]=(o.tunnels||[]).map((x:RecordData)=>{
 const state=String(x.state).toLowerCase();return {id:x.name,family:x.family as Family,label:x.transport||x.family,host:x.host||"—",port:x.publishedPort||0,control:x.controlPort||0,state:(["connected","registered","waiting","stopped","disconnected"].includes(state)?state:"unknown") as TunnelState,role:x.role==="client"?"client":"server",down:finite(x.downloadMbps),up:finite(x.uploadMbps),rtt:finite(x.rttMs),sessions:finite(x.sessions),capacity:finite(x.capacity),slots:finite(x.slots),backendPort:x.targetPort,protocol:x.protocol,mode:x.direction,profile:x.profile,issue:x.issue};
 });
 return {sample:false,host:o.hostIP||"—",version:o.version||"—",uptime:typeof o.uptime==="number"?Math.floor(o.uptime/86400)+"d "+Math.floor(o.uptime%86400/3600)+"h":"—",cpu:finite(h.cpuPct),ram:finite(h.ramPct),ramText:h.ramUsedMiB==null?"—":Math.round(h.ramUsedMiB)+" / "+Math.round(h.ramTotalMiB)+" MiB",tunnels,live:o.live===true};
}
