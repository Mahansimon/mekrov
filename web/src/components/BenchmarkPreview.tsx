import {useEffect,useRef,useState,useId} from "react";
import type {Tunnel,Language} from "../data/model";
import {format,type T} from "../i18n";
import {Button,Card,CardHead} from "./ui";
import {Icon} from "./Icon";
import {api,identity} from "../data/api";
const polar=(angle:number,r:number)=>({x:180+Math.cos(angle*Math.PI/180)*r,y:165+Math.sin(angle*Math.PI/180)*r});
export function BenchmarkPreview({item,lang,t,live=false}:{item:Tunnel;lang:Language;t:T;live?:boolean}){
 const l=(e:string,f:string)=>lang==="fa"?f:e,n=(v:number)=>format(v,lang,1),id=useId().replace(/:/g,"");
 const [phase,setPhase]=useState<"idle"|"sample"|"done">("idle"),[value,setValue]=useState(0),[show,setShow]=useState(false),raf=useRef(0);
 useEffect(()=>()=>cancelAnimationFrame(raf.current),[]);
 const [result,setResult]=useState<{down:number|null;up:number|null;rtt:number|null}>({down:null,up:null,rtt:null}),[running,setRunning]=useState(false),[error,setError]=useState("");const sample=Math.max(0,live?(result.down??0):(item.down??0)),max=Math.max(200,Math.ceil(sample/100)*100),reduced=document.documentElement.dataset.motion==="reduced";
 const pct=Math.min(1,value/max),angle=140+pct*260;
 function play(){cancelAnimationFrame(raf.current);setShow(true);if(reduced){setValue(sample);setPhase("done");return}setPhase("sample");let start=0;
  const frame=(now:number)=>{if(!start)start=now;const f=Math.min(1,(now-start)/1150),ease=1-Math.pow(1-f,3);setValue(sample*ease);if(f<1&&!document.hidden)raf.current=requestAnimationFrame(frame);else{setValue(sample);setPhase("done")}};raf.current=requestAnimationFrame(frame)}
 async function measure(){setRunning(true);setError("");setShow(false);setValue(0);try{const r=await api("benchmark",identity(item));const down=r.download_mbps>0?r.download_mbps:null,up=r.upload_mbps>0?r.upload_mbps:null,rtt=r.probe_rtt_ms>0?r.probe_rtt_ms:null;setResult({down,up,rtt});setValue(down??0);setShow(down!==null);setPhase("done");if(r.error)setError(r.error)}catch(e){setError(String(e))}finally{setRunning(false)}}
 const readings=[[t("download"),live?result.down:show?item.down:null,"Mb/s"],[t("upload"),live?result.up:show?item.up:null,"Mb/s"],[t("latency"),live?result.rtt:show?item.rtt:null,"ms"],[l("Load latency","تأخیر زیر بار"),null,"ms"]] as const;
 return <Card className="benchmark-card"><CardHead title={l("Tunnel benchmark","بنچمارک تانل")} subtitle={l("Actual tunnel throughput and latency when connected to the engine.","اندازه‌گیری توان عبوری و تأخیر از مسیر خود تانل پس از اتصال موتور تست.")} action={<span className="sample-badge">{live?l("ENGINE RESULT","خروجی موتور"):l("VISUAL SAMPLE","نمونه نمایشی")}</span>}/>
 <div className="gauge-stage"><svg className="benchmark-gauge" viewBox="0 0 360 295" role="img" aria-label={l("Illustrative benchmark speed gauge","عقربه نمایشی بنچمارک")}>
 <defs><radialGradient id={id+"dial"}><stop stopColor="var(--pine-soft)"/><stop offset="1" stopColor="var(--surface-quiet)"/></radialGradient></defs>
 <circle cx="180" cy="165" r="127" fill={`url(#${id}dial)`} className="dial-background"/>
 {Array.from({length:53},(_,i)=>{const a=140+i*5,outer=polar(a,142),inner=polar(a,i%10===0?124:133);return <line key={i} x1={inner.x} y1={inner.y} x2={outer.x} y2={outer.y} className={`gauge-tick ${i/52<=pct&&show?"lit":""}`} strokeWidth={i%10===0?3:2}/>})}
 {Array.from({length:6},(_,i)=>{const a=polar(140+i*52,115);return <text className="gauge-label" key={i} x={a.x} y={a.y} textAnchor="middle" dominantBaseline="middle">{n(max*i/5)}</text>})}
 <g className="gauge-needle" transform={`rotate(${angle-270} 180 165)`}><path d="M176 169 180 62 184 169Z"/><circle cx="180" cy="165" r="7"/></g>
 <text className="gauge-value" x="180" y="215" textAnchor="middle">{show?n(value):"—"}</text><text className="gauge-unit" x="180" y="238" textAnchor="middle">Mb/s</text>
 <text className="gauge-note" x="180" y="266" textAnchor="middle">{live?(running?l("Measuring…","در حال اندازه‌گیری…"):l("Verified engine result","نتیجه موتور")):phase==="sample"?l("Animating sample…","در حال نمایش نمونه…"):l("Not a live measurement","اندازه‌گیری واقعی نیست")}</text>
 </svg><div className="gauge-controls"><Button variant="primary" icon="bolt" disabled={!live||running||!["native","tun"].includes(item.family)} onClick={()=>void measure()}>{running?l("Measuring…","در حال سنجش…"):l("Start actual benchmark","شروع بنچمارک واقعی")}</Button>{!live&&<><Button icon="test" onClick={play}>{l("Preview sample gauge","پیش‌نمایش عقربه نمونه")}</Button><small>{l("Preview only; no application traffic is generated.","صرفاً دمو؛ هیچ ترافیکی تولید نمی‌شود.")}</small></>}{error&&<p role="alert">{error}</p>}</div></div>
 <div className="benchmark-readings">{readings.map(([label,reading,unit])=><div key={label}><span>{label}</span><b dir="ltr">{reading==null?"—":n(reading)} <small>{reading==null?"":unit}</small></b></div>)}</div>
 </Card>
}
