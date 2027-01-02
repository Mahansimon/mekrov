import {useEffect,useId,useRef} from "react";
import type {Family,Language} from "../data/model";
import {Icon} from "./Icon";

type Props={step:number;lang:Language;family:Family;role:"server"|"client";name:string;host:string;local:string;ready:boolean;transport:string;protocol:string;direction:string;control:number;published:number;target:number;busy:boolean;done:boolean};
// A single continuous cutaway of a mountain valley, not a series of images.
// All lighting and routing are a configuration preview, never live telemetry.
export function WizardRealm(p:Props){
 const l=(e:string,f:string)=>p.lang==="fa"?f:e;
 const id=useId().replace(/[^a-zA-Z0-9_-]/g,"");const url=(s:string)=>`url(#${id}-${s})`;
 const svg=useRef<SVGSVGElement>(null);
 useEffect(()=>{const n=svg.current;if(!n)return;const pause=()=>{if(document.hidden||document.documentElement.dataset.motion==="reduced"||matchMedia("(prefers-reduced-motion: reduce)").matches)n.pauseAnimations();else n.unpauseAnimations()};const observer=new MutationObserver(pause);observer.observe(document.documentElement,{attributes:true,attributeFilter:["data-motion"]});const media=matchMedia("(prefers-reduced-motion: reduce)");media.addEventListener("change",pause);document.addEventListener("visibilitychange",pause);pause();return()=>{observer.disconnect();media.removeEventListener("change",pause);document.removeEventListener("visibilitychange",pause)}},[]);
 const flowForward="M124 184 V278 Q124 296 144 296 H616 Q636 296 636 278 V184";
 const flowBack="M636 184 V278 Q636 296 616 296 H144 Q124 296 124 278 V184";
 // Forward from the published service to its backend. Native/TUN direct
 // mode swaps the local endpoint roles, matching corePublishes in Go.
 const localPublishes=(p.direction==="reverse")===(p.role==="server");
 const fromRight=!localPublishes;
 const path=fromRight?flowBack:flowForward;
 const port=(v:number)=>Number.isInteger(v)&&v>0&&v<65536?String(v):"—";
 const caption=p.done?l("Configuration created · actual connection measured separately","کانفیگ ساخته شد · وضعیت واقعی اتصال جداگانه اندازه‌گیری می‌شود"):p.busy?l("Submitting to local engine…","ارسال به موتور محلی…"):[l("Establish the two ends of the passage","دو سوی گذرگاه را مشخص کنید"),l("Mark the service ports on each end","پورت‌های سرویس را در هر سو مشخص کنید"),l("Choose the route, protocol and direction","نوع مسیر، پروتکل و جهت را مشخص کنید"),l("Review the local plan before committing","طرح محلی را قبل از ساخت بررسی کنید")][p.step-1];
 const tower=(x:number,peer:boolean)=> <g className={`wr-tower ${peer?"wr-peer":"wr-local"}`} transform={`translate(${x} 186)`}>
  <ellipse cx="0" cy="4" rx="41" ry="10" fill="var(--wizard-deep)" opacity=".55"/>
  <path d="M-34 2H34L29-14H-29Z" fill="var(--wizard-stone-edge)"/>
  <path d="M-28-13H24L19-77H-19Z" fill={url("tower")}/><path d="M24-13 34-28 29-78 19-77Z" fill="var(--wizard-deep)" opacity=".84"/>
  <path className="wr-mortar" d="M-22-29H25M-22-44H23M-20-60H22M-9-13V-29M9-29V-44M-6-44V-60M8-60V-77"/>
  <path d="M-26-78v-13h10v7h10v-7H4v7h10v-7h10v13Z" fill="var(--wizard-stone-light)"/>
  <path d="M-28-76h57v6H-28Z" fill="var(--wizard-stone-edge)"/>
  <path d="M-6-13v-19a7 7 0 0 1 14 0v19Z" fill="var(--wizard-deep)"/>
  <path className="wr-window" d="M-11-48v-9a4 4 0 0 1 8 0v9zm17 0v-9a4 4 0 0 1 8 0v9z"/>
  <circle className="wr-beacon-halo" cx="0" cy="-102" r="40" fill={url("halo")}/>
  <path className="wr-beacon" d="M0-91c-9 0-13-7-7-15 2-3 5-6 7-11 0 7 9 10 9 17 0 6-4 9-9 9Z"/>
  <path className="wr-beacon-inner" d="M0-94c-5 0-6-4-3-7l3-5c0 3 4 5 4 8S2-94 0-94Z"/>
 </g>;
 return <aside className="wizard-realm" aria-label={l("Live configuration preview","پیش‌نمایش تعاملی تنظیمات")} data-stage={p.step} data-ready={p.ready||undefined} data-flow={p.step>=3||undefined} data-busy={p.busy||undefined} data-done={p.done||undefined} data-family={p.family} data-protocol={p.protocol}>
  <div className="wizard-realm-top"><span className="wizard-realm-tag"><i/>{l("PASSAGE BLUEPRINT","طرح گذرگاه")}</span><span className="wizard-realm-number" dir="ltr">0{p.step} / 04</span></div>
  <div className="wr-scene">
   <svg ref={svg} className="wizard-realm-svg" viewBox="0 0 760 366" preserveAspectRatio="xMidYMid meet" role="img" aria-label={l("Illustration of the local configuration, no traffic measured","نمای شماتیک تنظیمات محلی؛ ترافیکی اندازه‌گیری نشده است")}>
    <defs>
     <linearGradient id={id+"-sky"} x2="0" y2="1"><stop stopColor="var(--wizard-sky)"/><stop offset="1" stopColor="var(--wizard-horizon)"/></linearGradient>
     <linearGradient id={id+"-earth"} x2="0" y2="1"><stop stopColor="var(--wizard-rock)"/><stop offset="1" stopColor="var(--wizard-deep)"/></linearGradient>
     <linearGradient id={id+"-tower"} x2="1" y2=".5"><stop stopColor="var(--wizard-stone-light)"/><stop offset=".8" stopColor="var(--wizard-stone-edge)"/></linearGradient>
     <radialGradient id={id+"-halo"}><stop stopColor="var(--fire)" stopOpacity=".62"/><stop offset="1" stopColor="var(--fire)" stopOpacity="0"/></radialGradient>
     <linearGradient id={id+"-path"}><stop stopColor="var(--pine)"/><stop offset=".5" stopColor="var(--amber)"/><stop offset="1" stopColor="var(--pine)"/></linearGradient>
    </defs>
    <rect width="760" height="366" rx="16" fill={url("sky")}/>
    <g className="wr-sky"><circle cx="404" cy="53" r="61" className="wr-sun-halo"/><circle cx="404" cy="53" r="25" className="wr-sun"/>
     {[ [60,22],[167,36],[242,13],[285,48],[504,21],[522,56],[687,28],[713,67] ].map(([x,y],i)=><circle className="wr-star" key={i} cx={x} cy={y} r={i%3===0?1.5:1} />)}
     <g className="wr-clouds"><path d="M-82 68C8 53 73 67 154 52s124-4 200 3"/><path d="M453 86c93-20 142-18 205-4s102 3 163-15"/></g>
    </g>
    <g className="wr-mountains">
     <path className="wr-far" d="M0 174 49 103 85 120 159 56 216 105 283 35 341 110 401 76 447 124 507 48 573 106 618 53 687 115 734 83 760 111V228H0Z"/>
     <path className="wr-far-face" d="M159 56 145 109 110 136 216 105 283 35 269 107 244 140 341 110 401 76 384 126 447 124 507 48 495 132 573 106 618 53 605 137 687 115 734 83 714 146 760 111V191H0Z"/>
     <path className="wr-mid" d="M0 170 63 92 123 161 195 112 243 154 316 97 380 155 450 103 489 148 570 111 635 163 694 92 760 170V238H0Z"/>
     <path className="wr-slope" d="M0 170 63 92 51 149 37 168 123 161 195 112 177 157 243 154 316 97 302 143 380 155 450 103 437 152 489 148 570 111 557 152 635 163 694 92 677 156 760 170V216H0Z"/>
     <path fill={url("earth")} d="M0 214 48 196 85 189 124 184 163 188 214 205 278 232 340 248 411 245 487 223 543 202 592 190 636 184 681 193 760 213V366H0Z"/>
     <path className="wr-crest" d="M0 214 48 196 85 189 124 184 163 188 214 205 278 232 340 248 411 245 487 223 543 202 592 190 636 184 681 193 760 213"/>
     <g className="wr-strata"><path d="M0 237Q96 218 175 232T350 275T530 240 760 242"/><path d="M0 253Q90 237 187 253T372 291T548 255 760 268"/><path d="M0 315Q91 299 190 315T374 339T548 315 760 322"/><path d="M0 342Q122 330 208 345T400 359T588 339 760 349"/></g>
     {[[15,207],[44,194],[73,189],[187,195],[222,210],[249,222],[527,205],[560,193],[688,198],[733,207]].map(([x,y],i)=><g key={i} transform={`translate(${x} ${y}) scale(${i%3===0?.8:1})`}><path className="wr-tree" d="M0-24 8-8 4-8 11 2H-11l7-10h-4Z"/><path className="wr-tree-trunk" d="M0-1v6"/></g>)}
    </g>
    <path d={path} className="wr-bore-shell"/><path d={path} className="wr-bore"/><path d={path} className="wr-bore-grid"/>
    <path d={path} className="wr-flow-line" pathLength="100" stroke={url("path")}/>
    <g className="wr-particles">{p.step>=3&&Array.from({length:6},(_,i)=><circle key={i} r="4.3"><animateMotion dur="5.1s" begin={`${-(i*0.85)}s`} repeatCount="indefinite" path={path}/></circle>)}</g>
    {tower(124,false)}{tower(636,true)}
    <g className="wr-port-endpoints" fill="var(--amber)"><circle cx="124" cy="252" r="6"/><circle cx="636" cy="252" r="6"/><path d="M124 240v-22M636 240v-22" stroke="var(--amber)" strokeWidth="1.7" strokeDasharray="4 5" fill="none"/></g>
    <g className="wr-control-node" transform="translate(380 296)"><circle r="24" fill="var(--wizard-deep)" stroke="var(--amber)" strokeWidth="2"/><path d="M-8 0h16M0-8v16" stroke="var(--amber)" fill="none" strokeWidth="2"/><circle r="32" className="wr-control-pulse" fill="none" stroke="var(--amber)" strokeWidth="1"/></g>
    <g className="wr-node-flags"><circle cx="124" cy="39" r="13" className="wr-flag-local"/><circle cx="636" cy="39" r="13" className="wr-flag-peer"/><path d="M119 39l3 3 7-8" stroke="var(--amber-ink)" fill="none" strokeWidth="2"/><path d="M631 39l3 3 7-8" stroke="var(--amber-ink)" fill="none" strokeWidth="2" className="wr-peer-check"/></g>
   </svg>
   <div className="wr-labels" dir="ltr"><div className="wr-label"><span>{l("THIS SERVER","این سرور")}</span><b title={p.local}>{p.local||"—"}</b></div><div className="wr-label"><span>{p.role==="server"?l("PAIR ADDRESS","نشانی اتصال"):l("PAIRED PEER","همتای جفت‌شده")}</span><b title={p.host}>{p.host||"—"}</b></div></div>
   <div className="wr-port-labels" dir="ltr"><span>{p.protocol==="none"?"—":port(localPublishes?p.published:p.target)}</span><span>{p.protocol==="none"?"—":port(localPublishes?p.target:p.published)}</span></div>
   <div className="wr-route-label" dir="ltr">{p.role==="server"?`${p.transport.toUpperCase()} · ${port(p.control)}`:l("Paired route","مسیر مشترک")}</div>
  </div>
  <div className="wizard-realm-caption"><div className="wizard-realm-caption-icon"><Icon name={p.done?"check":p.step===1?"server":p.step===2?"port":p.step===3?"tunnels":"file"} size={19}/></div><div><b>{caption}</b><span>{l("Configuration preview · not a connectivity test","پیش‌نمایش کانفیگ · نه تست اتصال")}</span></div></div>
  <div className="wr-plan-summary"><div><span>{l("Instance","تانل")}</span><b dir="ltr">{p.name||"—"}</b></div><div><span>{l("Forwarding","فوروارد")}</span><b dir="ltr">{p.role==="server"?p.protocol.toUpperCase():l("From link","از لینک")}</b></div><div><span>{l("Direction","جهت")}</span><b>{p.role==="client"?l("From link","از لینک"):p.direction==="reverse"?l("Reverse","معکوس"):l("Direct","مستقیم")}</b></div><div><span>{l("Engine","موتور")}</span><b dir="ltr">{{native:"Mekrov",tun:"TUN",frp:"FRP",xdi:"xDiRvs"}[p.family]}</b></div></div>
 </aside>
}
