import {useId,type ReactNode} from "react";
import type {Language} from "../data/model";
import {Icon,type IconName} from "./Icon";
import "../styles/operational-realm.css";

type Kind="logs"|"port"|"backup"|"updates"|"settings"|"host"|"networks"|"tunnels";
const kindIcon:Record<Kind,IconName>={logs:"logs",port:"port",backup:"backup",updates:"updates",settings:"settings",host:"server",networks:"globe",tunnels:"tunnels"};
// Original Mekrov relief: the same stone/watchtower materials as the network map.
// This is an ambient visualization, not an additional network reading.
export function OperationalRealm({kind,title,subtitle,active=false,children}:{kind:Kind;title:string;subtitle?:string;active?:boolean;children?:ReactNode}){
 const id=useId().replace(/:/g,"");const mark=kindIcon[kind];
 return <section className="operational-realm" data-kind={kind} data-active={active?"true":"false"}>
  <div className="operational-copy"><span className="operational-mark"><Icon name={mark} size={23}/></span><div><h2>{title}</h2>{subtitle&&<p>{subtitle}</p>}{children}</div></div>
  <svg className="operational-land" viewBox="0 0 300 145" aria-hidden="true">
   <defs><linearGradient id={id+"land"} x1="0" y1="0" x2="0" y2="1"><stop stopColor="var(--realm-cut)"/><stop offset="1" stopColor="var(--realm-deep)"/></linearGradient><linearGradient id={id+"stone"} x1="0" x2="1" y1="0" y2=".8"><stop stopColor="var(--snow)"/><stop offset=".7" stopColor="var(--realm-granite)"/><stop offset="1" stopColor="var(--stone)"/></linearGradient></defs>
   <circle className="operational-moon" cx="252" cy="26" r="14"/><path className="operational-far" d="M0 85 44 43 75 74 105 27 139 66 174 32 210 69 248 38 300 83V145H0Z"/><path className="operational-mid" d="M0 102 38 58 76 90 116 47 153 89 190 44 228 88 267 61 300 96V145H0Z"/>
   <path fill={`url(#${id}land)`} d="M25 91 78 75 154 62 232 78 283 91 232 121 77 121Z"/><path className="operational-front" d="M25 91 77 121H232L283 91V105L232 137H77L25 105Z"/><path className="operational-strata" d="M25 100 77 130H232L283 100M39 98 83 117H228L269 98"/>
   <path className="operational-route-bed" d="M86 82v20l12 8h115l12-8V82"/><path className="operational-route-light" d="M86 82v20l12 8h115l12-8V82"/>
   {[86,225].map((x,i)=><g key={x} transform={`translate(${x} 80)`}><ellipse className="operational-shadow" cx="4" cy="4" rx="19" ry="6"/><path fill={`url(#${id}stone)`} d="M-12 0-9-33H8L12 0Z"/><path className="operational-side" d="M8-33 16-39 18-6 12 0Z"/><path className="operational-crown" d="M-12-33v-10h5v5h5v-5h5v5h5v-5h5v10Z"/><path className="operational-joints" d="M-10-24H9M-11-15H10M-12-7H11M-2-24v9M4-15v8"/><path className="operational-door" d="M-4 0v-10q4-8 8 0V0"/><circle className="operational-glow" cx="1" cy="-48" r="13"/>{(active||i===0)&&<path className="operational-flame" d="M0-43q-8-7 0-16 0 5 5 9 2 7-5 7Z"/>}</g>)}
   <g transform="translate(153 76)"><ellipse className="operational-shadow" cx="0" cy="25" rx="28" ry="8"/><path className="operational-medal" d="M-21-19 0-31 21-19V15L0 28-21 15Z"/><path className="operational-medal-face" d="M-21-19 0-8 21-19V15L0 28-21 15Z"/><foreignObject x="-13" y="-12" width="26" height="26"><div className="operational-medal-icon"><Icon name={mark} size={23}/></div></foreignObject></g>
  </svg>
 </section>
}
const semantic=(text:string)=>/\b(error|fatal|fail(?:ed|ure)?|denied|down|refused)\b/i.test(text)?"bad":/\b(warn(?:ing)?|timeout|retry|unstable)\b/i.test(text)?"warn":/\b(connected|success|listening|\binfo\b|\bbound\b)\b/i.test(text)?"good":"neutral";
function textVal(v:unknown){if(v===null||v===undefined)return "—";return typeof v==="object"?JSON.stringify(v):String(v)}
export function OperationalResult({data,lang,kind}:{data:unknown;lang:Language;kind?:"logs"|"port"|"config"|"analytics"|"action"}){
 if(data===null||data===undefined)return null;if(data&&typeof data==="object"&&typeof (data as any).text==="string")data=(data as any).text;const l=(e:string,f:string)=>lang==="fa"?f:e;
 // A record is never inferred as a network success. The backend evidence remains accessible verbatim.
 if(typeof data==="string"||Array.isArray(data)&&data.every(x=>typeof x==="string")||data&&typeof data==="object"&&Array.isArray((data as any).lines)){
  const lines=typeof data==="string"?data.split("\n"):Array.isArray(data)?data:(data as any).lines;
  return <section className="operational-result" aria-label={l("Observed evidence","شواهد مشاهده‌شده")}><header><Icon name={kind==="port"?"port":"logs"}/><h3>{l("Observed evidence","شواهد مشاهده‌شده")}</h3><span dir="ltr">{lines.length}</span></header><div className="operational-transcript" dir="ltr">{lines.length?lines.map((line:string,i:number)=><div key={`${i}:${line.slice(0,20)}`} data-tone={semantic(line)}><i aria-hidden="true"/><code>{line||" "}</code></div>):<p>{l("No entries returned","موردی گزارش نشد")}</p>}</div></section>
 }
 if(typeof data==="object"&&!Array.isArray(data)){
  const fields=Object.entries(data as Record<string,unknown>);return <section className="operational-result"><header><Icon name={kind==="config"?"settings":"shield"}/><h3>{l("Reported values","مقادیر گزارش‌شده")}</h3><span dir="ltr">{fields.length}</span></header><dl className="operational-values">{fields.map(([k,v])=><div key={k}><dt dir="ltr">{k.replace(/([a-z])([A-Z])/g,"$1 $2")}</dt><dd dir="ltr">{textVal(v)}</dd></div>)}</dl><details><summary>{l("Raw details","جزئیات خام")}</summary><pre dir="ltr">{JSON.stringify(data,null,2)}</pre></details></section>
 }
 return <section className="operational-result"><header><Icon name="shield"/><h3>{l("Reported result","نتیجهٔ گزارش‌شده")}</h3></header><pre dir="ltr">{textVal(data)}</pre></section>
}
