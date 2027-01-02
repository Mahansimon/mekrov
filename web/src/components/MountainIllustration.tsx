import {useId} from "react";
import type {T} from "../i18n";
type TowerProps={x:number;y:number;name:string;state:"pine"|"amber"|"red"|"off";local?:boolean};
function Tower({x,y,name,state,local}:TowerProps){
 return <g transform={`translate(${x} ${y})`} className={`tower tower-${state}`}>
  <title>{name}</title><ellipse cx="0" cy="21" rx="33" ry="7" className="tower-shadow"/>
  {local&&<><circle cx="0" cy="-12" r="36" className="tower-halo"/><circle cx="0" cy="-12" r="29" className="tower-halo inner"/></>}
  <path d="M-19 20 -15-18 15-18 19 20Z" className="tower-stone"/>
  <path d="M-15-18-15-25-10-25-10-21-4-21-4-25 3-25 3-21 9-21 9-25 15-25 15-18Z" className="tower-crown"/>
  <path d="M-14-7H14M-15 2H15M-16 12H16M-6-18v11M7-7v9M-6 2v10M7 12v8" className="stone-joint"/>
  <path d="M-5 20V9Q0 3 5 9V20Z" className="tower-door"/>
  <path d="M-6-26H6L4-29H-4Z" className="fire-bowl"/>
  {state!=="off"&&<><path d="M-5-29Q-10-37-4-44Q-3-38 0-40Q0-49 5-48Q2-41 7-35Q7-29 1-28Z" className="tower-flame"/><path d="M-2-29Q-4-35 0-39Q3-35 3-29Z" className="flame-core"/></>}
  <rect x="-2.5" y="-13" width="5" height="9" rx="1" className="tower-window"/>
  <text x="0" y="-57" textAnchor="middle" className="tower-label" direction="ltr">{name}</text>
 </g>
}
const corridors=[
 {d:"M149 151 L149 233 Q149 250 166 250 H398 Q417 250 417 231 V118",state:"pine",lights:[[170,250],[205,250],[242,250],[283,250],[325,250],[365,250],[417,224]],name:"north-pass"},
 {d:"M149 151V273 Q149 291 169 291 H643 Q662 291 662 273 V171",state:"pine",lights:[[181,291],[252,291],[323,291],[394,291],[465,291],[536,291],[607,291],[662,244]],name:"granite-edge"},
 {d:"M149 151V311 Q149 321 164 321 H801 Q818 321 818 304 V139",state:"amber",lights:[],name:"pine-route"},
 {d:"M417 118V211 Q417 224 432 224 H550",state:"red",lights:[[465,224],[501,224]],name:"east-ridge"},
 {d:"M662 171V202 Q662 215 678 215 H817V139",state:"off",lights:[],name:"snowline"},
] as const;
export function MountainIllustration({t}:{t:T}){
 const uid=useId().replace(/:/g,"");
 return <svg className="mountain-art" viewBox="0 0 920 360" role="img" aria-label={t("networkSub")} preserveAspectRatio="xMidYMid meet">
  <defs>
   <linearGradient id={uid+"sky"} x1="0" y1="0" x2="0" y2="1"><stop offset="0" stopColor="var(--sky)"/><stop offset="1" stopColor="var(--sky-far)"/></linearGradient>
   <linearGradient id={uid+"earth"} x1="0" y1="0" x2="0" y2="1"><stop offset="0" stopColor="var(--near-peak)"/><stop offset="1" stopColor="var(--rock-deep)"/></linearGradient>
   <pattern id={uid+"rock"} width="38" height="26" patternUnits="userSpaceOnUse"><path d="m3 8 8-4 9 2m4 10 8-3 5 2M0 24l5-3" className="stone-grain"/></pattern>
   <filter id={uid+"light"} x="-40%" y="-70%" width="180%" height="240%"><feGaussianBlur stdDeviation="3"/></filter>
   <clipPath id={uid+"clip"}><path d="M0 220 50 193 93 178 149 130 183 158 235 214 285 188 347 157 417 96 451 134 489 188 538 217 582 195 662 150 699 185 749 192 818 118 864 168 920 199V360H0Z"/></clipPath>
  </defs>
  <rect width="920" height="360" fill={`url(#${uid}sky)`}/>
  <circle cx="735" cy="57" r="22" className="sky-disc"/>
  <g className="stars">{[[62,35],[114,56],[221,27],[305,62],[391,26],[539,49],[621,23],[810,37],[892,74]].map(([x,y],i)=><circle key={i} cx={x} cy={y} r={i%3===0?1.8:1}/>)}</g>
  <path className="far-mountain" d="M0 166 76 100 149 155 223 73 284 140 352 72 434 143 516 61 580 130 668 79 750 150 831 67 920 142V270H0Z"/>
  <path className="mid-mountain" d="M0 193 58 147 115 189 200 118 262 181 322 130 389 197 459 108 537 180 584 139 646 196 719 125 792 188 868 131 920 175V266H0Z"/>
  <path className="snow distant" d="M183 112 223 73 251 108 226 99 221 112 205 100ZM485 98 516 61 552 101 520 88 511 97ZM804 100 831 67 856 99 839 92 832 104Z"/>
  <path d="M0 220 50 193 93 178 149 130 183 158 235 214 285 188 347 157 417 96 451 134 489 188 538 217 582 195 662 150 699 185 749 192 818 118 864 168 920 199V360H0Z" fill={`url(#${uid}earth)`}/>
  <g clipPath={`url(#${uid}clip)`}>
    <path d="M0 270Q135 193 276 238T546 215T920 228V360H0Z" className="cutaway-strata"/>
    <path d="M0 304Q142 249 278 277T575 248T920 267V360H0Z" className="cutaway-dark"/>
    <rect width="920" height="360" fill={`url(#${uid}rock)`} opacity=".55"/>
    {[0,1,2,3,4,5].map(i=><path key={i} d={`M-30 ${242+i*20}Q134 ${150+i*23} 284 ${232+i*19}T562 ${205+i*23}T950 ${226+i*20}`} className="contour-line"/>)}
  </g>
  <g className="snow near"><path d="M115 160 149 130 178 154 159 149 150 160 142 148Z"/><path d="M378 133 417 96 447 128 424 119 415 131 403 118Z"/><path d="M790 144 818 118 843 144 822 139 814 148Z"/></g>
  <g className="tree-line">{[55,73,91,209,228,288,305,509,526,561,580,606,701,720,747,886,904].map((x,i)=>{let y=213+(i%3)*7;return <path key={x} d={`M${x} ${y-17}l-6 12h3l-5 9h16l-5-9h3Z`}/>})}</g>
  {corridors.map(c=><g key={c.name} className={`corridor corridor-${c.state}`}><path d={c.d} className="corridor-bed"/><path d={c.d} className="corridor-edge"/><path d={c.d} className="corridor-track"/>{c.lights.map(([x,y],i)=><g key={i}><circle cx={x} cy={y} r="5.6" className="lantern-halo" filter={`url(#${uid}light)`}/><rect x={x-2} y={y-3} width="4" height="6" rx="1.5" className="lantern"/></g>)}</g>)}
  <g className="rockfall"><path d="m550 214 11-7 11 8 7 11-10 12-19-3-8-12Z"/><path d="m578 229 8-6 9 4 3 9-10 6Z"/><path d="m557 241 6-4 7 7-5 6Z"/></g>
  <Tower x={149} y={130} name="MEKROV" state="pine" local/>
  <Tower x={417} y={96} name="north-pass" state="pine"/>
  <Tower x={662} y={150} name="granite-edge" state="pine"/>
  <Tower x={818} y={118} name="pine-route" state="amber"/>
  <g className="break-marker" transform="translate(550 224)"><circle r="8"/><path d="m-3-3 6 6m0-6-6 6"/></g>
 </svg>
}
