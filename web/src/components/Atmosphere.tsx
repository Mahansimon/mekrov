import {useEffect,useRef,useId} from "react";
const seed=(n:number)=>{const a=Math.sin(n*127.1+311.7)*43758.5453;return a-Math.floor(a)};
function skyline(base:number,amp:number,offset:number){
 const points=Array.from({length:65},(_,i)=>{const x=i*20;const band=Math.abs(Math.sin(i*.27+offset))*.42+Math.abs(Math.sin(i*.57+offset*2))*.24+seed(i+offset*90)*.22;return `${x.toFixed(0)},${(base-amp*band).toFixed(1)}`});return "M0 "+points[0].split(",")[1]+" L"+points.slice(1).join(" L")+" L1280 400L0 400Z"
}
const far=skyline(280,108,5),mid=skyline(324,150,12),near=skyline(384,132,22);
export function Atmosphere({reduced=false}:{reduced?:boolean}){
 const ref=useRef<HTMLDivElement>(null),id=useId().replace(/:/g,"");
 useEffect(()=>{
  const el=ref.current;if(!el)return;if(reduced){el.style.removeProperty("--sky-x");el.style.removeProperty("--sky-y");return}
  // Pointer events are sampled by the compositor, never by React reconciliation.
  let frame=0,x=0,y=0;
  const move=(e:PointerEvent)=>{if(e.pointerType==="touch"||document.hidden)return;x=(e.clientX/Math.max(1,innerWidth)-.5)*12;y=(e.clientY/Math.max(1,innerHeight)-.5)*5;if(!frame)frame=requestAnimationFrame(()=>{frame=0;el.style.setProperty("--sky-x",x+"px");el.style.setProperty("--sky-y",y+"px")})};
  window.addEventListener("pointermove",move,{passive:true});return()=>{window.removeEventListener("pointermove",move);cancelAnimationFrame(frame)}
 },[reduced]);
 return <div ref={ref} className="ambient-world" aria-hidden="true">
 <div className="ambient-stars"><svg viewBox="0 0 1280 680" preserveAspectRatio="xMidYMid slice">
 {Array.from({length:132},(_,i)=><circle className={i%13===0?"star-bright":""} key={i} cx={seed(i*3+1)*1280} cy={seed(i*4+8)*550} r={.35+seed(i*6+5)*.8} opacity={.16+seed(i*4+55)*.5}/>)}
 </svg></div>
 <div className="ambient-haze"/><div className="ambient-horizon">
 <svg viewBox="0 0 1280 400" preserveAspectRatio="xMidYMax slice"><defs>
 <linearGradient id={id+"far"} x2="0" y2="1"><stop stopColor="var(--far-peak)"/><stop offset="1" stopColor="var(--sky-far)"/></linearGradient>
 <linearGradient id={id+"mid"} x2="0" y2="1"><stop stopColor="var(--mid-peak)"/><stop offset="1" stopColor="var(--realm-deep)"/></linearGradient>
 <linearGradient id={id+"near"} x2="0" y2="1"><stop stopColor="var(--near-peak)"/><stop offset=".95" stopColor="var(--realm-deep)"/></linearGradient>
 </defs><path d={far} fill={`url(#${id}far)`} className="ridge-far"/><path d={mid} fill={`url(#${id}mid)`} className="ridge-mid"/><path d={near} fill={`url(#${id}near)`} className="ridge-near"/><path className="ridge-line" d="M0 372Q186 330 340 353T690 349 1030 329 1280 361"/>
 {Array.from({length:18},(_,i)=><g key={i} transform={`translate(${i*74+22} ${354+seed(i+16)*26})`}><path className="horizon-stone" d="M-19 8-7-8 9-6 19 8Z"/><path className="horizon-stone-face" d="M-7-8 3-11 9-6 19 8 3 2Z"/></g>)}</svg>
 <div className="ambient-fog f1"/><div className="ambient-fog f2"/>
 </div></div>
}
export function SidebarRealm({active,total}:{active:number;total:number}){
 return <svg className="sidebar-realm" viewBox="0 0 210 86" role="img" aria-label="Mekrov mountain passage illustration">
 <path className="mini-far" d="M0 53 24 28 54 42 79 12 105 53 139 23 160 45 189 16 210 45V86H0Z"/>
 <path className="mini-earth" d="M0 60 39 36 83 63 127 48 170 34 210 61V86H0Z"/>
 <path className="mini-route-bed" d="M39 37V67Q39 74 46 74H163Q170 74 170 67V35"/>
 <path className="mini-route-live" d="M39 37V67Q39 74 46 74H163Q170 74 170 67V35" strokeDasharray={active?undefined:"5 5"} opacity={active?1:.35}/>
 {[39,170].map((x,i)=><g key={x} transform={`translate(${x} ${i?35:37})`}><path className="mini-tower-shadow" d="M6-20 12-24 13-4 6 0Z"/><path className="mini-tower-face" d="M-7 0-6-21H6L7 0Z"/><path className="mini-tower-top" d="M-8-21V-27H-4V-24H0V-27H4V-24H8V-21Z"/><path className="mini-fire-halo" d="M-17 1 0-29 17 1Z"/><path className="mini-flame" d="M-2-26Q-7-32 0-39Q0-34 4-33Q7-29 3-26Z"/></g>)}
 {active>0&&Array.from({length:Math.min(7,Math.max(2,Math.round(total/35)))},(_,i)=><circle key={i} className="mini-flow" cx="39" cy="37" r="2.3" style={{animationDelay:`-${i*.65}s`}}/>)}
 </svg>
}
/** A small pointer-responsive light, not a cursor replacement. */
export function InteractionLight({reduced}:{reduced:boolean}){
 const ref=useRef<HTMLDivElement>(null);
 useEffect(()=>{
  const el=ref.current;if(!el||reduced||!matchMedia("(pointer:fine)").matches)return;
  let raf=0,x=0,y=0,active=false;
  const hide=()=>{active=false;el.style.opacity="0"};
  const move=(e:PointerEvent)=>{
   if(document.hidden||e.pointerType==="touch"){hide();return}
   x=e.clientX;y=e.clientY;active=e.target instanceof Element&&!!e.target.closest("button:not(:disabled), .realm-map, input, select, .tunnel-name");
   if(!raf)raf=requestAnimationFrame(()=>{raf=0;el.style.transform=`translate3d(${x-50}px,${y-50}px,0)`;el.style.opacity=active?".27":".04"})
  };
  document.addEventListener("pointermove",move,{passive:true});document.addEventListener("pointerleave",hide);document.addEventListener("visibilitychange",hide);
  return()=>{cancelAnimationFrame(raf);document.removeEventListener("pointermove",move);document.removeEventListener("pointerleave",hide);document.removeEventListener("visibilitychange",hide);hide()}
 },[reduced]);
 return <div ref={ref} className="interaction-light" aria-hidden="true"/>
}
