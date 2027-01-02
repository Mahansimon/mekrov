import {useEffect,useRef,useState} from "react";
import Cavern from "./Cavern";
import "../styles/login-polish.css";
import {Icon,Mark} from "../components/Icon";
import type {Language,Theme} from "../data/model";
type Props={lang:Language;theme:Theme;reduced:boolean;setLang:(v:Language)=>void;setTheme:(v:Theme)=>void;setReduced:(v:boolean)=>void;onEnter:()=>void;authenticate:(pw:string)=>Promise<void>;sample:boolean};
export default function Login({lang,theme,reduced,setLang,setTheme,setReduced,onEnter,authenticate,sample}:Props){
 const [password,setPassword]=useState(""),[visible,setVisible]=useState(false),[spark,setSpark]=useState(-10000),[error,setError]=useState(-10000),[bad,setBad]=useState(false),[entered,setEntered]=useState(false);
 const timer=useRef<number>(0),lastSpark=useRef(0);const [pending,setPending]=useState(false),[failure,setFailure]=useState("");
 const [typing,setTyping]=useState(false),[live3d,setLive3d]=useState(false),gpuFailed=useRef(false);
 useEffect(()=>{
  if(reduced||gpuFailed.current){setLive3d(false);return;}
  const q=matchMedia("(min-width: 900px) and (hover: hover) and (pointer: fine)");
  // The original raymarch is never started on touch devices. On a suitable
  // desktop, defer startup until the first paint and form interaction settle.
  const allowed=()=>q.matches&&(navigator.hardwareConcurrency||0)>=6&&((navigator as Navigator & {deviceMemory?:number}).deviceMemory??4)>=4;
  let timer=0,stopped=false;
  const start=()=>{if(!stopped&&!gpuFailed.current&&allowed()&&!document.hidden&&document.activeElement?.id!=="demo-password")setLive3d(true)};
  const sync=()=>{window.clearTimeout(timer);if(!allowed()||document.hidden){setLive3d(false);return}timer=window.setTimeout(start,1300)};
  // Retry when a form that was being typed into loses focus, not on keystrokes.
  const blur=(e:FocusEvent)=>{if((e.target as HTMLElement|null)?.id==="demo-password")sync()};
  sync();q.addEventListener("change",sync);document.addEventListener("visibilitychange",sync);document.addEventListener("focusout",blur);
  return()=>{stopped=true;clearTimeout(timer);q.removeEventListener("change",sync);document.removeEventListener("visibilitychange",sync);document.removeEventListener("focusout",blur)};
 },[reduced]);
 const fa=lang==="fa",l=(en:string,ir:string)=>fa?ir:en;
 useEffect(()=>()=>clearTimeout(timer.current),[]);
 async function submit(e:React.FormEvent){e.preventDefault();if(entered||pending)return;setPending(true);try{await authenticate(password);setBad(false);setEntered(true);setPassword("");timer.current=window.setTimeout(onEnter,reduced?50:520)}catch(e){setBad(true);setFailure(String(e));setError(performance.now())}finally{setPending(false)}}

 return <div className={`mountain-login ${entered?"entering":""}`}>
  <Cavern theme={theme} reduced={reduced} spark={spark} error={error} entered={entered} typing={typing} live3d={live3d} onUnavailable={()=>{gpuFailed.current=true;setLive3d(false)}}/>
  <div className="login-top"><div className="login-brand"><Mark/><span><b>MEKROV</b><small>{l("MOUNTAIN REALM","قلمرو کوهستان")}</small></span></div><div className="login-switches"><button onClick={()=>setLang(fa?"en":"fa")}>{fa?"EN":"فارسی"}</button><button aria-label={l("Switch theme","تغییر پوسته")} onClick={()=>setTheme(theme==="night"?"dawn":"night")}><Icon name={theme==="night"?"sun":"moon"}/></button><button aria-label={l("Reduced motion","کاهش حرکت")} aria-pressed={reduced} onClick={()=>setReduced(!reduced)}><Icon name="bolt"/></button></div></div>
  <div className="login-position">
    <main className="login-form-card">
     <span className="login-kicker"><span className="login-beacon"/>{l("PRIVATE GATEWAY","دروازهٔ خصوصی")}</span>
     <h1>{l("Enter Mekrov","ورود به مکروو")}</h1>
     <p className="login-copy">{l("The mountain holds the way. Take control of this node.","شبکه و گذرگاه‌های این سرور را مدیریت کنید.")}</p>
     <form onSubmit={submit}>
      <label htmlFor="demo-password">{l("Administrator password","رمز مدیر")}</label>
      <div className="login-input"><input id="demo-password" aria-invalid={bad} aria-describedby={bad?"login-error":undefined} type={visible?"text":"password"} autoComplete="current-password" autoCapitalize="none" autoCorrect="off" spellCheck={false} required value={password} onFocus={()=>setTyping(true)} onBlur={()=>setTyping(false)} onChange={e=>{setPassword(e.target.value);const now=performance.now();if(!reduced&&now-lastSpark.current>170){lastSpark.current=now;setSpark(now)}setBad(false)}} placeholder={l("Your password","رمز")} /><button type="button" aria-label={visible?l("Hide password","پنهان کردن رمز"):l("Show password","نمایش رمز")} onClick={()=>setVisible(v=>!v)}><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" aria-hidden="true"><path d="M2 12s4-7 10-7 10 7 10 7-4 7-10 7S2 12 2 12Z"/><circle cx="12" cy="12" r="3"/>{visible&&<path d="m3 3 18 18"/>}</svg></button></div>
      <p className="login-error" id="login-error" role="alert">{bad?failure:String.fromCharCode(160)}</p>
      <button type="submit" className="login-submit" disabled={entered||pending}>{(entered||pending)?<><span className="login-spinner"/>{l("Opening passage…","در حال گشودن گذرگاه…")}</>:<>{l("Enter the gateway","ورود")}<Icon name="arrow"/></>}</button>
     </form>
     {sample&&<div className="login-demo"><span>{l("Visual demo · sample data","دموی بصری · دادهٔ نمونه")}</span><b dir="ltr">mekrov-demo-2027</b></div>}
     <div className="login-foot"><Icon name="shield" size={16}/>{sample?l("Sample backend only.","فقط داده نمونه"):l("HTTPS · protected session","HTTPS · نشست امن")}</div>
    </main>
  </div>
  <div className="login-coordinate" dir="ltr"><span>MEKROV / 01</span><span>{l("Private gateway","دروازه خصوصی")}</span></div>
 </div>
}
