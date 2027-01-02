import {useEffect,useLayoutEffect,useRef,useState,type ReactNode} from "react";
import {type Snapshot,type Language,type Theme,type Route,type Tunnel} from "./data/model";
import {translate,pageSubtitle,type T} from "./i18n";
import {Icon,Mark,type IconName} from "./components/Icon";
import {Button,IconButton} from "./components/ui";
import {Atmosphere,SidebarRealm,InteractionLight} from "./components/Atmosphere";
import {Overview} from "./pages/Overview";
import {TunnelsPage} from "./pages/Tunnels";
import {HostPage,NetworkPage} from "./pages/NodePages";
import {api,snapshot,identity} from "./data/api";
import {LiveTools,LiveDetail,LiveWizard,ParityMount} from "./pages/LivePages";
import Login from "./scene/Login";
import {RealmLoader} from "./scene/RealmLoader";
const sections:{label:"observe"|"operate"|"system";items:[Route,IconName][]}[]=[
 {label:"observe",items:[["overview","overview"],["host","server"],["tunnels","tunnels"],["networks","globe"],["logs","logs"]]},
 {label:"operate",items:[["test","test"],["port","port"]]},
 {label:"system",items:[["backup","backup"],["updates","updates"],["settings","settings"]]}
];
const icons=Object.fromEntries(sections.flatMap(x=>x.items)) as Record<Route,IconName>;
function Modal({title,children,onClose,sheet=false}:{title:string;children:ReactNode;onClose:()=>void;sheet?:boolean}){
 const ref=useRef<HTMLDialogElement>(null);
 useEffect(()=>{const el=ref.current;if(el&&!el.open)el.showModal();return ()=>{if(el?.open)el.close()}},[]);
 return <dialog ref={ref} className={`dialog shell-dialog ${sheet?"shell-sheet":""}`} aria-label={title} onCancel={e=>{e.preventDefault();onClose()}} onClick={e=>{if(e.target===ref.current)onClose()}}><div className="dialog-shell"><header className="dialog-header"><div><span className="eyebrow">MEKROV</span><h2>{title}</h2></div><IconButton icon="close" label="Close" onClick={onClose}/></header>{children}</div></dialog>
}
function stored<T extends string>(key:string,allowed:T[],fallback:T):T{try{const x=localStorage.getItem(key) as T;return allowed.includes(x)?x:fallback}catch{return fallback}}
export default function App(){
 const [lang,setLang]=useState<Language>(()=>stored("mekrov.lang",["en","fa"],"en"));
 const [theme,setTheme]=useState<Theme>(()=>stored("mekrov.theme",["night","dawn"],"night"));
 const [reduced,setReduced]=useState(()=>stored("mekrov.motion",["full","reduced"],matchMedia("(prefers-reduced-motion: reduce)").matches?"reduced":"full")==="reduced");
 useEffect(()=>{const visibility=()=>{document.documentElement.dataset.paused=String(document.hidden)};document.addEventListener("visibilitychange",visibility);visibility();return()=>document.removeEventListener("visibilitychange",visibility)},[]);
 const [signedIn,setSignedIn]=useState(false);const [sample,setSample]=useState(false),[serverError,setServerError]=useState("");const [data,setData]=useState<Snapshot>({sample:false,host:"—",version:"—",uptime:"—",cpu:null,ram:null,ramText:"—",tunnels:[]});
 useEffect(()=>{api("info").then(x=>setSample(x.demo===true)).catch(e=>setServerError(String(e)));const expired=()=>setSignedIn(false);window.addEventListener("mekrov-session-expired",expired);return()=>window.removeEventListener("mekrov-session-expired",expired)},[]);
 const [loading,setLoading]=useState(false);const loadTimer=useRef<number>(0);
 useEffect(()=>()=>clearTimeout(loadTimer.current),[]);
 const openRealm=()=>{setSignedIn(true);if(!reduced&&matchMedia("(min-width: 900px) and (hover: hover) and (pointer: fine)").matches){setLoading(true);loadTimer.current=window.setTimeout(()=>setLoading(false),420)}};

 const [route,setRoute]=useState<Route>("overview"),[detail,setDetail]=useState<Tunnel|null>(null),[wizard,setWizard]=useState(false),[palette,setPalette]=useState(false),[query,setQuery]=useState(""),[mobileMore,setMobileMore]=useState(false);
 const [items,setItems]=useState<Tunnel[]>([]);
 const refresh=async()=>{try{const d=snapshot(await api("state"));setData(d);setItems(d.tunnels);setDetail(prev=>prev?d.tunnels.find(x=>x.id===prev.id&&x.family===prev.family)||null:null);setServerError("")}catch(e){setServerError(String(e));}};
 useEffect(()=>{if(!signedIn)return;void refresh();const id=setInterval(()=>{if(!document.hidden)void refresh()},3000);return()=>clearInterval(id)},[signedIn]);
 const [sampleTick,setSampleTick]=useState(0);
 useEffect(()=>{if(!sample||!signedIn||reduced||route!=="overview")return;const id=window.setInterval(()=>{if(!document.hidden)setSampleTick(n=>n+1)},3100);return()=>clearInterval(id)},[sample,signedIn,reduced,route]);
 const visualItems=items.map((x,i)=>{if(!sample||reduced||route!=="overview"||x.state!=="connected"||x.down===null)return x;const f=1+.035*Math.sin(sampleTick*.74+i*2);return {...x,down:Math.round(x.down*f*10)/10,up:x.up===null?null:Math.round(x.up*(2-f)*10)/10,sessions:x.sessions===null?null:Math.max(0,Math.round(x.sessions*(1+.013*Math.sin(sampleTick*.55+i))))}});

 const [initialFamily,setInitialFamily]=useState<"native"|"tun">("native");
 const original=translate(lang);const t: T=(k)=>k==="sample"&&!sample?(lang==="fa"?"داده سرور محلی":"LOCAL SERVER"):k==="sampleFoot"&&!sample?(lang==="fa"?"اطلاعات اندازه‌گیری‌شدهٔ محلی":"Local observed data"):k==="readonly"&&!sample?(lang==="fa"?"مدیریت سرور محلی":"Local management"):original(k);
 const open=(x:Tunnel)=>{setDetail(x);setRoute("tunnels")};
 const change=async(x:Tunnel)=>{if(!confirm(lang==="fa"?"تغییر وضعیت همین تانل؟":"Change only this tunnel?"))return;try{await api("action",{...identity(x),action:x.state==="stopped"?"stop":"start"});await refresh()}catch(e){setServerError(String(e))}};
 const create=()=>{setInitialFamily("native");setWizard(true)};
 const createNetwork=()=>{setInitialFamily("tun");setWizard(true)};

 useEffect(()=>{document.documentElement.lang=lang;document.documentElement.dir=lang==="fa"?"rtl":"ltr";document.documentElement.dataset.theme=theme;document.documentElement.dataset.motion=reduced?"reduced":"full";try{localStorage.setItem("mekrov.lang",lang);localStorage.setItem("mekrov.theme",theme);localStorage.setItem("mekrov.motion",reduced?"reduced":"full")}catch{}},[lang,theme,reduced]);
 const go=(r:Route)=>{if(r===route&&!detail)window.scrollTo({top:0,left:0,behavior:"instant"});setRoute(r);setWizard(false);setPalette(false);setMobileMore(false);setDetail(null)};
 useEffect(()=>{function key(e:KeyboardEvent){if(!signedIn)return;if((e.ctrlKey||e.metaKey)&&e.key.toLowerCase()==="k"){e.preventDefault();setDetail(null);setWizard(false);setMobileMore(false);setQuery("");setPalette(v=>!v)}if(e.key==="Escape"){if(wizard){setWizard(false);return}setPalette(false);setDetail(null);setMobileMore(false)}}window.addEventListener("keydown",key);return ()=>window.removeEventListener("keydown",key)},[signedIn,wizard]);
 const pageKey=route+":"+(detail?.id??"");
 useLayoutEffect(()=>{if(signedIn)window.scrollTo({top:0,left:0,behavior:"instant"})},[pageKey,signedIn]);
 if(!signedIn)return <Login lang={lang} theme={theme} reduced={reduced} setLang={setLang} setTheme={setTheme} setReduced={setReduced} onEnter={openRealm} sample={sample} authenticate={async(pw)=>{await api("login",{password:pw})}}/>;
 const nav=(r:Route,ico:IconName)=> <button key={r} className={`nav-link ${route===r?"selected":""}`} aria-current={route===r?"page":undefined} onClick={()=>go(r)}><Icon name={ico} size={20}/><span>{t(r==="host"?"hostPage":r)}</span>{route===r&&<i/>}</button>;
 return <div className="app-shell" data-route={route}>
  <Atmosphere reduced={reduced} route={route}/><InteractionLight reduced={reduced}/><a inert={wizard||undefined} className="skip" href="#main-content">{lang==="fa"?"رفتن به محتوا":"Skip to content"}</a>
  <aside className="sidebar" inert={wizard||undefined}>
   <button className="brand" onClick={()=>go("overview")}><Mark/><div><strong>MEKROV</strong><small>{t("realm")}</small></div></button>
   <div className="nav-main">{sections.map(s=><div className="nav-section" key={s.label}><div className="nav-heading">{t(s.label)}</div>{s.items.map(([r,i])=>nav(r,i))}</div>)}</div>
   <div className="sidebar-footer"><div className="node-card"><div className="node-title"><span className="node-dot"/>{t("node")}</div><b className="mono" dir="ltr">{data.host}</b><span>{t("sampleFoot")}</span><SidebarRealm active={items.filter(x=>x.state==="connected").length} total={visualItems.reduce((a,x)=>a+(x.down??0)+(x.up??0),0)}/><div className="sidebar-rate"><span>{lang==="fa"?"ترافیک مشاهده‌شده":"Observed throughput"}</span><b dir="ltr">{visualItems.some(x=>x.down!==null||x.up!==null)?visualItems.reduce((a,x)=>a+(x.down??0)+(x.up??0),0).toFixed(1):"—"} Mb/s</b></div></div><button className="nav-link" onClick={async()=>{try{await api("logout",{});}finally{setSignedIn(false);setItems([])}}}><Icon name="arrow"/><span>{t("signout")}</span></button><div className="version-line"><Icon name="shield" size={14}/><span dir="ltr">v{data.version}</span><span className="stage-mini">HTTPS</span></div></div>
  </aside>
  <main className="main" id="main-content" aria-labelledby="realm-page-title" inert={wizard||undefined}>
   <header className="topbar"><div className="realm-top-title"><h1 id="realm-page-title" tabIndex={-1}>{route==="overview"?(lang==="fa"?"نقشه":"Mountain network"):t(route==="host"?"hostPage":route)}</h1><p>{route==="overview"?(lang==="fa"?`گرهٔ محلی · ${items.length} تانل`:`Local node · ${items.length} tunnels`):t(pageSubtitle[route])}</p></div><div className="top-actions"><span className="sample-badge top-sample"><i className="sample-indicator"/><span className="demo-long">{t("sample")}</span><span className="demo-short">{sample?(lang==="fa"?"دمو":"DEMO"):(lang==="fa"?"محلی":"LOCAL")}</span></span><button className="command-button" onClick={()=>{setPalette(true);setQuery("")}} aria-label={t("commands")}><Icon name="search" size={19}/><span>{t("search")}</span><kbd dir="ltr">Ctrl K</kbd></button><IconButton icon={theme==="night"?"sun":"moon"} label={theme==="night"?t("dawn"):t("night")} onClick={()=>setTheme(theme==="night"?"dawn":"night")}/><button className="language-button" onClick={()=>setLang(lang==="en"?"fa":"en")} aria-label={t("language")}>{lang==="en"?"فارسی":"EN"}</button></div></header>
   <div className="content">
    
    {serverError&&<div role="alert" className="realm-alert">{serverError}</div>}
    {!data.live&&!sample&&<div className="workflow-note">{lang==="fa"?"آخرین وضعیت دریافت نشده یا قدیمی است":"Snapshot unavailable or stale"}</div>}
    <div className="page-body" key={pageKey} data-route={route}>{route==="overview"?<Overview data={{...data,tunnels:visualItems}} t={t} lang={lang} theme={theme} reduced={reduced} open={open} all={()=>go("tunnels")} create={create}/>:route==="tunnels"?(detail?<LiveDetail item={detail} host={data.host} lang={lang} t={t} close={()=>setDetail(null)} refresh={refresh}/>:<TunnelsPage data={items} t={t} open={open} create={create} change={change} lang={lang} sample={sample}/>):route==="host"?<><HostPage items={items} t={t} lang={lang} open={open} data={data}/><ParityMount page="host" items={items} lang={lang}/></>:route==="networks"?<NetworkPage items={items} t={t} lang={lang} open={open} create={createNetwork} change={change} data={data}/>:route==="settings"?<><div className="card tool-card"><h2>{t("appearance")}</h2><div className="workspace-actions"><Button onClick={()=>setTheme(theme==="night"?"dawn":"night")}>{t(theme==="night"?"dawn":"night")}</Button><Button onClick={()=>setLang(lang==="fa"?"en":"fa")}>{t("language")}</Button><Button aria-pressed={reduced} onClick={()=>setReduced(!reduced)}>{t("motion")}</Button></div></div><LiveTools items={items} route={route} lang={lang} t={t}/></>:<LiveTools items={items} route={route} lang={lang} t={t}/>}</div>

    <footer className="footer"><span>MEKROV · {t("realm")}</span><span>{t("sampleFoot")}</span><span dir="ltr">HTTPS</span></footer>
   </div>
  </main>
  <nav inert={wizard||undefined} className="bottom-nav" aria-label={t("operate")}>{([["overview","overview"],["tunnels","tunnels"],["test","test"]] as [Route,IconName][]).map(([r,i])=>nav(r,i))}<button className={`nav-link ${["host","networks","port","logs","backup","updates"].includes(route)?"selected":""}`} onClick={()=>setMobileMore(true)}><Icon name="more"/><span>{t("tools")}</span></button>{nav("settings","settings")}</nav>
  {wizard&&<LiveWizard lang={lang} t={t} host={data.host} initial={initialFamily} close={()=>setWizard(false)} refresh={refresh} ids={items.map(x=>x.id)}/>}
  {palette&&<Modal title={t("commands")} onClose={()=>setPalette(false)}><div className="command-list"><label className="search-field"><Icon name="search"/><input autoFocus placeholder={t("searchHint")} value={query} onChange={e=>setQuery(e.target.value)}/></label>{sections.flatMap(s=>s.items).filter(([r])=>t(r==="host"?"hostPage":r).toLowerCase().includes(query.toLowerCase())||r.includes(query.toLowerCase())).map(([r,i])=><button key={r} className="command-row" onClick={()=>go(r)}><Icon name={i}/>{t(r==="host"?"hostPage":r)}<Icon name="arrow" size={17}/></button>)}{items.filter(x=>x.id.toLowerCase().includes(query.toLowerCase())).map(x=><button key={x.id} className="command-row" onClick={()=>{setPalette(false);open(x)}}><Icon name="tunnels"/><span dir="ltr">{x.id}</span><Icon name="arrow" size={17}/></button>)}</div></Modal>}
  {loading&&<RealmLoader label={lang==="fa"?"گشودن گذرگاه…":"Opening the passage…"}/>}
  {mobileMore&&<Modal title={t("tools")} onClose={()=>setMobileMore(false)} sheet><div className="command-list">{(["host","networks","port","logs","backup","updates"] as Route[]).map(r=><button key={r} className="command-row" onClick={()=>go(r)}><Icon name={icons[r]}/>{t(r==="host"?"hostPage":r)}<Icon name="arrow" size={17}/></button>)}</div></Modal>}
 </div>
}
