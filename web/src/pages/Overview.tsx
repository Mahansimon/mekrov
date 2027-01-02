import type {Snapshot,Tunnel,Language} from "../data/model";
import type {T} from "../i18n";
import {format} from "../i18n";
import RealmMap from "../map/RealmMap";
import {Odometer} from "../components/Odometer";
import type {Theme} from "../data/model";
import {Button,Card,CardHead,Metric,Meter,Status} from "../components/ui";
import {Icon} from "../components/Icon";
export function TunnelRows({tunnels,t,open,compact=false}:{tunnels:Tunnel[];t:T;open:(x:Tunnel)=>void;compact?:boolean}){
 return <div className="tunnel-table-wrap"><table className={`tunnel-table ${compact?"compact":""}`}><thead><tr><th>{t("name")}</th><th>{t("state")}</th><th className="hide-tiny">{t("peer")}</th><th>{t("rate")}</th><th><span className="visually-hidden">{t("open")}</span></th></tr></thead><tbody>
 {tunnels.map(item=><tr key={item.id}><td><button className="tunnel-name" onClick={()=>open(item)}><span className="table-icon"><Icon name={item.family==="xdi"?"bolt":item.family==="tun"?"mountain":"tunnels"} size={19}/></span><span><b dir="ltr">{item.id}</b><small dir="ltr">{item.label}</small></span></button></td><td><Status value={item.state} t={t}/></td><td className="mono hide-tiny" dir="ltr">{item.host}<span className="muted">:{item.port}</span></td><td className="mono" dir="ltr">{item.down===null?"—":`${item.down.toFixed(1)} Mb/s`}</td><td><button className="row-open" aria-label={t("open")+" "+item.id} onClick={()=>open(item)}><Icon name="chevron" size={18}/></button></td></tr>)}
 </tbody></table>{!tunnels.length&&<p className="empty">{t("empty")}</p>}</div>
}
function Spark({kind="up"}:{kind?:"up"|"down"}){
 const p=kind==="up"?"0 34 15 31 28 34 41 25 55 27 66 16 81 20 94 10 108 14 120 4":"0 34 15 32 28 25 41 28 55 18 67 21 81 11 94 14 108 5 120 9";
 return <svg viewBox="0 0 120 40" className={`spark spark-${kind}`} aria-hidden="true"><path d="M0 39H120" className="spark-baseline"/><polyline points={p}/></svg>
}
export function Overview({data,t,lang,theme,reduced,open,all,create}:{data:Snapshot;t:T;lang:Language;theme:Theme;reduced:boolean;open:(x:Tunnel)=>void;all:()=>void;create:()=>void}){
 const active=data.tunnels.filter(x=>x.state==="connected");const sum=(k:"down"|"up"|"sessions")=>active.some(x=>x[k]!==null)?active.reduce((a,x)=>a+(x[k]??0),0):null;const down=sum("down"),up=sum("up"),sessions=sum("sessions"),known=active.filter(x=>x.rtt!==null),rtt=known.length?known.reduce((a,x)=>a+(x.rtt??0),0)/known.length:null;const broken=data.tunnels.find(x=>x.state==="disconnected");
 return <>
  {broken&&<div className="realm-alert"><span className="realm-alert-icon"><Icon name="alert" size={20}/></span><div><strong>{lang==="fa"?"یک گذرگاه نیاز به بررسی دارد":"One passage needs attention"}</strong><p><span dir="ltr">{broken.id}</span> · {t("disconnected")}</p></div><Button variant="secondary" onClick={()=>open(broken)}>{t("open")}</Button></div>}
  <Card className="realm-hero">
   <div className="realm-hero-head">
    <div className="realm-heading"><span className="realm-kicker">{lang==="fa"?"ارتفاعات مکروو":"THE HIGH COUNTRY"}</span><h2>{lang==="fa"?"گذرگاه‌های قلمرو":"Passages across the realm"}</h2><p>{t("sample")} · <span className="health-inline"><i/><b dir="ltr">{active.length}/{data.tunnels.length}</b> {t("healthy")}</span></p></div>
    <div className="realm-stat"><span>{lang==="fa"?"ترافیک فعلی":"Throughput"}</span><b dir="ltr"><Odometer value={format(down===null||up===null?null:down+up,lang,1)} reduced={reduced}/></b><small>Mb/s</small>{data.sample&&<Spark kind="down"/>}</div>
    <div className="realm-stat"><span>{t("sessions")}</span><b><Odometer value={format(sessions,lang)} reduced={reduced}/></b>{data.sample&&<Spark kind="up"/>}</div>
    <div className="realm-stat realm-ping"><span>{t("latency")}</span><b><Odometer value={format(rtt,lang)} reduced={reduced}/></b><small>ms</small></div>
   </div>
   <RealmMap tunnels={data.tunnels} theme={theme} lang={lang} reduced={reduced} t={t} open={open}/>
   <div className="realm-legend"><div className="map-legend"><span><i className="legend-dot pine"/>{t("connected")}</span><span><i className="legend-dot amber"/>{t("registered")}</span><span><i className="legend-dot red"/>{t("disconnected")}</span><span><i className="legend-dot quiet"/>{t("stopped")}</span></div><div className="legend-rates" dir="ltr"><span><Icon name="down" size={14}/> {down===null?"—":down.toFixed(1)} Mb/s</span><span><Icon name="up" size={14}/> {up===null?"—":up.toFixed(1)} Mb/s</span></div></div>
  </Card>
  <div className="overview-bottom">
   <Card className="inventory-card"><CardHead title={t("inventory")} subtitle={`${format(data.tunnels.length,lang)} ${t("tunnels")}`} action={<Button icon="arrow" variant="ghost" onClick={all}>{t("all")}</Button>}/><TunnelRows tunnels={data.tunnels} t={t} open={open} compact/></Card>
   <Card className="resources-card"><CardHead title={t("resources")} subtitle={data.host} action={<div className="resource-icon"><Icon name="server" size={21}/></div>}/><Meter label={t("cpu")} value={data.cpu} icon="cpu"/><Meter label={t("memory")} value={data.ram} extra={data.ramText} icon="memory"/><div className="host-details"><span><Icon name="clock" size={17}/>{t("uptime")}</span><b className="mono" dir="ltr">{data.uptime}</b></div><div className="host-details"><span><Icon name="shield" size={17}/>{t("version")}</span><b className="mono" dir="ltr">v{data.version}</b></div><Button variant="primary" icon="plus" onClick={create}>{t("create")}</Button></Card>
  </div>
 </>
}
