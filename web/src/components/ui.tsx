import type {ButtonHTMLAttributes,PropsWithChildren,ReactNode} from "react";
import type {TunnelState} from "../data/model";
import type {T} from "../i18n";
import {Icon,type IconName} from "./Icon";
export function Button({children,icon,variant="secondary",className="",...props}:ButtonHTMLAttributes<HTMLButtonElement>&{icon?:IconName;variant?:"primary"|"secondary"|"ghost"|"danger"}){
 return <button className={`button ${variant} ${className}`} type="button" {...props}>{icon&&<Icon name={icon} size={18}/>}<span>{children}</span></button>
}
export function IconButton({icon,label,...props}:ButtonHTMLAttributes<HTMLButtonElement>&{icon:IconName;label:string}){return <button type="button" className="icon-button" title={label} aria-label={label} {...props}><Icon name={icon}/></button>}
export function Card({children,className=""}:PropsWithChildren<{className?:string}>){return <section className={`card ${className}`}>{children}</section>}
export function CardHead({title,subtitle,action}:{title:string;subtitle?:string;action?:ReactNode}){return <div className="card-head"><div><h2>{title}</h2>{subtitle&&<p>{subtitle}</p>}</div>{action}</div>}
export function Status({value,t}:{value:TunnelState;t:T}){return <span className={`status status-${value}`}><span className="status-dot"/>{t(value)}</span>}
export function Metric({name,value,unit,icon,kind="neutral"}:{name:string;value:string;unit?:string;icon:IconName;kind?:"neutral"|"green"|"amber"}){
 return <div className={`metric metric-${kind}`}><div className="metric-name"><span className="metric-icon"><Icon name={icon} size={17}/></span>{name}</div><div className="metric-number"><b>{value}</b>{unit&&<small>{unit}</small>}</div></div>
}
export function Meter({label,value,extra,icon}:{label:string;value:number|null;extra?:string;icon:IconName}){return <div className="meter"><div><span className="meter-label"><Icon name={icon} size={18}/>{label}</span><b dir="ltr">{value===null?"—":Math.round(value)+"%"}</b></div><div className="meter-track" role="meter" aria-label={label} aria-valuenow={value??undefined} aria-valuemin={0} aria-valuemax={100}><span style={{width:(value??0)+"%"}}/></div>{extra&&<small className="mono" dir="ltr">{extra}</small>}</div>}
export function DemoNotice({t}:{t:T}){return <div className="demo-notice"><Icon name="shield" size={18}/><span>{t("readonly")}</span></div>}
export function Field({label,children}:{label:string;children:ReactNode}){return <label className="field"><span>{label}</span>{children}</label>}
