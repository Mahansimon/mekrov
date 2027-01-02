import {Mark} from "../components/Icon";
export function RealmLoader({label}:{label:string}){return <div className="realm-loader" role="status" aria-label={label}><div className="loader-inner"><Mark/><strong>MEKROV</strong><svg viewBox="0 0 360 160" aria-hidden="true">
 <path className="loader-mountain-back" d="M0 94 68 18 123 82 176 8 234 75 277 22 360 92V160H0Z"/><path className="loader-mountain-front" d="M0 112 57 53 89 91 169 39 212 99 274 64 360 109V160H0Z"/>
 <path className="loader-carve-bed" d="M55 100V129H301V103"/>
 <path className="loader-carve" d="M55 100V129H301V103"/>
 {[55,178,301].map((x,i)=><g key={x} className={`loader-watch loader-watch-${i}`} transform={`translate(${x} ${i===1?61:97})`}><path d="M-11 0-8-27H8L11 0Z" className="loader-tower"/><path d="M-11-27V-34H-6V-30H-2V-34H3V-30H7V-34H11V-27Z" className="loader-tower-top"/><path d="M-4-34Q-10-44-2-49Q0-45 3-53Q10-43 5-34Z" className="loader-flame"/></g>)}
 <g className="loader-lantern"><circle cx="55" cy="129" r="4"/><circle cx="75" cy="129" r="3"/><circle cx="95" cy="129" r="3"/></g>
 </svg><small>{label}</small></div></div>}
