import{useEffect,useState}from "react";
export function Odometer({value,reduced=false}:{value:string;reduced?:boolean}){
 const [on,setOn]=useState(false);
 const persian="۰۱۲۳۴۵۶۷۸۹",arabic="٠١٢٣٤٥٦٧٨٩";
 useEffect(()=>{const id=requestAnimationFrame(()=>setOn(true));return()=>cancelAnimationFrame(id)},[]);
 return <span className="odometer" aria-label={value} dir="ltr">{Array.from(value).map((ch,i)=>{const a=persian.indexOf(ch),b=arabic.indexOf(ch),digit=/[0-9]/.test(ch)?Number(ch):a>=0?a:b;const glyph=a>=0?persian:b>=0?arabic:"0123456789";return digit>=0?<span className="odo-window" aria-hidden="true" key={i}><span className="odo-stack" style={{transform:`translateY(-${(on||reduced?digit:0)*10}%)`,transitionDelay:`calc(var(--t-stagger) * ${value.length-i-1})`}}>{Array.from(glyph).map(x=><i key={x}>{x}</i>)}</span></span>:<span aria-hidden="true" key={i}>{ch}</span>})}</span>
}
