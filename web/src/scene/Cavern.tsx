import {useEffect,useRef,useState} from "react";
import fragment from "./cavern.frag?raw";
import type {Theme} from "../data/model";
const vertex=`#version 300 es
in vec2 aPos;
void main(){gl_Position=vec4(aPos,0.,1.);}`;
type Props={theme:Theme;reduced:boolean;spark:number;error:number;entered:boolean;typing:boolean;live3d:boolean;onUnavailable:()=>void};
function color(css:CSSStyleDeclaration,name:string){const s=css.getPropertyValue(name).trim();const match=/^#([a-f0-9]{6})$/i.exec(s);if(!match)return [0.2,0.2,0.2];const n=parseInt(match[1],16);return [((n>>16)&255)/255,((n>>8)&255)/255,(n&255)/255]}
function Raymarch(props:Props & {onReady:(ready:boolean)=>void}){
 const canvas=useRef<HTMLCanvasElement>(null),values=useRef(props),[ready,setReady]=useState(false);values.current=props;
 useEffect(()=>{
  const el=canvas.current!;if(!el)return;
  setReady(false);values.current.onReady(false);
  if(props.reduced)return;
  let gl:WebGL2RenderingContext|null;
  try{gl=el.getContext("webgl2",{alpha:false,antialias:false,powerPreference:"low-power",preserveDrawingBuffer:false,failIfMajorPerformanceCaveat:true})}catch{values.current.onUnavailable();return}
  if(!gl){values.current.onUnavailable();return}
  // Do not let a software GL driver block the input and compositor.
  const info=gl.getExtension("WEBGL_debug_renderer_info");
  const renderer=info?String(gl.getParameter(info.UNMASKED_RENDERER_WEBGL)):"";
  if(/swiftshader|llvmpipe|softpipe|software rasterizer/i.test(renderer)){gl.getExtension("WEBGL_lose_context")?.loseContext();values.current.onUnavailable();return}
  const compile=(type:number,source:string)=>{const s=gl.createShader(type)!;gl.shaderSource(s,source);gl.compileShader(s);if(!gl.getShaderParameter(s,gl.COMPILE_STATUS)){const error=gl.getShaderInfoLog(s);gl.deleteShader(s);throw Error(error??"shader compile")}return s};
  let program:WebGLProgram;
  try{const a=compile(gl.VERTEX_SHADER,vertex),b=compile(gl.FRAGMENT_SHADER,fragment);program=gl.createProgram()!;gl.attachShader(program,a);gl.attachShader(program,b);gl.linkProgram(program);gl.deleteShader(a);gl.deleteShader(b);if(!gl.getProgramParameter(program,gl.LINK_STATUS))throw Error(gl.getProgramInfoLog(program)??"shader link")}catch(e){console.warn("Mekrov cavern unavailable",e);gl.getExtension("WEBGL_lose_context")?.loseContext();values.current.onUnavailable();return}
  gl.useProgram(program);
  const buffer=gl.createBuffer();gl.bindBuffer(gl.ARRAY_BUFFER,buffer);gl.bufferData(gl.ARRAY_BUFFER,new Float32Array([-1,-1,3,-1,-1,3]),gl.STATIC_DRAW);
  const va=gl.createVertexArray();gl.bindVertexArray(va);gl.bindBuffer(gl.ARRAY_BUFFER,buffer);const loc=gl.getAttribLocation(program,"aPos");gl.enableVertexAttribArray(loc);gl.vertexAttribPointer(loc,2,gl.FLOAT,false,0,0);
  const uniform=(name:string)=>gl.getUniformLocation(program,name);
  const names=["uRes","uPointer","uTime","uEnter","uSpark","uError","uDay","uRTL","uRock","uStone","uFlame","uSky","uShadow","uPine","uWarn"];
  const u=Object.fromEntries(names.map(n=>[n,uniform(n)]));
  let pointer=[0,0],smooth=[0,0],raf=0,start=performance.now(),enterAt=0,last=0,frameCount=0,slow=0,scale=.62,lastTheme="",lost=false,paused=false;
  const move=(e:PointerEvent)=>{if(e.pointerType!=="touch"){pointer=[2*e.clientX/innerWidth-1,1-2*e.clientY/innerHeight]}};
  window.addEventListener("pointermove",move,{passive:true});
  const contextLost=(e:Event)=>{e.preventDefault();lost=true;values.current.onReady(false);setReady(false);values.current.onUnavailable()};el.addEventListener("webglcontextlost",contextLost);
  function frame(now:number){
   if(lost||paused)return;raf=requestAnimationFrame(frame);
   const p=values.current;
   if(document.hidden)return;
   if(p.reduced){if(frameCount)return;}
   if(p.typing){last=0;return;}
   if(last&&now-last<32)return;
   const dt=last?Math.min(150,now-last):33.3;
   if(last&&dt>60)slow++;else slow=Math.max(0,slow-1);
   if(slow>=4&&scale>.36){scale=Math.max(.36,scale-.10);slow=0}
   if(slow>=6&&scale<=.36){lost=true;values.current.onReady(false);setReady(false);values.current.onUnavailable();return}
   last=now;
   const dpr=Math.min(devicePixelRatio,1.25,Math.sqrt(720000/Math.max(1,el.clientWidth*el.clientHeight)));const w=Math.max(320,Math.round(el.clientWidth*dpr*scale)),h=Math.max(200,Math.round(el.clientHeight*dpr*scale));
   if(el.width!==w||el.height!==h){el.width=w;el.height=h;gl!.viewport(0,0,w,h)}
   if(p.theme!==lastTheme){
    const css=getComputedStyle(document.documentElement);
    const pairs=[["uRock","--cave-rock"],["uStone","--cave-stone"],["uFlame","--cave-fire"],["uSky","--cave-sky"],["uShadow","--cave-shadow"],["uPine","--pine"],["uWarn","--red"]];
    for(const [key,token] of pairs){const c=color(css,token);gl!.uniform3f(u[key],c[0],c[1],c[2])}lastTheme=p.theme;
   }
   if(p.entered&&!enterAt)enterAt=now;
   const ease=1-Math.exp(-dt/145);smooth[0]+=(pointer[0]-smooth[0])*ease;smooth[1]+=(pointer[1]-smooth[1])*ease;
   const since=now-p.spark;const err=Math.max(0,1-(now-p.error)/1000);
   gl!.uniform2f(u.uRes,w,h);gl!.uniform2f(u.uPointer,p.reduced?0:smooth[0],p.reduced?0:smooth[1]);gl!.uniform1f(u.uTime,p.reduced?0:(now-start)/1000);gl!.uniform1f(u.uEnter,p.reduced?0:enterAt?Math.min(1,(now-enterAt)/1000):0);gl!.uniform1f(u.uSpark,p.reduced?0:since>=0&&since<800?since/800:0);gl!.uniform1f(u.uError,p.reduced?0:err);gl!.uniform1f(u.uDay,p.theme==="dawn"?1:0);gl!.uniform1f(u.uRTL,document.documentElement.dir==="rtl"?1:0);
   gl!.drawArrays(gl!.TRIANGLES,0,3);
   if(frameCount++===0){setReady(true);p.onReady(true)}
  }
  const visibility=()=>{paused=document.hidden;cancelAnimationFrame(raf);last=0;if(!paused&&!lost)raf=requestAnimationFrame(frame)};
  document.addEventListener("visibilitychange",visibility);visibility();
  return ()=>{cancelAnimationFrame(raf);document.removeEventListener("visibilitychange",visibility);window.removeEventListener("pointermove",move);el.removeEventListener("webglcontextlost",contextLost);gl.deleteBuffer(buffer);gl.deleteVertexArray(va);gl.deleteProgram(program);gl.getExtension("WEBGL_lose_context")?.loseContext()}
 },[props.reduced]);
 return <canvas ref={canvas} className={ready&&!props.typing?"cavern-canvas visible":"cavern-canvas"}/>;
}

// A three-layer, compositor-driven camera and local light/particle layers run
// by default on phones and as the fallback for the original WebGL raymarch.
// This is an animated scene, not a still-image substitution: perspective drift,
// foreground parallax, four independent flames and traveling dust never need a
// JS frame loop. Desktop ray marching is tried only after the form is usable.
export default function Cavern(props:Props){
 const layer=useRef<HTMLDivElement>(null),[glReady,setGLReady]=useState(false);
 useEffect(()=>{
  const el=layer.current;if(!el||props.reduced||props.entered)return;
  let raf=0,x=0,y=0;
  const apply=()=>{raf=0;el.style.setProperty("--look-x",`${x}px`);el.style.setProperty("--look-y",`${y}px`)};
  const move=(e:PointerEvent)=>{
   if(document.hidden)return;
   if(e.pointerType==="touch"&&(!(e.buttons&1)||(e.target instanceof Element&&e.target.closest("form,button,.login-top"))))return;
   x=(e.clientX/Math.max(1,innerWidth)-.5)*22;y=(e.clientY/Math.max(1,innerHeight)-.5)*13;if(!raf)raf=requestAnimationFrame(apply);
  };
  const reset=()=>{x=0;y=0;if(!raf)raf=requestAnimationFrame(apply)};
  window.addEventListener("pointermove",move,{passive:true});window.addEventListener("pointerup",reset,{passive:true});document.documentElement.addEventListener("pointerleave",reset);
  return()=>{cancelAnimationFrame(raf);el.style.removeProperty("--look-x");el.style.removeProperty("--look-y");window.removeEventListener("pointermove",move);window.removeEventListener("pointerup",reset);document.documentElement.removeEventListener("pointerleave",reset)};
 },[props.reduced,props.entered]);
 const realtime=props.live3d&&!props.reduced,showGL=realtime&&glReady&&!props.typing;
 useEffect(()=>{if(!realtime)setGLReady(false)},[realtime]);
 return <div ref={layer} className="cavern-layer premium-cavern" aria-hidden="true" data-renderer={showGL?"webgl2":"composite"} data-entered={props.entered} data-reduced={props.reduced}>
  <div className="cave-stage"><div className="cave-travel"><div className="cave-look"><div className="cave-wander">
   <div className="cave-image cave-base"/>
   <div className="cave-image cave-near-rock"/>
   <div className="cave-lights">{[0,1,2,3].map(i=><div key={i} className={`cave-torch cave-torch-${i}`}><i className="cave-light-bloom"/><i className="cave-flame"/><i className="cave-flame-tip"/></div>)}</div>
   <div className="cave-dust">{Array.from({length:10},(_,i)=><i key={i}/>)}</div>
   {props.spark>0&&!props.reduced&&<div key={props.spark} className="cave-keystroke">{[0,1,2,3,4].map(i=><i key={i}/>)}</div>}
  </div></div></div></div>
  {realtime&&<Raymarch {...props} onReady={setGLReady}/>}
  <div key={props.error} className={props.error>0?"cave-error-flash":"cave-error-flash idle"}/>
  <div className="cavern-vignette"/>
 </div>;
}
