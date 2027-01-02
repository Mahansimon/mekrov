import {useEffect,useRef,useState} from "react";
import fragment from "./cavern.frag?raw";
import type {Theme} from "../data/model";
const vertex=`#version 300 es
in vec2 aPos;
void main(){gl_Position=vec4(aPos,0.,1.);}`;
type Props={theme:Theme;reduced:boolean;spark:number;error:number;entered:boolean};
function color(css:CSSStyleDeclaration,name:string){const s=css.getPropertyValue(name).trim();const match=/^#([a-f0-9]{6})$/i.exec(s);if(!match)return [0.2,0.2,0.2];const n=parseInt(match[1],16);return [((n>>16)&255)/255,((n>>8)&255)/255,(n&255)/255]}
export default function Cavern(props:Props){
 const canvas=useRef<HTMLCanvasElement>(null),values=useRef(props),[ready,setReady]=useState(false),[fallback,setFallback]=useState(false);values.current=props;
 useEffect(()=>{
  const el=canvas.current!;if(!el)return;
  setReady(false);setFallback(false);
  if(props.reduced)return;
  const gl=el.getContext("webgl2",{alpha:false,antialias:false,powerPreference:"high-performance",preserveDrawingBuffer:false});
  if(!gl){setFallback(true);return}
  // Do not let a software GL driver block the input and compositor.
  const info=gl.getExtension("WEBGL_debug_renderer_info");
  const renderer=info?String(gl.getParameter(info.UNMASKED_RENDERER_WEBGL)):"";
  if(/swiftshader|llvmpipe|softpipe|software rasterizer/i.test(renderer)){setFallback(true);return}
  const compile=(type:number,source:string)=>{const s=gl.createShader(type)!;gl.shaderSource(s,source);gl.compileShader(s);if(!gl.getShaderParameter(s,gl.COMPILE_STATUS)){const error=gl.getShaderInfoLog(s);gl.deleteShader(s);throw Error(error??"shader compile")}return s};
  let program:WebGLProgram;
  try{const a=compile(gl.VERTEX_SHADER,vertex),b=compile(gl.FRAGMENT_SHADER,fragment);program=gl.createProgram()!;gl.attachShader(program,a);gl.attachShader(program,b);gl.linkProgram(program);gl.deleteShader(a);gl.deleteShader(b);if(!gl.getProgramParameter(program,gl.LINK_STATUS))throw Error(gl.getProgramInfoLog(program)??"shader link")}catch(e){console.error("Mekrov cavern unavailable",e);setFallback(true);return}
  gl.useProgram(program);
  const buffer=gl.createBuffer();gl.bindBuffer(gl.ARRAY_BUFFER,buffer);gl.bufferData(gl.ARRAY_BUFFER,new Float32Array([-1,-1,3,-1,-1,3]),gl.STATIC_DRAW);
  const va=gl.createVertexArray();gl.bindVertexArray(va);gl.bindBuffer(gl.ARRAY_BUFFER,buffer);const loc=gl.getAttribLocation(program,"aPos");gl.enableVertexAttribArray(loc);gl.vertexAttribPointer(loc,2,gl.FLOAT,false,0,0);
  const uniform=(name:string)=>gl.getUniformLocation(program,name);
  const names=["uRes","uPointer","uTime","uEnter","uSpark","uError","uDay","uRTL","uRock","uStone","uFlame","uSky","uShadow","uPine","uWarn"];
  const u=Object.fromEntries(names.map(n=>[n,uniform(n)]));
  let pointer=[0,0],smooth=[0,0],raf=0,start=performance.now(),enterAt=0,last=0,frameCount=0,slow=0,scale=.62,lastTheme="",lost=false,paused=false;
  const move=(e:PointerEvent)=>{if(e.pointerType!=="touch"){pointer=[2*e.clientX/innerWidth-1,1-2*e.clientY/innerHeight]}};
  window.addEventListener("pointermove",move,{passive:true});
  const contextLost=(e:Event)=>{e.preventDefault();lost=true;setFallback(true);setReady(false)};el.addEventListener("webglcontextlost",contextLost);
  function frame(now:number){
   if(lost||paused)return;raf=requestAnimationFrame(frame);
   const p=values.current;
   if(document.hidden)return;
   if(p.reduced){if(frameCount)return;}
   const dt=last?Math.min(100,now-last):16.7;
   if(last&&dt>28)slow++;else slow=Math.max(0,slow-1);
   if(slow>=4&&scale>.36){scale=Math.max(.36,scale-.10);slow=0}
   if(slow>=6&&scale<=.36){lost=true;setFallback(true);setReady(false);return}
   last=now;
   const dpr=Math.min(devicePixelRatio,1.25,Math.sqrt(1000000/Math.max(1,el.clientWidth*el.clientHeight)));const w=Math.max(320,Math.round(el.clientWidth*dpr*scale)),h=Math.max(200,Math.round(el.clientHeight*dpr*scale));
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
   if(frameCount++===0)setReady(true);
  }
  const visibility=()=>{paused=document.hidden;cancelAnimationFrame(raf);last=0;if(!paused&&!lost)raf=requestAnimationFrame(frame)};
  document.addEventListener("visibilitychange",visibility);visibility();
  return ()=>{cancelAnimationFrame(raf);document.removeEventListener("visibilitychange",visibility);window.removeEventListener("pointermove",move);el.removeEventListener("webglcontextlost",contextLost);gl.deleteBuffer(buffer);gl.deleteVertexArray(va);gl.deleteProgram(program)}
 },[props.reduced]);
 return <div className="cavern-layer" aria-hidden="true" data-renderer={fallback||props.reduced?"fallback":ready?"webgl2":"starting"} data-entered={props.entered} ><div className="cavern-still-wrap"><div className="cavern-still"/></div><div className="cavern-halo"/><div key={props.error} className={props.error>0?"cavern-error-flash":"cavern-error-flash idle"}/><div key={props.spark} className={props.spark>0?"cavern-embers":"cavern-embers idle"}>{Array.from({length:6},(_,i)=><i key={i} style={{"--ember-i":i} as React.CSSProperties}/>)}</div><canvas ref={canvas} className={ready&&!fallback&&!props.reduced?"cavern-canvas visible":"cavern-canvas"}/><div className="cavern-vignette"/></div>
}
