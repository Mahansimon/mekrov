import {useEffect,useRef,useState} from "react";
import type {Tunnel,Theme,Language} from "../data/model";
import type {T} from "../i18n";
import {format} from "../i18n";
import {Icon} from "../components/Icon";
import {Status} from "../components/ui";
type Point={x:number;y:number};
type RouteGeom={item:Tunnel,points:Point[],lens:number[],length:number,end:Point,label:Point};
type Props={tunnels:Tunnel[];theme:Theme;lang:Language;reduced:boolean;t:T;open:(x:Tunnel)=>void};
const rng=(n:number)=>{const a=Math.sin(n*127.1+311.7)*43758.5453;return a-Math.floor(a)};
const mix=(a:number,b:number,t:number)=>a+(b-a)*t;
function line(c:CanvasRenderingContext2D,p:Point[],stroke:string,width:number,alpha=1){c.save();c.globalAlpha=alpha;c.strokeStyle=stroke;c.lineWidth=width;c.lineCap="round";c.lineJoin="round";c.beginPath();p.forEach((v,i)=>i?c.lineTo(v.x,v.y):c.moveTo(v.x,v.y));c.stroke();c.restore()}
function path(c:CanvasRenderingContext2D,p:Point[]){c.beginPath();p.forEach((v,i)=>i?c.lineTo(v.x,v.y):c.moveTo(v.x,v.y));c.closePath()}
function poly(c:CanvasRenderingContext2D,p:Point[],fill:string,alpha=1){c.save();c.globalAlpha=alpha;c.fillStyle=fill;path(c,p);c.fill();c.restore()}
function round(c:CanvasRenderingContext2D,x:number,y:number,w:number,h:number,r:number,fill:string){c.fillStyle=fill;c.beginPath();c.roundRect(x,y,w,h,r);c.fill()}
function paintText(c:CanvasRenderingContext2D,text:string,x:number,y:number,fill:string,size:number,align:CanvasTextAlign="center",font="Space Grotesk"){c.save();c.fillStyle=fill;c.font=`600 ${size}px "${font}", sans-serif`;c.textAlign=align;c.textBaseline="middle";c.fillText(text,x,y);c.restore()}
function interpolate(g:RouteGeom,u:number){let r=u*g.length;for(let i=0;i<g.lens.length;i++){if(r<=g.lens[i]||i===g.lens.length-1){const f=g.lens[i]?r/g.lens[i]:0;return {x:mix(g.points[i].x,g.points[i+1].x,f),y:mix(g.points[i].y,g.points[i+1].y,f)}}r-=g.lens[i]}return g.points[0]}
function routePath(c:CanvasRenderingContext2D,points:Point[]){c.beginPath();c.moveTo(points[0].x,points[0].y);for(let i=1;i<points.length;i++){c.lineTo(points[i].x,points[i].y)}}
function drawTower(c:CanvasRenderingContext2D,x:number,y:number,s:number,state:string,t:number,colors:Record<string,string>,local=false){
 c.save();c.translate(x,y);c.scale(s,s);
 const C=colors;
 c.fillStyle=C.shadow;c.globalAlpha=.35;c.beginPath();c.ellipse(6,7,30,7,0,0,Math.PI*2);c.fill();c.globalAlpha=1;
 // Three visible stone faces: deliberate isometric depth, original watchtower silhouette.
 const stoneGrad=c.createLinearGradient(-18,-35,18,0);stoneGrad.addColorStop(0,C.snow);stoneGrad.addColorStop(.24,C.granite);stoneGrad.addColorStop(.9,C.stone);path(c,[{x:-18,y:0},{x:-14,y:-44},{x:13,y:-44},{x:18,y:0}]);c.fillStyle=stoneGrad;c.fill();
 poly(c,[{x:13,y:-44},{x:30,y:-52},{x:32,y:-9},{x:18,y:0}],C.cut);
 poly(c,[{x:-14,y:-44},{x:3,y:-53},{x:30,y:-52},{x:13,y:-44}],C.snow);
 poly(c,[{x:-19,y:-43},{x:-19,y:-53},{x:-12,y:-53},{x:-12,y:-48},{x:-5,y:-48},{x:-5,y:-53},{x:3,y:-53},{x:3,y:-48},{x:11,y:-48},{x:11,y:-53},{x:19,y:-53},{x:19,y:-43}],C.granite);
 poly(c,[{x:19,y:-53},{x:32,y:-60},{x:32,y:-49},{x:19,y:-43}],C.cut);
 // Mortar joints, articulated stones, inset door.
 for(let k=0;k<4;k++){const yy=-8-k*9;line(c,[{x:-17+k*.8,y:yy},{x:17-k*.8,y:yy}],C.shadow,.8,.55);line(c,[{x:(k%2?7:-6),y:yy-9},{x:(k%2?7:-6),y:yy}],C.shadow,.7,.5)}
 round(c,-6,-17,12,17,5,C.shadow);round(c,1,-37,6,9,2,state==="off"?C.cut:C.fire);
 const flame=state==="broken"?C.red:C.fire;
 if(state!=="off"){
  const flicker=.8+.2*Math.sin(t*5+x*.03);
  const g=c.createRadialGradient(9,-62,0,9,-62,37);g.addColorStop(0,flame);g.addColorStop(.24,flame);g.addColorStop(1,"transparent");c.globalAlpha=.15*flicker;c.fillStyle=g;c.fillRect(-30,-99,77,77);c.globalAlpha=1;
  poly(c,[{x:1,y:-57},{x:16,y:-57},{x:12,y:-53},{x:5,y:-53}],C.shadow);
  c.fillStyle=flame;c.beginPath();c.moveTo(5,-57);c.quadraticCurveTo(-3,-64,4,-72);c.quadraticCurveTo(7,-66,10,-79-3*Math.sin(t*3+x));c.quadraticCurveTo(19,-66,14,-58);c.closePath();c.fill();
  c.fillStyle=C.snow;c.beginPath();c.ellipse(9,-60,2.7,5,0,0,Math.PI*2);c.fill()
 }
 if(local){c.strokeStyle=C.pine;c.lineWidth=1.4;c.globalAlpha=.55;c.beginPath();c.ellipse(6,5,37,11,0,0,Math.PI*2);c.stroke();c.globalAlpha=1}
 c.restore()
}
export default function RealmMap(props:Props){
 const canvas=useRef<HTMLCanvasElement>(null),values=useRef(props),geometry=useRef<RouteGeom[]>([]),pointer=useRef<Point|null>(null),[hover,setHover]=useState<Tunnel|null>(null),[focus,setFocus]=useState<string|null>(null),[routePoint,setRoutePoint]=useState<Point|null>(null);
 const highlighted=useRef<string|null>(null);
 values.current=props;highlighted.current=focus??hover?.id??null;
 useEffect(()=>{
  const el=canvas.current!;if(!el)return;const ctx=el.getContext("2d");if(!ctx)return;
  let raf=0,lastStatic="",cacheKey="",colors:Record<string,string>={},lastTime=0,elapsed=0,localTower:Point={x:0,y:0};
  const bg=document.createElement("canvas"),back=bg.getContext("2d")!,sky=document.createElement("canvas"),skyCtx=sky.getContext("2d")!;
  let parallaxX=0,parallaxY=0;
  function paint(now:number){
   raf=requestAnimationFrame(paint);const p=values.current;if(document.hidden)return;
   const w=el.clientWidth,h=el.clientHeight;if(!w||!h)return;
   const signature=[w,h,p.theme,p.lang,p.reduced,p.tunnels.map(x=>[x.id,x.state].join(":")).join(",")].join("/");
   const staticSig=signature+"/"+highlighted.current+"/"+p.tunnels.map(x=>x.down+":"+x.up).join(",");if(p.reduced&&staticSig===lastStatic)return;
   lastStatic=p.reduced?staticSig:"";
   const ratio=Math.min(devicePixelRatio,1.5,Math.sqrt(1000000/Math.max(1,w*h)));
   if(el.width!==Math.round(w*ratio)||el.height!==Math.round(h*ratio)){el.width=Math.round(w*ratio);el.height=Math.round(h*ratio)}
   const display=ctx!;display.setTransform(ratio,0,0,ratio,0,0);
   if(lastTime)elapsed+=Math.min(50,now-lastTime)/1000;lastTime=now;
   const t=p.reduced?0:elapsed,mobile=w<620,rtl=p.lang==="fa",dir=rtl?-1:1;const mx=(x:number)=>rtl?w-x:x;
   if(cacheKey!==signature+"/"+ratio){cacheKey=signature+"/"+ratio;bg.width=el.width;bg.height=el.height;const c=back;c.setTransform(ratio,0,0,ratio,0,0);
   const css=getComputedStyle(document.documentElement);const get=(n:string)=>css.getPropertyValue(n).trim();
   const C=colors={sky:get("--sky"),skyFar:get("--sky-far"),far:get("--far-peak"),mid:get("--mid-peak"),snow:get("--snow"),stone:get("--stone"),shadow:get("--realm-deep"),granite:get("--realm-granite"),cut:get("--realm-cut"),soil:get("--realm-soil"),pine:get("--pine"),green:get("--path-pine"),amber:get("--path-amber"),red:get("--path-red"),quiet:get("--path-off"),fire:get("--fire"),moon:get("--moon"),forest:get("--realm-forest"),text:get("--text"),muted:get("--text-muted"),card:get("--surface"),contour:get("--contour")};
   const sg=c.createLinearGradient(0,0,0,h*.56);sg.addColorStop(0,C.sky);sg.addColorStop(1,C.skyFar);c.fillStyle=sg;c.fillRect(0,0,w,h);
   c.save();c.globalAlpha=.46;c.fillStyle=C.moon;for(let i=0;i<65;i++){const xx=rng(i*3+9)*w,yy=rng(i*8+32)*h*.38;c.beginPath();c.arc(xx,yy,.6+rng(i+90)*.75,0,6.283);c.fill()}c.restore();
   const sunX=w*.74, sunY=h*.11;
   const light=c.createRadialGradient(sunX,sunY,5,sunX,sunY,w*.24);light.addColorStop(0,C.moon);light.addColorStop(1,"transparent");c.globalAlpha=.17;c.fillStyle=light;c.fillRect(0,0,w,h*.6);c.globalAlpha=1;c.fillStyle=C.moon;c.beginPath();c.arc(sunX,sunY,mobile?11:19,0,Math.PI*2);c.fill();
   // Layered distant ridges, each with a lit face and a shadowed facet.
   for(let layer=0;layer<4;layer++){
    const pts:Point[]=[{x:0,y:h*(.39+layer*.041)}];
    for(let i=0;i<31;i++){const rr=Math.abs(Math.sin(i*.72+layer*2.7))*.55+rng(i*3+layer*11)*.45;pts.push({x:i/30*w,y:h*(.20+layer*.052+rr*.17)})}
    pts.push({x:w,y:h*.62},{x:0,y:h*.62});
    const ridgeColor=[C.skyFar,C.far,C.mid,C.cut][layer];poly(c,pts,ridgeColor,.66+layer*.075);
    for(let j=1;j<29;j+=2){
      const a=pts[j],b=pts[j+1],d=pts[j+2];
      if(b.y<a.y&&b.y<d.y){const foot={x:b.x+w*.035,y:b.y+h*.15};poly(c,[a,b,foot],C.shadow,.16+layer*.034);poly(c,[b,d,foot],C.snow,.08+layer*.021)}
    }
   }
   const mist=c.createLinearGradient(0,h*.23,0,h*.53);mist.addColorStop(0,"transparent");mist.addColorStop(.58,C.skyFar);mist.addColorStop(1,"transparent");c.globalAlpha=.24;c.fillStyle=mist;c.fillRect(0,h*.23,w,h*.3);c.globalAlpha=1;
   // Preserve the mountains and sky as a separate raster layer, then paint
   // the cross-section, routes and hit zones onto a transparent foreground.
   sky.width=bg.width;sky.height=bg.height;skyCtx.setTransform(1,0,0,1,0,0);skyCtx.drawImage(bg,0,0);c.clearRect(0,0,w,h);
   let nodes:Point[],local:Point;
   if(mobile){local={x:mx(w*.22),y:h*.20};nodes=p.tunnels.map((_,i)=>({x:mx(w*.83),y:h*(.30+i*.58/Math.max(1,p.tunnels.length-1))}))}
   else {local={x:mx(w*.085),y:h*.36};nodes=p.tunnels.map((_,i)=>({x:mx(w*(.25+i*.66/Math.max(1,p.tunnels.length-1))),y:h*[.25,.36,.28,.40,.23][i%5]}))}
   localTower=local;
   const ridge:Point[]=[{x:0,y:h*.47}];
   if(mobile){ridge.push(...[{x:mx(w*.14),y:h*.31},local,{x:mx(w*.40),y:h*.39},{x:mx(w*.57),y:h*.30},{x:mx(w*.76),y:h*.42}].sort((a,b)=>a.x-b.x),{x:w,y:h*.39})}
   else{for(const pt of [local,...nodes].sort((a,b)=>a.x-b.x)){ridge.push({x:pt.x-w*.035,y:pt.y+h*.073},pt,{x:pt.x+w*.05,y:pt.y+h*.105})}ridge.push({x:w,y:h*.42})}
   const earth=[...ridge,{x:w,y:h},{x:0,y:h}];const eg=c.createLinearGradient(0,h*.26,0,h);eg.addColorStop(0,C.cut);eg.addColorStop(.48,C.soil);eg.addColorStop(1,C.shadow);path(c,earth);c.fillStyle=eg;c.fill();
   c.save();path(c,earth);c.clip();
   // Subterranean strata. All geometry generated, no referenced visual assets.
   for(let i=0;i<11;i++){let yy=h*(.41+i*.067);const arr:Point[]=Array.from({length:22},(_,j)=>({x:j*w/21,y:yy+8*Math.sin(j*.68+i*.35)+4*rng(j+i*100)}));line(c,arr,C.contour,1.4,.28)}
   for(let i=0;i<650;i++){let x=rng(i*4+10)*w,y=h*.35+rng(i*9+1)*h*.66;c.save();c.globalAlpha=.08+rng(i+3)*.10;c.fillStyle=i%3?C.granite:C.shadow;c.fillRect(x,y,1+rng(i+7)*4,1+rng(i*13)*2);c.restore()}
   // Angular mineral surfaces give the underground section a cross-section depth.
   for(let i=0;i<ridge.length-1;i++){
    const a=ridge[i],b=ridge[i+1],span=Math.abs(b.x-a.x),tail={x:mix(a.x,b.x,.6)+Math.min(30,span*.7),y:Math.max(a.y,b.y)+h*.17};
    poly(c,[a,b,tail],i%2?C.stone:C.shadow,.34);
    const bottom={x:tail.x+span*.4,y:tail.y+h*.21};poly(c,[b,tail,bottom],C.shadow,.24);
    if(i%3===0){const snow={x:mix(a.x,b.x,.52),y:mix(a.y,b.y,.5)+h*.037};poly(c,[a,b,snow],C.snow,.60)}
    line(c,[a,tail,bottom],C.contour,.65,.27);
   }
   // Light scattering near the surface and a deep shaded lower stratum.
   const haze=c.createLinearGradient(0,h*.34,0,h);haze.addColorStop(0,C.snow);haze.addColorStop(.25,"transparent");haze.addColorStop(.75,"transparent");haze.addColorStop(1,C.shadow);c.globalAlpha=.17;c.fillStyle=haze;c.fillRect(0,0,w,h);c.globalAlpha=1;
   c.restore();line(c,ridge,C.granite,1.6,.65);
   // Pine trees have their own simple original layered silhouettes.
   if(!mobile)for(let i=0;i<24;i++){let x=w*(.04+rng(i+17)*.90),y=h*(.40+rng(i+101)*.07),s=5+rng(i*2)*8;if([local,...nodes].some(n=>Math.abs(n.x-x)<25))continue;poly(c,[{x:x-s,y:y+8},{x,y:y-2*s},{x:x+s,y:y+8}],C.forest,.58)}
   const current:RouteGeom[]=p.tunnels.map((item,i)=>{
     const end=nodes[i],start={x:local.x+dir*(mobile?i*4:i*3),y:local.y+9};
     const depth=mobile?end.y:h*(.52+i*.37/Math.max(1,p.tunnels.length-1));
     const points=mobile?[start,{x:start.x+dir*6,y:end.y-10},{x:end.x-dir*20,y:end.y},{x:end.x,y:end.y}]:[start,{x:start.x,y:depth-18},{x:start.x+dir*26,y:depth},{x:end.x-dir*23,y:depth},{x:end.x,y:depth-15},{x:end.x,y:end.y+6}];
     const lens=points.slice(1).map((b,j)=>Math.hypot(b.x-points[j].x,b.y-points[j].y));
     return {item,points,lens,length:lens.reduce((x,y)=>x+y,0),end,label:{x:mobile?w*.52:mix(start.x,end.x,.62),y:depth-(mobile?11:16)}}
   });geometry.current=current;
   for(const g of current){
    const status=g.item.state,active=status==="connected",broken=status==="disconnected",reg=status==="registered";
    const col=active?C.green:broken?C.red:reg?C.amber:C.quiet;
    c.save();routePath(c,g.points);c.strokeStyle=C.shadow;c.lineWidth=mobile?15:23;c.lineCap="round";c.lineJoin="round";c.shadowColor=C.shadow;c.shadowBlur=6;c.stroke();c.shadowBlur=0;routePath(c,g.points);c.strokeStyle=C.cut;c.lineWidth=mobile?10:15;c.stroke();routePath(c,g.points);c.strokeStyle=C.shadow;c.lineWidth=mobile?6:9;c.stroke();
    routePath(c,g.points);c.strokeStyle=col;c.lineWidth=active?(mobile?4.7:6.5):2;c.globalAlpha=active?.92:.65;
    if(!active)c.setLineDash([5,8]);
    if(active){c.shadowColor=col;c.shadowBlur=10}c.stroke();c.restore();
    if(broken){
      const rock=interpolate(g,.67);for(let j=0;j<5;j++){const s=5+rng(j+40)*8,x=rock.x-8+rng(j+33)*17,y=rock.y-7+rng(j+46)*12;poly(c,[{x:x-s,y:y},{x,y:y-s},{x:x+s,y:y+s*.3},{x:x+s*.2,y:y+s}],C.stone)}
    }

   }
   drawTower(c,local.x,local.y,mobile?.62:1.04,"pine",t,C,true);paintText(c,"MEKROV",local.x,local.y-(mobile?61:87),C.text,mobile?11:14);
   current.forEach(g=>{const state=g.item.state==="stopped"?"off":g.item.state==="disconnected"?"broken":"pine";if(!mobile||g.end.y<h*.9){drawTower(c,g.end.x,g.end.y,mobile?.54:.83,state,t,C);paintText(c,g.item.id,g.end.x,g.end.y-(mobile?47:69),C.text,mobile?9:11)}});
   }
   const c=display,C=colors,current=geometry.current;
   const target=pointer.current,k=p.reduced?1:.095;
   const tx=!p.reduced&&target?(target.x/w-.5)*18:0,ty=!p.reduced&&target?(target.y/h-.5)*9:0;
   parallaxX+=(tx-parallaxX)*k;parallaxY+=(ty-parallaxY)*k;
   c.clearRect(0,0,w,h);c.fillStyle=C.sky;c.fillRect(0,0,w,h);
   // Subpixel camera movement is isolated to the far terrain, keeping
   // foreground paths and click coordinates exact.
   c.drawImage(sky,-12+parallaxX,-7+parallaxY,w+24,h+14);c.drawImage(bg,0,0,w,h);
   for(let i=0;i<current.length;i++){if(p.tunnels[i]&&p.tunnels[i].id===current[i].item.id)current[i].item=p.tunnels[i]}
   const selected=current.find(g=>g.item.id===highlighted.current);
   if(selected){const col=selected.item.state==="disconnected"?C.red:selected.item.state==="connected"?C.green:C.amber;c.save();routePath(c,selected.points);c.strokeStyle=col;c.lineWidth=mobile?8:11;c.globalAlpha=.16;c.shadowColor=col;c.shadowBlur=18;c.lineJoin="round";c.lineCap="round";c.stroke();c.shadowBlur=0;c.globalAlpha=.75;c.lineWidth=mobile?2:3;c.stroke();c.restore();c.save();c.strokeStyle=col;c.globalAlpha=.85;c.lineWidth=1.5;c.beginPath();c.ellipse(selected.end.x,selected.end.y+2,mobile?17:29,mobile?7:10,0,0,Math.PI*2);c.stroke();c.restore();}

   for(const g of current){
    const status=g.item.state,active=status==="connected",broken=status==="disconnected",col=active?C.green:C.red;
    // Lantern motion only for actually measured sample traffic. A registered
    // but unmeasured route is dim and has no moving payload representation.
    if(active){const total=(g.item.down??0)+(g.item.up??0),speed=.046+Math.min(total,250)*.00048,count=total>0?Math.max(2,Math.min(18,Math.round(total/11))):0;
      for(let j=0;j<count;j++){let v=interpolate(g,(j/count+t*speed)%1);c.save();c.shadowColor=col;c.shadowBlur=mobile?11:17;c.fillStyle=col;c.beginPath();c.arc(v.x,v.y,mobile?3.3:4.5,0,2*Math.PI);c.fill();c.fillStyle=C.snow;c.beginPath();c.arc(v.x,v.y,mobile?1.5:2.2,0,2*Math.PI);c.fill();c.restore()}
    }
    if(broken){
      const rock=interpolate(g,.67);
      c.save();c.strokeStyle=C.red;c.globalAlpha=.5+.3*Math.sin(t*2.7);c.lineWidth=2;c.beginPath();c.arc(rock.x,rock.y,7+2*Math.sin(t*2.7),0,2*Math.PI);c.stroke();c.restore();
      if(!p.reduced){for(let j=0;j<5;j++){const f=(t*.32+j*.20)%1,px=rock.x+Math.sin(j*3+t*.3)*f*13,py=rock.y-f*37;c.globalAlpha=(1-f)*.20;c.fillStyle=C.granite;c.beginPath();c.arc(px,py,2+f*5,0,Math.PI*2);c.fill()}c.globalAlpha=1}
    }
   }
   for(const g of current){
      const active=g.item.state==="connected",col=active?C.green:g.item.state==="disconnected"?C.red:g.item.state==="registered"?C.amber:C.quiet;
    const label=g.item.id+(active?` · ${((g.item.down??0)+(g.item.up??0)).toFixed(1)} Mb/s`:"");
    c.font=`600 ${mobile?9:11}px "Space Grotesk",sans-serif`;let width=c.measureText(label).width+14;round(c,g.label.x-width/2,g.label.y-9,width,18,6,C.shadow);paintText(c,label,g.label.x,g.label.y,col,mobile?9:11)
   }
   // Render subtle actual beacons over the cached stone watchtowers.
   const beacons=[{point:localTower,s:mobile?.62:1.04,state:"connected"},...current.map(g=>({point:g.end,s:mobile?.54:.83,state:g.item.state}))];
   if(!p.reduced)for(let i=0;i<beacons.length;i++){
     const {point,s,state}=beacons[i];if(state==="stopped")continue;
     const x=point.x+9*s,y=point.y-65*s,col=state==="disconnected"?C.red:C.fire;
     const pulse=.40+.18*Math.sin(t*5+i)+.09*Math.sin(t*9+i*2);
     c.save();c.globalAlpha=pulse*.32;c.fillStyle=col;c.beginPath();c.ellipse(x,y,8*s,13*s,0,0,Math.PI*2);c.fill();c.globalAlpha=pulse;c.fillStyle=C.snow;c.beginPath();c.ellipse(x,y,1.9*s,(4+Math.sin(t*7+i))*s,0,0,Math.PI*2);c.fill();c.restore();
   }
   if(!p.reduced&&p.theme==="night"){
     c.save();c.fillStyle=C.moon;for(let i=0;i<12;i++){const f=(t*.018+rng(i*55+3))%1,x=rng(i*3+11)*w,y=h*(.04+f*.23);c.globalAlpha=.12+.15*Math.sin(t*1.6+i)**2;c.beginPath();c.arc(x,y,.5+rng(i*7)*.5,0,Math.PI*2);c.fill()}c.restore();
   }
  }
  const visible=()=>{cancelAnimationFrame(raf);lastTime=0;if(!document.hidden)raf=requestAnimationFrame(paint)};document.addEventListener("visibilitychange",visible);visible();
  return ()=>{cancelAnimationFrame(raf);document.removeEventListener("visibilitychange",visible)}
 },[]);
 const locate=(x:number,y:number)=>{
  const distance=(a:Point,b:Point)=>{const dx=b.x-a.x,dy=b.y-a.y,d=dx*dx+dy*dy;const u=d?Math.max(0,Math.min(1,((x-a.x)*dx+(y-a.y)*dy)/d)):0;return Math.hypot(x-a.x-u*dx,y-a.y-u*dy)};
  const exact=geometry.current.find(g=>Math.abs(g.label.y-y)<13&&Math.abs(g.label.x-x)<65||Math.hypot(g.end.x-x,g.end.y-y)<32);if(exact)return exact.item;
  let found:Tunnel|null=null,best=9;for(const g of geometry.current){for(let i=1;i<g.points.length;i++){const d=distance(g.points[i-1],g.points[i]);if(d<best){best=d;found=g.item}}}return found
 };
 const current=props.tunnels.find(x=>x.id===focus)??hover;
 const l=(en:string,fa:string)=>props.lang==="fa"?fa:en;
 const label=(v:number|null,unit:string)=>v===null?"—":format(v,props.lang,1)+" "+unit;
 function select(item:Tunnel|null,point:Point|null){setHover(old=>old?.id===item?.id?old:item);setRoutePoint(point)}
 return <div className="map-composite"><div className="realm-map-wrap">
 <canvas ref={canvas} className="realm-map" aria-label={props.t("network")} role="img"
 onPointerMove={e=>{if(e.pointerType==="touch")return;const r=e.currentTarget.getBoundingClientRect();const point={x:e.clientX-r.left,y:e.clientY-r.top};pointer.current=point;const item=locate(point.x,point.y);const g=geometry.current.find(x=>x.item.id===item?.id);if(item?.id!==hover?.id)select(item,g?g.label:null)}}
 onPointerLeave={()=>{pointer.current=null;select(null,null)}} onClick={e=>{const r=e.currentTarget.getBoundingClientRect();const item=locate(e.clientX-r.left,e.clientY-r.top);if(item)props.open(item)}}/>
 {current&&<div className="realm-inspector" role="status" style={routePoint?{left:`clamp(10px, ${Math.round(routePoint.x-110)}px, calc(100% - 238px))`,top:`clamp(12px, ${Math.round(routePoint.y-140)}px, calc(100% - 158px))`}:undefined}><div className="inspector-head"><span className="inspector-icon"><Icon name="tunnels" size={18}/></span><strong dir="ltr">{current.id}</strong><Status value={current.state} t={props.t}/></div><div className="inspector-stats"><span><Icon name="down" size={14}/><b dir="ltr">{label(current.down,"Mb/s")}</b></span><span><Icon name="up" size={14}/><b dir="ltr">{label(current.up,"Mb/s")}</b></span><span><Icon name="clock" size={14}/><b dir="ltr">{label(current.rtt,"ms")}</b></span></div><small dir="ltr">{current.label} · {current.host}</small><div className="inspector-foot">{l("Click to manage tunnel","برای مدیریت تانل کلیک کن")}</div></div>}
 </div><div className="map-route-bar" aria-label={l("Select tunnel","انتخاب گذرگاه")}><span className="map-route-caption"><Icon name="tunnels" size={16}/>{l("Passages","گذرگاه‌ها")}</span><div className="map-route-scroll">{props.tunnels.map(item=><button type="button" className={`map-route-chip route-${item.state} ${current?.id===item.id?"focused":""}`} key={item.id} onFocus={()=>{setFocus(item.id);setRoutePoint(geometry.current.find(x=>x.item.id===item.id)?.label??null)}} onBlur={()=>setFocus(null)} onPointerEnter={()=>{const g=geometry.current.find(x=>x.item.id===item.id);select(item,g?.label??null)}} onPointerLeave={()=>select(null,null)} aria-label={props.t("open")+" "+item.id} onClick={()=>props.open(item)}><i/><span dir="ltr">{item.id}</span></button>)}</div></div></div>
}
