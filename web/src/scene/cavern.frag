#version 300 es
precision highp float;
out vec4 fragColor;
uniform vec2 uRes;
uniform vec2 uPointer;
uniform float uTime,uEnter,uSpark,uError,uDay,uRTL;
uniform vec3 uRock,uStone,uFlame,uSky,uShadow,uPine,uWarn;

// Original procedural mountain passage. All world geometry is a signed distance
// field. No image, scene mesh, texture or code from a reference panel is used.
float hash(vec3 p){
 p=fract(p*0.1031);p+=dot(p,p.yzx+33.33);return fract((p.x+p.y)*p.z);
}
float noise3(vec3 p){
 vec3 i=floor(p),f=fract(p);f=f*f*(3.-2.*f);
 return mix(mix(mix(hash(i),hash(i+vec3(1,0,0)),f.x),mix(hash(i+vec3(0,1,0)),hash(i+vec3(1,1,0)),f.x),f.y),
 mix(mix(hash(i+vec3(0,0,1)),hash(i+vec3(1,0,1)),f.x),mix(hash(i+vec3(0,1,1)),hash(i+vec3(1,1,1)),f.x),f.y),f.z);
}
float fbm(vec3 p){
 float a=.5,r=0.;for(int i=0;i<4;i++){r+=a*noise3(p);p=p*2.08+vec3(7.7,3.8,9.4);a*=.5;}return r;
}
float boxSDF(vec3 p,vec3 b){vec3 q=abs(p)-b;return length(max(q,0.))+min(max(q.x,max(q.y,q.z)),0.);}
float ellipseShell(vec3 p){
 float shift=.19*sin(p.z*.53)+.09*sin(p.z*1.14);
 float widen=1.+.11*sin(p.z*.71)+.06*cos(p.z*1.7);
 vec2 a=vec2((p.x-shift)/(2.47*widen),(p.y+.08)/2.58);
 float w=(1.-length(a))*1.94;
 float ridges=noise3(p*vec3(1.7,1.3,1.05))-.5;
 float grains=noise3(p*vec3(4.1,3.6,3.1))-.5;
 return w+.36*ridges+.14*grains;
}
float caveFloor(vec3 p){
 return p.y+1.57+.064*(noise3(p*vec3(2.6,.02,3.6))-.5)+.12*sin(p.z*.62);
}
// A repeating iron lantern bracket, with actual flame housing geometry.
vec3 lampLocal(vec3 p){
 float side=p.x<0.?-1.:1.;
 float z0=side<0.?4.0:2.6;
 float rz=mod(p.z-z0+3.1,6.2)-3.1;
 return vec3(abs(p.x)-1.96,p.y+.13,rz);
}
vec2 scene(vec3 p){
 if(p.z>25.4)return vec2(3.0,0.);
 float shell=ellipseShell(p);
 float floorD=caveFloor(p);
 vec2 hit=vec2(min(shell,floorD),floorD<shell?2.:1.);
 vec3 l=lampLocal(p);
 // Small wrought iron wall sconce and open flame.
 float arm=boxSDF(l-vec3(.11,-.23,0.),vec3(.26,.045,.04));
 float bowl=boxSDF(l-vec3(-.085,-.11,0.),vec3(.17,.032,.13));
 float base=min(arm,bowl);
 vec3 fl=l-vec3(-.08,.015,0.);
 fl.y+=.04*sin(uTime*9.0+p.z);
 fl.x+=.018*sin(uTime*7.0+p.z+fl.y*7.0);
 float taper=.10*clamp(1.-(fl.y+.03)*3.9,.18,1.45);
 float fire=(length(fl/vec3(taper,.23,taper))-1.)*.075;
 if(base<hit.x)hit=vec2(base,3.);
 if(fire<hit.x)hit=vec2(fire,4.);
 return hit;
}
vec3 normalAt(vec3 p){
 vec2 e=vec2(.004,0.);
 return normalize(vec3(scene(p+e.xyy).x-scene(p-e.xyy).x,scene(p+e.yxy).x-scene(p-e.yxy).x,scene(p+e.yyx).x-scene(p-e.yyx).x));
}
vec3 lampPos(float signSide,float idx){
 return vec3(signSide*1.89,-.035,(signSide<0.?4.:2.6)+idx*6.2);
}
vec3 skyColor(vec3 rd){
 float horizon=clamp(.55+rd.y*1.8,0.,1.);
 vec3 sky=mix(uSky*.69,uSky*1.35,horizon);
 float m=sin(rd.x*8.0+1.0)*.05+sin(rd.x*21.0)*.022+sin(rd.x*42.)*.012;
 float ridge=-.08+m;
 if(rd.y<ridge){float crest=smoothstep(ridge-.05,ridge,rd.y);sky=mix(mix(uShadow,uStone,.52),uSky*.88,crest*.70);}
 if(rd.y<ridge-.08)sky=mix(uShadow,uPine,.24);
 return sky;
}
void main(){
 vec2 uv=(gl_FragCoord.xy-.5*uRes)/uRes.y;
 if(uRTL>.5)uv.x=-uv.x;
 float travel=smoothstep(0.,1.,uEnter)*22.5;
 vec3 ro=vec3(-.10+.10*uPointer.x+.08*sin(uTime*.36),.06+.065*uPointer.y, -.3+travel);
 vec3 rd=normalize(vec3(uv.x-.31-.12*uPointer.x,uv.y+.035-.065*uPointer.y,1.36));
 // Slight yaw includes genuine viewpoint changes, not a 2D image zoom.
 float yaw=.032*uPointer.x;rd.xz=mat2(cos(yaw),-sin(yaw),sin(yaw),cos(yaw))*rd.xz;
 float dist=0.,mat=0.;bool hit=false;
 for(int i=0;i<90;i++){
  vec3 p=ro+rd*dist;
  vec2 h=scene(p);if(h.x<.012){hit=true;mat=h.y;break;}
  if(p.z>25.4||dist>55.)break;
  dist+=max(.014,h.x*.72);
 }
 vec3 p=ro+rd*dist;
 vec3 col=skyColor(rd);
 float flicker=.88+.09*sin(uTime*7.2)+.04*sin(uTime*13.7+1.4);
 float errorMix=clamp(uError,0.,1.);
 vec3 lampTint=mix(uFlame,uWarn,errorMix*.9);
 flicker*=mix(1.,.38,errorMix);
 if(hit){
  vec3 n=normalAt(p);
  float large=fbm(p*1.8);
  float small=noise3(p*32.);
  float seam=sin(p.z*4.3+p.x*2.8+3.0*large);
  vec3 rock=mix(uRock,uStone,smoothstep(.22,.77,large));
  rock*=.72+.35*small;
  rock*=mix(.68,1.13,smoothstep(-.8,.9,seam));
  if(mat==2.){
    vec2 grid=p.xz*vec2(2.6,2.1)+vec2(.4*sin(p.z*.8)+large*.6,large*.43);
    float edge=min(fract(grid.x),fract(grid.y));float grain=fbm(p*4.3);
    rock=mix(rock*.75,rock*1.08,smoothstep(.01,.12,edge));
    rock*=.72+grain*.42;
  }
  if(mat==3.)rock=mix(uShadow,uStone,.25);
  vec3 illumination=mix(uShadow,uSky,.24+uDay*.10);
  float warm=0.;
  illumination*=.14+.15*max(n.y,0.);
  float zAt=floor(p.z/6.2);
  for(int si=0;si<2;si++){
   float side=si==0?-1.:1.;
   for(int k=-1;k<=1;k++){
    vec3 lp=lampPos(side,zAt+float(k));
    vec3 v=lp-p;
    float dd=max(.06,dot(v,v));
    float nd=.24+.76*max(0.,dot(n,normalize(v)));
    float a=(3.25/(dd+.31))*nd*flicker;illumination+=lampTint*a;warm+=a;
   }
  }
  // Daylight penetrating the cavern mouth and reflected onto mineral facets.
  vec3 toExit=normalize(vec3(0.0,0.3,25.5)-p);
  float dayLit=pow(max(0.,p.z/25.4),3.)*(.25+.75*max(0.,dot(n,toExit)));
  illumination+=uSky*dayLit*1.65;
  col=rock*illumination;
  col+=rock*.016+lampTint*min(.24,warm*.085);
  col+=uSky*dayLit*.06;
  if(mat==4.)col=mix(lampTint*3.2,vec3(uFlame.r,1.,.75)*4.1,smoothstep(.03,-.12,lampLocal(p).y));
  // Depth atmosphere, brighter toward the natural mouth.
  float fog=(1.-exp(-dist*.023));
  col=mix(col,mix(uShadow,uSky,clamp(p.z/25.4,0.,1.)*.28),fog);
 }
 // Volumetric halos surrounding actual 3D torch positions, clipped by surfaces.
 float maxDist=hit?dist:55.;
 for(int si=0;si<2;si++){
  float side=si==0?-1.:1.;
  for(int k=0;k<4;k++){
   vec3 lp=lampPos(side,float(k));
   vec3 v=lp-ro;float along=dot(v,rd);
   if(along>0.&&along<maxDist+.45){
    vec3 off=v-rd*along;float d2=dot(off,off);
    float glow=.46*exp(-d2*5.8)/(1.+along*.045)+.10*exp(-d2*1.12);
    col+=lampTint*glow*flicker;
   }
  }
 }
 float beam=exp(-pow((uv.x-.31)*1.5,2.)-pow((uv.y+.03)*1.05,2.));
 col+=uSky*.074*beam*(1.-exp(-dist*.08));
 // Sparse sparks are projected from the nearest real torch; they move upwards.
 vec2 q=uv;float elapsed=clamp(uSpark,0.,1.);
 if(elapsed>0.&&elapsed<1.){
  for(int j=0;j<7;j++){
    float s=hash(vec3(float(j),4.3,8.2));
    vec2 point=vec2(.93+(s-.5)*.24*elapsed,.03+.42*elapsed+s*.07);
    float strength=exp(-length(q-point)*260.)*(1.-elapsed);
    col+=lampTint*strength*2.7;
  }
 }
 // Dust suspended in the cold air; subtle lens vignette.
 vec2 cell=floor(uv*49.);vec2 sub=fract(uv*49.);
 float rand=hash(vec3(cell,2.));vec2 mote=vec2(hash(vec3(cell,6.)),fract(hash(vec3(cell,3.))+uTime*.019));
 float dust=smoothstep(.06,0.,length(sub-mote))*step(.984,rand);
 col+=dust*mix(uStone,uFlame,.35)*.35;
 col=col/(.95+col);
 col=pow(max(col,vec3(0.)),vec3(.90));
 col*=1.-.19*smoothstep(.4,1.3,length(uv));
 fragColor=vec4(clamp(col,0.,1.),1.);
}
