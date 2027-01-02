"use strict";
(()=>{
const fa=()=>document.documentElement.lang==="fa";
const l=(en,ir)=>fa()?ir:en;
const esc=v=>String(v??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const inp=(k,en,ir,v="",type="text",extra="")=>'<label class="advanced-field"><span>'+esc(l(en,ir))+'</span><input name="'+esc(k)+'" type="'+type+'" value="'+esc(v)+'" '+extra+'></label>';
const sel=(k,en,ir,opts,v)=>'<label class="advanced-field"><span>'+esc(l(en,ir))+'</span><select name="'+esc(k)+'">'+opts.map(([a,b])=>'<option value="'+esc(a)+'" '+(String(v)===String(a)?"selected":"")+'>'+esc(b)+'</option>').join("")+'</select></label>';
const chk=(k,en,ir,v=false)=>'<label style="display:flex;align-items:center;gap:8px;"><input style="width:16px;min-height:16px" type="checkbox" name="'+esc(k)+'" '+(v?"checked":"")+'> '+esc(l(en,ir))+'</label>';
const tri=(k,en,ir,v)=>sel(k,en,ir,[["",l("Keep default","پیش‌فرض")],["true",l("Enabled","فعال")],["false",l("Disabled","غیرفعال")]],v===undefined?"":String(v));
const fp=()=>'<div class="full"><p class="muted" data-pair-fingerprint>'+esc(l("Paste pairing link to see its SHA-256 fingerprint","برای دیدن اثر انگشت SHA-256 لینک اتصال را وارد کنید"))+'</p>'+chk("verifiedFingerprint","I compared the fingerprint with the server using a separate trusted channel","اثر انگشت را از طریق یک مسیر قابل اعتماد مستقل با سرور مقایسه کردم")+'</div>';
const carriers=[["",l("Keep current endpoints","حفظ مسیرهای فعلی")],["smart","Smart Auto"],["mekrov-tcp","Mekrov TCP"],["tcp-tls","TCP/TLS"],["wss","WSS"],["h2","HTTP/2"],["h3","HTTP/3"],["quic","QUIC"],["quic-datagram","QUIC Datagram"],["dtls","DTLS"],["kcp-auto","KCP Auto"],["kcp","KCP + FEC"],["kcp-lite","KCP Lite"]];
const wire=(d,creating=false)=>{
 let out=tri("tlsHybridOnly","Hybrid TLS (supported routes)","TLS ترکیبی (مسیرهای سازگار)",d.tlsHybridOnly)+tri("dtlsMutualAuth","Mutual DTLS authentication","احراز هویت دوطرفهٔ DTLS",d.dtlsMutualAuth)+chk("allowLegacyDTLS","Explicitly allow weaker legacy DTLS","اجازهٔ صریح DTLS قدیمی و ضعیف‌تر")+tri("noiseOverWeb","Noise inside web transports","لایهٔ Noise در ترنسپورت‌های وب",d.noiseOverWeb)+sel("noiseCipher","Noise cipher","رمزنگاری Noise",[["",l("Default / preserve","پیش‌فرض / حفظ")],["chacha20-poly1305","ChaCha20-Poly1305"],["aes-256-gcm","AES-256-GCM"]],d.noiseCipher||"")+tri("privacyPadding","Encrypted record padding","پدینگ رکورد رمزنگاری‌شده",d.privacyPadding);
 if(creating){out+=chk("allowEthernet","Explicitly enable experimental Ethernet if selected","در صورت انتخاب، Ethernet آزمایشی را صریحاً تأیید می‌کنم")}
 if(!creating)out+=sel("packetCarrier","Carrier","حامل بسته",[["",l("Keep current","حفظ فعلی")],["tcp","TCP"],["ethernet","Ethernet / AF_PACKET"]],"")+inp("packetPeerIPv4","Ethernet peer IPv4","IPv4 دقیق همتا",d.packetPeerIPv4||"")+chk("allowEthernet","Approve experimental Ethernet","تأیید Ethernet آزمایشی");
 return out;
};
function createFields(d,mode="create"){
 if(mode!=="create")return "";
 let out="";
 if(d.role==="client"){
  if(d.family==="native"||d.family==="tun")out+=sel("profile","Local profile","پروفایل محلی",[["",l("Keep paired profile","حفظ پروفایل مشترک")],["balanced","Balanced"],["gaming","Gaming"],["stability","Stability"]],d.profile||"");
  if(d.family==="xdi")out+=chk("allowRemoteBackend","Explicitly approve server-controlled non-loopback backend","تأیید مقصد غیرمحلی کنترل‌شده توسط سرور")+sel("icmpGuard","Scoped ICMP echo guard","محافظ محدود ICMP",[["false",l("Disable","غیرفعال")],["true",l("Enable","فعال")]],String(d.icmpGuard??false));
  return out;
 }
 if(d.family==="xdi"){
  return sel("preset","Paired preset","پروفایل مشترک",[["balance","Balance"],["turbo","Turbo"],["aggressive","Aggressive"]],d.preset||"turbo")+sel("icmpGuard","Scoped ICMP echo guard","محافظ محدود ICMP",[["false",l("Disable","غیرفعال")],["true",l("Enable","فعال")]],String(d.icmpGuard??false))+inp("publishHost","Published bind literal IP","IP Bind ورودی",d.publishHost||"")+inp("targetHost","Foreign backend literal IP","IP مقصد خارجی",d.targetHost||"127.0.0.1")+chk("allowRemoteBackend","Explicit non-loopback backend approval","تأیید صریح مقصد غیرمحلی",d.allowRemoteBackend);
 }
 if(d.family==="frp"){return inp("udpPacketSize","Paired UDP packet size (bytes)","اندازهٔ مشترک بسته UDP",d.udpPacketSize||"","number",'min="512" max="9000"')+inp("targetHost","Foreign backend","مقصد سرور خارجی",d.targetHost||"127.0.0.1")+chk("allowRemoteBackend","Explicit non-loopback backend approval","تأیید صریح مقصد غیرمحلی",d.allowRemoteBackend)}
 out+=wire(d,true);
 if(d.family==="tun")out+=inp("overlay6","Server overlay IPv6/prefix","IPv6 خصوصی سرور",d.overlay6||"")+inp("peer6","Peer overlay IPv6/prefix","IPv6 خصوصی همتا",d.peer6||"");
 // Individual control override for every selectable route; only entered fields
 // are serialized into the endpoint map by the wizard integration.
 let routes=d.transport==="smart"?(d.protocol==="udp"?["quic-datagram","dtls","mekrov-tcp","wss","kcp-lite","kcp"]:["mekrov-tcp","quic","wss","kcp-lite","kcp"]):d.transport==="kcp-auto"?["kcp-lite","kcp"]:[d.transport];
 for(const r of routes.filter(Boolean)){out+=inp("endpointPort:"+r,r+" control port",r+" پورت کنترل",d.endpointPorts?.[r]||"","number",'min="1" max="65535"')}
 return out;
}
async function request(path,data){
 const init={credentials:"same-origin",headers:{Accept:"application/json"}};
 if(data!==undefined){init.method="POST";init.headers["Content-Type"]="application/json";init.headers["X-Mekrov-Request"]="1";init.body=JSON.stringify(data)}
 const r=await fetch(path,init);const j=await r.json();if(!r.ok)throw Error(j.error||"HTTP "+r.status);return j;
}
function formData(form){
 const obj={}, bools=new Set(["allowRemoteBackend","allowEthernet","allowLegacyDTLS","noiseOverWeb","tlsHybridOnly","dtlsMutualAuth","privacyPadding","resumeTCP","verifiedFingerprint","replaceCredentials","usePairedPort","icmpGuard"]);
 const nums=new Set(["controlPort","publishedPort","targetPort","maxStreams","fairRateMbps","connectTimeoutSec","keepaliveSec","healthIntervalSec","healthTimeoutSec","tunRelayPort","tunMTU","udpPacketSize"]);
 for(const [k,v] of new FormData(form)){
    if(k.startsWith("endpointPort:")){if(v!==""){obj.endpointPorts??={};obj.endpointPorts[k.slice(13)]=Number(v)}}
    else if(bools.has(k)){if(v!=="")obj[k]=v==="true"||v==="on"}
    else if(nums.has(k)){if(v!=="")obj[k]=Number(v)}
    else if(v!=="")obj[k]=v.trim();
 }
 return obj;
}
async function pairHash(link,family){
 const normalized=link.replace(/\s+/gu,"");
 if(window.crypto?.subtle){
   try {const d=await crypto.subtle.digest("SHA-256",new TextEncoder().encode(normalized));return Array.from(new Uint8Array(d),x=>x.toString(16).padStart(2,"0")).join("")}catch{}
 }
 const result=await request("/api/pair-fingerprint",{family,pairingLink:normalized});return result.fingerprint;
}
async function digestPair(input){
 const output=input.form?.querySelector("[data-pair-fingerprint]");if(!output)return;
 const normalized=input.value.replace(/\s+/gu,"");const checked=input.form.querySelector('[name="verifiedFingerprint"]');if(checked){checked.checked=false;checked.disabled=true}
 if(!normalized){output.textContent=l("Paste a pairing link first","ابتدا لینک را وارد کنید");return}
 try{
 const fingerprint=await pairHash(normalized,input.form.dataset.family||"native");
 if(input.value.replace(/\s+/gu,"")===normalized){output.textContent=l("Pairing SHA-256: ","اثر انگشت SHA-256: ")+fingerprint;if(checked)checked.disabled=false}
 }catch{output.textContent=l("Fingerprint unavailable","اثر انگشت در دسترس نیست")}
}
document.addEventListener("input",e=>{if(e.target.name==="pairingLink")digestPair(e.target)});
const advancedBooleans=["allowRemoteBackend","allowEthernet","allowLegacyDTLS","noiseOverWeb","tlsHybridOnly","dtlsMutualAuth","privacyPadding","resumeTCP","verifiedFingerprint","replaceCredentials","usePairedPort","icmpGuard"];
function localFields(d,t){
 let out="";
 const client=d.role==="client",publish=client?d.direction==="direct":d.direction==="reverse",native=t.family==="native"||t.family==="tun";
 if(native)out+=sel("profile","Profile","پروفایل",[["balanced","Balanced"],["gaming","Gaming"],["stability","Stability"]],d.profile)+sel("capacityMode","Capacity policy","سیاست ظرفیت",[["auto","Auto"],["fixed","Fixed"]],d.capacityMode)+inp("maxStreams","Starting / max stream capacity","ظرفیت اولیه / حداکثر",d.maxStreams,"number",'min="1" max="2048"')+(d.protocol==="tcp"?inp("fairRateMbps","Fair traffic limit (Mbps)","محدودیت نرخ عادلانه",d.fairRateMbps,"number",'min="0" max="100000"'):"")+inp("healthIntervalSec","Health interval (s)","فاصله سلامت",d.healthIntervalSec||2,"number",'min="1" max="60"')+inp("healthTimeoutSec","Health timeout (s)","مهلت سلامت",d.healthTimeoutSec||2,"number",'min="1" max="60"');
 out+=inp("connectTimeoutSec","Connection timeout (s)","مهلت اتصال",d.connectTimeoutSec||10,"number",'min="1" max="120"')+inp("keepaliveSec","Keepalive (s)","فاصله Keepalive",d.keepaliveSec||10,"number",'min="1" max="600"');
 if(native&&!client)out+=inp("listenHost","Control bind (auto/loopback/IP)","Bind کنترل",d.listenHost||"auto");
 if(native&&publish){if(client)out+=inp("publishedPort","Local published port","پورت ورودی محلی",d.publishedPort,"number",'min="1" max="65535"');out+=inp("publishHost","Published bind (inherit/auto/loopback/IP)","Bind ورودی",d.publishHost||"inherit")}
 if(!native||!publish)out+=inp("targetHost","Backend address","آدرس مقصد",d.targetHost||"127.0.0.1")+inp("targetPort","Local backend port","پورت مقصد",d.targetPort,"number",'min="1" max="65535"')+chk("allowRemoteBackend","Explicit non-loopback backend approval","تأیید صریح مقصد غیرمحلی");
 return out;
}
function pairedFields(d,t){
 const native=t.family==="native"||t.family==="tun";
 let out=inp("host","Server public IP/domain","آدرس عمومی سرور",d.host)+sel("transport","Carrier","ترنسپورت",native?carriers:[["tcp","TCP"],["quic","QUIC"],["kcp","KCP"]],native?"":d.transport)+sel("protocol","Service protocol","پروتکل سرویس",native?[["tcp","TCP"],["udp","UDP"],["tun","TUN"]]:[["tcp","TCP"],["udp","UDP"]],d.protocol)+inp("controlPort","Base control port","پورت کنترل",d.controlPort,"number",'min="1" max="65535"')+inp("publishedPort","Published port","پورت ورودی",d.publishedPort,"number",'min="1" max="65535"')+inp("targetPort","Paired backend port","پورت مقصد مشترک",d.targetPort,"number",'min="1" max="65535"');
 if(native) {
  out+=sel("direction","Direction","جهت",[["reverse","Reverse"],["direct","Direct"]],d.direction)+wire(d);
  out+=sel("tunForward","TUN forwarding (if mode TUN)","فوروارد TUN",[["",l("Keep current","حفظ فعلی")],["none",l("Private network only","شبکه خصوصی")],["tcp","TCP"],["udp","UDP"]],d.tunForward||"")+inp("overlay4","Server overlay IPv4","IPv4 خصوصی سرور",d.overlay4||"")+inp("peer4","Client overlay IPv4","IPv4 خصوصی کلاینت",d.peer4||"")+inp("overlay6","Server overlay IPv6","IPv6 خصوصی سرور",d.overlay6||"")+inp("peer6","Client overlay IPv6","IPv6 خصوصی کلاینت",d.peer6||"")+inp("tunRelayPort","TUN relay port","پورت رله",d.tunRelayPort||"","number",'min="1" max="65535"')+inp("tunMTU","TUN MTU","MTU",d.tunMTU||"","number",'min="1280" max="1500"');
  for(const ep of d.endpoints||[]){const port=String(ep.address).split(":").at(-1);out+=inp("endpointPort:"+ep.transport,ep.transport+" individual port",ep.transport+" پورت اختصاصی",port,"number",'min="1" max="65535"')}
 }else {
  out+=inp("targetHost","Foreign backend","مقصد خارجی",d.targetHost||"127.0.0.1")+chk("allowRemoteBackend","Approve non-loopback backend","تأیید مقصد غیرمحلی")+inp("listenHost","Control bind IP or auto","Bind کنترل",d.listenHost||"auto")+inp("publishHost","Published bind IP or auto","Bind ورودی",d.publishHost||"auto")+inp("connectTimeoutSec","Dial timeout","مهلت اتصال",d.connectTimeoutSec||10,"number",'min="1" max="120"')+inp("keepaliveSec","Dial keepalive","Keepalive",d.keepaliveSec||10,"number",'min="1" max="600"')+inp("udpPacketSize","Paired UDP packet size","اندازه بسته UDP",d.udpPacketSize||"","number",'min="512" max="9000"');
 }
 return out;
}
async function openEdit(t){
 const query="?family="+encodeURIComponent(t.family)+"&name="+encodeURIComponent(t.name);
 const modal=document.createElement("dialog");modal.className="advanced-dialog";modal.setAttribute("aria-label",l("Edit tunnel","ویرایش تانل"));document.body.append(modal);
 modal.addEventListener("close",()=>modal.remove());
 modal.innerHTML='<div class="modal-frame"><header class="modal-head"><div><h2>'+esc(l("Edit tunnel","ویرایش تانل"))+' · '+esc(t.name)+'</h2></div><button type="button" class="icon-btn" data-close>✕</button></header><div class="modal-body" data-content><p>'+esc(l("Loading…","در حال دریافت…"))+'</p></div></div>';
 modal.querySelector("[data-close]").onclick=()=>modal.close();
 modal.showModal();
 const holder=modal.querySelector("[data-content]");let d;
 try{d=await request("/api/config"+query)}catch(e){holder.textContent=e.message;return}
 if(t.family==="xdi"){holder.textContent=l("xDiRvs has no general CLI edit workflow. Manage the ICMP guard from the tunnel actions.","CLI برای xDiRvs ویرایش عمومی ندارد. محافظ ICMP را از عملیات تانل مدیریت کنید.");return}
 const native=t.family==="native"||t.family==="tun",server=d.role==="server";
 const actions=[["local",l("Local settings","تنظیمات محلی")],...(server||!native?[["paired",l("Paired settings / endpoints","تنظیمات مشترک / مسیرها")]]:[]),...(!server?[["import-pair",l("Import updated pairing","ورود لینک جدید")]]:[]),...(server?[["rotate",l("Rotate pairing identity","چرخش هویت اتصال")],["renew-cert",l("Renew TLS certificate","تمدید گواهی TLS")],...(native?[["revoke",l("Revoke and reissue client credential","لغو و صدور مجدد اعتبار کلاینت")]]:[])]:[])];
 holder.innerHTML='<form data-advanced-form>'+sel("action","Choose edit operation","نوع ویرایش",actions,actions[0][0])+'<p class="muted" data-note></p><div class="field-grid" data-fields></div><div class="form-footer"><button type="button" class="secondary" data-close>'+esc(l("Cancel","انصراف"))+'</button><button type="submit" class="primary">'+esc(l("Save selected tunnel","ذخیره تانل انتخابی"))+'</button></div><p role="status" data-result style="overflow-wrap:anywhere"></p></form>';
 const form=holder.querySelector("form"),selAction=form.elements.action,fields=form.querySelector("[data-fields]"),note=form.querySelector("[data-note]"),result=form.querySelector("[data-result]");
 form.dataset.family=t.family;
 form.querySelector("[data-close]").onclick=()=>modal.close();
 function render(){
  const a=selAction.value;result.replaceChildren();
  note.textContent=a==="local"?l("Only local settings change. Existing pairing remains.","فقط تنظیمات محلی تغییر می‌کند؛ لینک اتصال حفظ می‌شود."):l("Shared changes may interrupt this tunnel until the new pairing is imported. Other tunnels are not modified.","تغییر مشترک ممکن است تانل را تا ورود لینک جدید قطع کند؛ تانل‌های دیگر تغییر نمی‌کنند.");
  let h="";
  if(a==="local")h=localFields(d,t);
  if(a==="paired")h=pairedFields(d,t);
  if(a==="import-pair")h='<label class="full"><span>'+esc(l("New private pairing link","لینک خصوصی جدید"))+'</span><textarea rows="4" name="pairingLink" required dir="ltr"></textarea></label>'+fp()+chk("replaceCredentials","Explicitly replace old peer credentials if different","جایگزینی صریح اعتبار همتای قبلی در صورت تفاوت")+chk("usePairedPort","Use new paired port instead of local override","استفاده از پورت مشترک جدید به جای پورت محلی");
  if(a!=="local")h+=inp("confirmName","Type exact tunnel name to confirm","برای تأیید نام دقیق تانل", "", "text",'required');
  fields.innerHTML=h;
 }
 selAction.onchange=render;render();
 form.addEventListener("submit",async e=>{
  e.preventDefault();const button=form.querySelector('[type=submit]');button.disabled=true;result.textContent=l("Applying…","در حال اعمال…");
  let obj=formData(form);const action=obj.action;
  if(action==="paired" && obj.transport){delete obj.endpointPorts}
  try{
   await request("/api/edit",{...obj,family:t.family,name:t.name});
   result.textContent=l("Configuration saved.","تنظیمات ذخیره شد.");
   if(server&&action!=="local"){
    const newFamily=native&&action==="paired"&&obj.protocol?(obj.protocol==="tun"?"tun":"native"):t.family;
    const response=await request("/api/pair?family="+encodeURIComponent(newFamily)+"&name="+encodeURIComponent(t.name));
    const link=document.createElement("textarea");link.setAttribute("aria-label",l("New private pairing link","لینک خصوصی جدید"));link.readOnly=true;link.rows=4;link.dir="ltr";link.value=response.pairingLink||"";result.append(document.createElement("br"),link);
    const hash=document.createElement("p");hash.textContent="SHA-256: "+await pairHash(link.value,newFamily);result.append(hash)
   }
  }catch(err){result.textContent=err.message}finally{button.disabled=false}
 });
}
window.mekrovAdvanced={createFields,openEdit,formData,advancedBooleans,digestPair};
})();
