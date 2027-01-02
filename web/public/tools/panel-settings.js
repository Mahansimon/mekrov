"use strict";
(() => {
  const fa=()=>document.documentElement.lang==="fa";
  const l=(en,ir)=>fa()?ir:en;
  async function request(path,data){
    const init={credentials:"same-origin",headers:{Accept:"application/json"}};
    if(data){init.method="POST";init.headers["Content-Type"]="application/json";init.headers["X-Mekrov-Request"]="1";init.body=JSON.stringify(data)}
    const response=await fetch(path,init);const json=await response.json();
    if(!response.ok)throw Error(json.error||"HTTP "+response.status);return json;
  }
  const element=(tag,cls,text)=>{const el=document.createElement(tag);if(cls)el.className=cls;if(text!==undefined)el.textContent=text;return el};
  const field=(label,type,placeholder)=>{const wrapper=element("label","");const span=element("span","",label);const input=element("input","");input.type=type;if(placeholder)input.placeholder=placeholder;input.required=true;wrapper.append(span,input);return {wrapper,input}};
  function mount(el){
    if(!el)return;
    const token=Symbol();el._selfToken=token;el.replaceChildren();
    const card=element("section","card");const head=element("h3","",l("Web panel administration","مدیریت پنل وب"));const info=element("p","muted",l("Loading local panel…","در حال دریافت اطلاعات پنل…"));
    const desc=element("p","muted",l("Initial installation is done securely from CLI option 16. These actions affect only this panel, not the tunnel services.","نصب اولیه از گزینهٔ ۱۶ CLI انجام می‌شود. این عملیات فقط روی پنل اثر می‌گذارند، نه سرویس‌های تانل."));
    card.append(head,desc,info);
    const form=element("form","");
    const selection=field(l("Action","عملیات"),"text");const select=element("select","");selection.wrapper.replaceChild(select,selection.input);
    for(const [key,en,ir] of [["password","Change password","تغییر رمز"],["port","Change panel port","تغییر پورت پنل"],["restart","Restart panel","راه‌اندازی مجدد پنل"],["remove","Remove panel","حذف پنل"]]){const opt=element("option","",l(en,ir));opt.value=key;select.append(opt)}
    const pw=field(l("Current administrator password","رمز فعلی مدیر"),"password");pw.input.autocomplete="current-password";
    const next=field(l("New password (min. 16 characters, strong)","رمز جدید (حداقل ۱۶ کاراکتر قوی)"),"password");next.input.autocomplete="new-password";next.input.minLength=16;
    const repeat=field(l("Repeat new password","تکرار رمز جدید"),"password");repeat.input.autocomplete="new-password";
    const port=field(l("New TCP port (1024—65535)","پورت جدید TCP (۱۰۲۴ تا ۶۵۵۳۵)"),"number");port.input.min=1024;port.input.max=65535;
    const confirm=field(l("Type confirmation exactly","عبارت تأیید را دقیق وارد کنید"),"text");
    const text=element("p","muted");const out=element("p","");out.setAttribute("role","status");out.style.overflowWrap="anywhere";
    const submit=element("button","primary",l("Confirm operation","تأیید عملیات"));submit.type="submit";
    form.append(selection.wrapper,pw.wrapper,next.wrapper,repeat.wrapper,port.wrapper,text,confirm.wrapper,submit,out);card.append(form);el.append(card);
    let hideTimer;
    const clearOutput=()=>{clearTimeout(hideTimer);out.replaceChildren()};
    const words={password:"CHANGE PASSWORD",port:"CHANGE PORT",restart:"RESTART WEB PANEL",remove:"REMOVE WEB PANEL"};
    function update(){
      let action=select.value;
      for(const [entry,show] of [[next,action==="password"],[repeat,action==="password"],[port,action==="port"],[confirm,action!=="reveal"]]){entry.wrapper.hidden=!show;entry.input.disabled=!show}
      confirm.input.value="";confirm.input.placeholder=words[action]||"";
      text.textContent=action==="remove"?l("This removes your web access and credentials. Existing tunnels will remain unchanged. You can reinstall from CLI 16.","دسترسی وب و اطلاعات ورود حذف می‌شود. تانل‌ها بدون تغییر می‌مانند. نصب دوباره از CLI گزینهٔ ۱۶ ممکن است."):action==="port"?l("Your browser will lose its connection. Open the new HTTPS URL; if startup fails, the previous port is restored.","ارتباط مرورگر قطع می‌شود. آدرس HTTPS جدید را باز کنید؛ در صورت شکست راه‌اندازی، پورت قبلی بازمی‌گردد."):action==="password"?l("All current web sessions end. Sign in with the new password.","همهٔ نشست‌های فعلی پایان می‌یابند؛ با رمز جدید وارد شوید."):action==="restart"?l("Only the web panel will restart.","فقط پنل وب راه‌اندازی مجدد می‌شود."):l("The password is displayed only briefly after re-authentication.","رمز پس از تأیید مجدد برای مدت کوتاهی نشان داده می‌شود.");
      clearOutput();
    }
    select.addEventListener("change",update);update();
    request("/api/panel-info").then(data=>{
      if(el._selfToken!==token)return;
      info.replaceChildren(element("strong","",data.demo?l("DEMO — sample configuration","دمو — تنظیمات نمونه"):l("Panel installed","پنل نصب است")),element("br"),element("span","",data.url),element("br"),element("small","",l("Certificate SHA-256: ","اثر انگشت گواهی SHA-256: ")+data.fingerprint));info.style.overflowWrap="anywhere";
    }).catch(e=>{info.textContent=e.message;submit.disabled=true});
    form.addEventListener("submit",async e=>{
      e.preventDefault();clearOutput();submit.disabled=true;const action=select.value;
      const body={action,currentPassword:pw.input.value,newPassword:next.input.disabled?"":next.input.value,repeatPassword:repeat.input.disabled?"":repeat.input.value,port:port.input.disabled?0:Number(port.input.value),confirm:confirm.input.disabled?"":confirm.input.value};
      try{
        const data=await request("/api/panel-action",body);
        if(data.password){out.textContent=data.password;hideTimer=setTimeout(clearOutput,15000)}
        else if(data.simulated)out.textContent=l("Demo: no real server settings changed.","دمو: هیچ تنظیمی در سرور واقعی تغییر نکرد.");
        else if(data.changed){out.textContent=l("Password changed. Sign in again.","رمز تغییر کرد. دوباره وارد شوید.");setTimeout(()=>location.reload(),1500)}
        else if(data.queued){out.textContent=l("Maintenance queued; not yet confirmed. ","عملیات در صف اجراست و هنوز تأیید نشده. ")+(data.nextURL?l("New URL: ","آدرس جدید: ")+data.nextURL:l("Check panel access again shortly.","کمی بعد دسترسی پنل را بررسی کنید."));if(data.nextURL){const link=element("a","",data.nextURL);link.href=data.nextURL;link.rel="noopener noreferrer";out.append(element("br"),link)}}
        else out.textContent=l("Received result.","نتیجه دریافت شد.");
      }catch(err){out.textContent=err.message}finally{pw.input.value="";next.input.value="";repeat.input.value="";submit.disabled=false}
    });
  }
  window.mekrovPanelSettings={mount};
})();
