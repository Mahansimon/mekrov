import type {Language} from "./model";

// Keep this exact expression in step with src/config.go safeName. Names are
// case-sensitive service identifiers; never lowercase or otherwise rewrite them.
export const validTunnelName=(name:string)=>/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$/.exec(name)?.[0]===name;
export const tunnelNameHint=(lang:Language)=>lang==="fa"
 ? "۱ تا ۴۸ حرف انگلیسی بزرگ یا کوچک، عدد، خط تیره یا زیرخط؛ با حرف یا عدد شروع شود."
 : "1–48 letters (A–Z/a–z), digits, hyphens or underscores; start with a letter or digit.";
export function tunnelNameError(name:string,ids:readonly string[],lang:Language){
 if(!name)return lang==="fa"?"نام تانل را وارد کنید.":"Enter a tunnel name.";
 if(!validTunnelName(name))return tunnelNameHint(lang);
 if(ids.includes(name))return lang==="fa"?"این نام قبلاً برای یک تانل استفاده شده است. نام دیگری وارد کنید.":"This name is already in use. Choose a different name.";
 return "";
}
// Equivalent to the CLI's DNS-label syntax. Literal IPv6 is checked with the
// URL parser; zone IDs accepted by netip are stripped only for syntax checking.
// This is an early form hint; final engine/backend validation remains mandatory.
export function validServerHost(host:string){
 if(!host||host.length>253||/[\/\\\u0000]/.test(host))return false;
 if(host.includes(":")){
  const [addr,zone,...rest]=host.split("%");
  if(rest.length||zone==="")return false;
  try {return new URL(`http://[${addr}]/`).hostname.startsWith("[")} catch{return false}
 }
 return host.replace(/\.$/,"").split(".").every(label=>/^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$/.exec(label)?.[0]===label);
}
export const serverHostHint=(lang:Language)=>lang==="fa"?"نشانی معتبر سرور (IP یا نام دامنه، بدون پورت و http) را وارد کنید.":"Enter a valid server IP or hostname, without a port or http://.";
