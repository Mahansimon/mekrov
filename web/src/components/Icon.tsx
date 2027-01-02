import type {ReactNode} from "react";
export type IconName="mountain"|"overview"|"tunnels"|"test"|"port"|"logs"|"backup"|"updates"|"settings"|"search"|"sun"|"moon"|"plus"|"arrow"|"chevron"|"close"|"check"|"cpu"|"memory"|"clock"|"down"|"up"|"bolt"|"shield"|"more"|"server"|"alert"|"pause"|"file"|"globe";
const paths:Record<IconName,ReactNode>={
 mountain:<><path d="M2 19 9 5l4 7 3-5 6 12"/><path d="m6.8 9.5 2.2 2 2.3-2.1M14 11l2 2 2-1.6M3 19h18"/></>,
 overview:<><path d="M3 19 8 7l4 4 4-7 5 15M3 19h18"/><path d="m6 13 3 2 3-4m2 3 2-3 3 4"/><circle cx="8" cy="7" r="1.2"/><circle cx="16" cy="4" r="1.2"/></>,
 tunnels:<><path d="M3 19v-6a9 9 0 0 1 18 0v6M7 19v-6a5 5 0 0 1 10 0v6M2 19h20"/><path d="M12 14v4"/></>,
 test:<><path d="M3 13h4l3-7 4 13 3-7h4"/><path d="M3 5h4M17 19h4"/></>,
 port:<><rect x="4" y="5" width="16" height="14" rx="2"/><path d="M7 9h2m3 0h2m3 0h.1M8 15h8M12 15v4"/></>,
 logs:<><rect x="5" y="3" width="14" height="18" rx="2"/><path d="M8 8h8M8 12h8M8 16h5"/></>,
 backup:<><path d="m3 7 9-4 9 4-9 4zM3 7v11l9 4 9-4V7M12 11v11"/><path d="M8 5l9 4"/></>,
 updates:<><path d="M20 11a8 8 0 0 0-13.7-5.7L3 8m0-5v5h5M4 13a8 8 0 0 0 13.7 5.7L21 16m0 5v-5h-5"/></>,
 settings:<><path d="M4 6h16M4 12h16M4 18h16"/><circle cx="9" cy="6" r="2"/><circle cx="15" cy="12" r="2"/><circle cx="10" cy="18" r="2"/></>,
 search:<><circle cx="10.5" cy="10.5" r="6.5"/><path d="m16 16 5 5"/></>,
 sun:<><circle cx="12" cy="12" r="4"/><path d="M12 2v3M12 19v3M2 12h3M19 12h3M5 5l2 2m10 10 2 2M19 5l-2 2M5 19l2-2"/></>,
 moon:<path d="M20 15.5A9 9 0 0 1 8.5 4 9 9 0 1 0 20 15.5Z"/>,
 plus:<path d="M12 4v16M4 12h16"/>,arrow:<path d="M3 12h17m-6-6 6 6-6 6"/>,chevron:<path d="m9 6 6 6-6 6"/>,close:<path d="m6 6 12 12M18 6 6 18"/>,check:<path d="m4 12 5 5 11-11"/>,
 cpu:<><rect x="5" y="5" width="14" height="14" rx="2"/><rect x="9" y="9" width="6" height="6"/><path d="M9 2v3m6-3v3M9 19v3m6-3v3M2 9h3m-3 6h3M19 9h3m-3 6h3"/></>,
 memory:<><rect x="3" y="6" width="18" height="11" rx="2"/><path d="M6 17v3m4-3v3m4-3v3m4-3v3M7 10v3m5-3v3m5-3v3"/></>,
 clock:<><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/></>,
 down:<path d="M12 3v17m-6-6 6 6 6-6"/>,up:<path d="M12 21V4m-6 6 6-6 6 6"/>,
 bolt:<path d="m13 2-9 12h7l-1 8 10-12h-7z"/>,shield:<><path d="m12 2 8 3v6c0 5-4 8.5-8 11-4-2.5-8-6-8-11V5z"/><path d="m8 12 3 3 5-6"/></>,
 more:<><circle cx="5" cy="12" r="1"/><circle cx="12" cy="12" r="1"/><circle cx="19" cy="12" r="1"/></>,
 server:<><rect x="3" y="3" width="18" height="8" rx="2"/><rect x="3" y="13" width="18" height="8" rx="2"/><path d="M7 7h.01M7 17h.01M11 7h6M11 17h6"/></>,
 alert:<><path d="M12 3 2 20h20zM12 9v5m0 3h.01"/></>,pause:<path d="M8 4v16m8-16v16"/>,
 file:<><path d="M5 3h9l5 5v13H5zM14 3v6h5M8 13h8M8 17h6"/></>,
 globe:<><circle cx="12" cy="12" r="9"/><ellipse cx="12" cy="12" rx="4" ry="9"/><path d="M3 12h18M5 7h14M5 17h14"/></>
};
export function Icon({name,size=20}:{name:IconName,size?:number}){return <svg aria-hidden="true" width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.65" strokeLinecap="round" strokeLinejoin="round">{paths[name]}</svg>}
export function Mark(){return <svg className="brand-mark" viewBox="0 0 48 48" aria-hidden="true"><rect className="mark-tile" width="48" height="48" rx="13"/><path className="mark-peak" d="M7 34 19 10l7 14 6-10 9 20"/><path className="mark-path" d="M7 34h10l4-8 5 8h15"/><circle className="mark-sun" cx="35" cy="9" r="3"/></svg>}
