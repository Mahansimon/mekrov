export type Language="en"|"fa";
export type Theme="night"|"dawn";
export type TunnelState="connected"|"registered"|"waiting"|"stopped"|"disconnected"|"unknown";
export type Family="native"|"frp"|"tun"|"xdi";
export type Route="host"|"networks"|"overview"|"tunnels"|"test"|"port"|"logs"|"backup"|"updates"|"settings";
export interface Tunnel{
  id:string;family:Family;label:string;host:string;port:number;control:number;state:TunnelState;role:"server"|"client";
  down:number|null;up:number|null;rtt:number|null;sessions:number|null;capacity:number|null;slots?:number|null;backendPort?:number;protocol?:string;mode?:string;profile?:string;issue?:string;
}
export interface Snapshot {sample:boolean;live?:boolean;host:string;version:string;uptime:string;cpu:number|null;ram:number|null;ramText:string;tunnels:Tunnel[]}
export const demo:Snapshot={
 sample:true,host:"192.0.2.18",version:"0.2.25",uptime:"6d 14h",cpu:19,ram:38,ramText:"1.52 / 4 GB",
 tunnels:[
  {id:"north-pass",family:"native",label:"Mekrov TCP",host:"198.51.100.24",port:2053,control:9010,state:"connected",role:"server",down:142.8,up:21.4,rtt:96,sessions:864,capacity:2500},
  {id:"granite-edge",family:"native",label:"Ethernet",host:"203.0.113.42",port:443,control:5050,state:"connected",role:"server",down:43.6,up:8.2,rtt:118,sessions:304,capacity:1024},
  {id:"pine-route",family:"frp",label:"FRP QUIC / TCP",host:"198.51.100.86",port:8080,control:3001,state:"registered",role:"client",down:null,up:null,rtt:null,sessions:null,capacity:null},
  {id:"east-ridge",family:"xdi",label:"ICMP xDiRvs",host:"203.0.113.51",port:5353,control:28042,state:"disconnected",role:"client",down:null,up:null,rtt:null,sessions:null,capacity:null},
  {id:"snowline",family:"tun",label:"TUN Network",host:"192.0.2.36",port:8443,control:8444,state:"stopped",role:"server",down:null,up:null,rtt:null,sessions:null,capacity:null}
 ]
};
export const families:Record<Family,string>={native:"Mekrov",frp:"FRP",tun:"TUN",xdi:"xDiRvs"};
export const states:TunnelState[]=["connected","registered","waiting","stopped","disconnected"];
export const testModes=["Mekrov TCP / TCP","TCP/TLS / TCP","WSS / TCP","HTTP/2 / TCP","HTTP/3 / TCP","QUIC / TCP","QUIC Datagram / UDP","KCP+FEC / TCP","KCP Lite / TCP","DTLS / UDP","FRP TCP / TCP","FRP QUIC / TCP","FRP KCP / TCP","FRP TCP / UDP","FRP QUIC / UDP","FRP KCP / UDP","Mekrov TCP / UDP","TCP/TLS / UDP","WSS / UDP","HTTP/2 / UDP","HTTP/3 / UDP","QUIC / UDP","QUIC Datagram / TCP","KCP+FEC / UDP","KCP Lite / UDP","Ethernet / TCP","xDiRvs / TCP"];
