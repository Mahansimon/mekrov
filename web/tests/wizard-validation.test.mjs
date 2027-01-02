import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {validTunnelName,tunnelNameError,validServerHost} from '../src/data/wizardValidation.ts';
const backend=readFileSync(new URL('../../src/config.go',import.meta.url),'utf8');
const goPattern=backend.match(/var safeName = regexp\.MustCompile\(`([^`]+)`\)/)?.[1];
assert.ok(goPattern,'CLI name expression not found');
const cli=new RegExp(goPattern);
test('exact case-sensitive CLI name limits, including reported Repoz',()=>{
 const good=['Repoz','repoZ','a','0','Name_with-underscore','x'.repeat(48)];
 const bad=['','_name','-name','.name','../Repoz','name/x','bad.name','نام','a b','a'.repeat(49),'Repoz\n','Repoz\r'];
 for(const name of good){assert.equal(validTunnelName(name),true,name);assert.equal(cli.exec(name)?.[0],name);}
 for(const name of bad){assert.equal(validTunnelName(name),false,name);assert.notEqual(cli.exec(name)?.[0],name);}
});
test('collision inventory exact names, no rewriting',()=>{
 assert.equal(tunnelNameError('Repoz',['repoz'],'fa'),'');
 assert.match(tunnelNameError('Repoz',['Repoz'],'en'),/already in use/);
 assert.match(tunnelNameError('Repoz',['Repoz'],'fa'),/قبلاً/);
 assert.match(tunnelNameError('bad/name',[],'fa'),/۴۸/);
});
test('server addresses are separate validation, CLI-compatible syntax',()=>{
 for(const addr of ['192.0.2.1','198.51.100.24','example.com','localhost','my-server.Example.','::1','2001:db8::1','fe80::1%eth0'])assert.equal(validServerHost(addr),true,addr);
 for(const addr of ['','http://example.com','example.com:9010','abc..def','-bad','name_foo','a/b','a\\b','a\n'])assert.equal(validServerHost(addr),false,addr);
});
