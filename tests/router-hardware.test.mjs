import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, writeFile, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { spawnSync } from 'node:child_process';
import { functionBody } from './helpers.mjs';

test('native telemetry resolves carrier, bridge leases and radios without disclosing station or wireless keys', async () => {
  const temp = await mkdtemp(join(tmpdir(), 'foxhole-hardware-'));
  try {
    const source = await readFile(new URL('../package/foxhole-openwrt-client/root/usr/share/foxhole/hardware.uc', import.meta.url), 'utf8');
    await writeFile(join(temp, 'hardware.uc'), source.replace(/from '(fs|uci|ubus)'/g, "from './$1.uc'"));
    await writeFile(join(temp, 'fs.uc'), `
export function readfile(path, limit) {
 const data = {
  '/etc/board.json': '{"network":{"wan":{"device":"wan"},"lan":{"ports":["lan1","lan2"]}}}',
  '/tmp/dhcp.leases': '0 00:11:22:33:44:55 10.0.0.10 pc *\\n1 00:11:22:33:44:66 10.0.0.11 expired *',
  '/sys/class/net/br-vpn/brforward': hexdec('00112233445501000000000000000000'),
  '/sys/class/net/lan1/brport/port_no': '0x1', '/sys/class/net/lan2/brport/port_no': '0x2',
  '/sys/class/net/wan/carrier': '1', '/sys/class/net/lan1/carrier': '1', '/sys/class/net/lan2/carrier': '0',
  '/sys/class/net/wan/speed': '1000', '/sys/class/net/lan1/speed': '100',
  '/sys/class/thermal/thermal_zone0/type': 'cpu-thermal', '/sys/class/thermal/thermal_zone0/temp': '45100'
 };
 return data[path];
};
export function glob(path) { return ['/sys/class/thermal/thermal_zone0']; };
export function stat(path) { if(index(path, '/brif/') >= 0 && index(path, '/br-vpn/') < 0) return null; return match(path, /\\/(wan|lan[12]|wlan0)$/) ? { type: 'directory' } : null; };
`);
    await writeFile(join(temp, 'uci.uc'), `
export function cursor() { return { foreach: (c,t,fn) => { fn({name:'wan',network:'uplink'}); fn({name:'lan', network:['clients']}); }, unload: () => {} }; };
`);
    await writeFile(join(temp, 'ubus.uc'), `
export function connect() {
 const values = {
  'system': {root:{total:100,used:73,free:27}},
  'network.interface': {interface:[
   {interface:'lan',up:true,device:'br-lan',l3_device:'br-lan','ipv4-address':[{address:'192.0.2.1'}]},
   {interface:'uplink',up:true,device:'wan',l3_device:'pppoe-wan',proto:'pppoe',uptime:120,'ipv4-address':[{address:'192.0.2.20'}]},
   {interface:'clients',up:true,device:'br-vpn',l3_device:'br-vpn',proto:'static','ipv4-address':[{address:'10.0.0.1'}]}]},
  'network.wireless': {radio0:{up:true, interfaces:[{ifname:'wlan0',config:{ssid:'Wi-Fi',encryption:'sae',key:'FIXTURE-NOT-RETURNED'}}]}},
  'hostapd.wlan0': {freq:5500,clients:{'FIXTURE-NOT-RETURNED':{assoc:true,signal:4294967246},
   'FIXTURE-NOT-RETURNED-2':{assoc:false,signal:-60}}},
 };
 return {call:(n,m,a) => values[n], disconnect:()=>{}};
};
`);
    const call = spawnSync('ucode', ['-e', `import * as hw from '${join(temp, 'hardware.uc')}'; print(sprintf('%J', hw.snapshot({wan:{device:'pppoe-wan',country:'DE'}})));`], { encoding:'utf8' });
    assert.equal(call.status, 0, call.stderr || String(call.error));
    assert.doesNotMatch(call.stdout, /FIXTURE-NOT-RETURNED|00:11:22/);
    const sample = JSON.parse(call.stdout);
    assert.equal(sample.schema, 1);
    assert.equal(sample.temperatureC, 45);
    assert.equal(sample.flashUsedPercent, 73);
    assert.equal(sample.dhcpClients, 1);
    assert.deepEqual(sample.ports.map(p => [p.id, p.connected, p.speedMbps, p.dhcpClients]), [
      ['wan', true, 1000, null], ['lan1', true, 100, 1], ['lan2', false, null, null],
    ]);
    assert.deepEqual([sample.ports[0].protocol, sample.ports[0].country, sample.ports[0].uptimeSeconds], ['pppoe','DE',120]);
    assert.deepEqual([sample.radios[0].ssid, sample.radios[0].encryption, sample.radios[0].band, sample.radios[0].signalDbm, sample.radios[0].clients], ['Wi-Fi','sae','5 GHz',-50,1]);
  } finally { await rm(temp,{recursive:true,force:true}); }
});

test('reboot is submitted exactly once after confirmation, authenticated revision and transaction checks', async () => {
  const rpc = await readFile(new URL('../package/foxhole-openwrt-client/root/usr/share/rpcd/ucode/foxhole.uc', import.meta.url), 'utf8');
  const reboot = functionBody(rpc, 'router_reboot').replace('system([', 'reboot_spy([');
  const result = spawnSync('ucode', ['-e', `
let allowed = true, busy = false, sent = 0;
function fail(reason) { die(reason); }
function session(request) { if (!allowed || request.args.token != 'valid') fail('unauthorized'); }
function locked(fn) { return fn(); }
function valid_revision(value) { if (type(value) != 'int' || value < 0) fail('revision_conflict'); return value; }
function state_record() { return {revision:12}; }
const engine_service = { update_locked: locked, guard_mutation: () => { if (busy) fail('busy'); } };
function reboot_spy(argv, timeout) {
  if (sprintf('%J', argv) != sprintf('%J',['/bin/ubus','call','system','reboot'])) die('wrong executable');
  sent++; return 0;
}
function reboot(request) ${reboot};
function rejected(args, expected) {
 try { reboot({args}); } catch (e) { if (e.message == expected && !sent) return true; }
 die('unexpected reboot or error');
}
let args = {token:'valid',revision:12,confirm:true};
rejected({...args,confirm:false},'invalid_settings');
rejected({...args,revision:11},'revision_conflict');
allowed = false; rejected(args,'unauthorized'); allowed = true;
busy = true; rejected(args,'busy'); busy = false;
if (reboot({args}).accepted != true || sent != 1) die('no reboot');
`], {encoding:'utf8'});
  assert.equal(result.status, 0, result.stderr || String(result.error));
});

test('compact telemetry leaves history unread and preserves the full default response', async () => {
  const rpc = await readFile(new URL('../package/foxhole-openwrt-client/root/usr/share/rpcd/ucode/foxhole.uc', import.meta.url), 'utf8');
  const body = functionBody(rpc, 'telemetry');
  const fixture = `
    let reads=0, hardware={snapshot: s=>({schema:1, ports:[]})}, history_store={read_preview: ()=>{reads++;return [1];}};
    function state_record(){return {};};
    function telemetry_sample(state){return {sample:{load:0,memory:{total:100}},runtime:{running:true}};};
    function telemetry(current_only) ${body};
    let slim=telemetry(true);
    if(reads || slim.hardware.schema!=1 || !slim.available || slim.history!=null || slim.runtime!=null) exit(2);
    let full=telemetry(false);
    if(reads!=1 || length(full.history)!=1 || !full.runtime.running || full.sample.load!=0) exit(3);
  `;
  const check=spawnSync(process.env.UCODE || 'ucode', ['-e',fixture], {encoding:'utf8'});
  assert.equal(check.status,0,check.stderr);
});
