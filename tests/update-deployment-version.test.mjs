import assert from 'node:assert/strict';
import test from 'node:test';
import vm from 'node:vm';
import { read, packageRoot, functionBody, plain } from './helpers.mjs';

const source = await read(`${packageRoot}/root/usr/share/foxhole/update-service.uc`);
function fixture({ ramSelected = false, failure = false } = {}) {
  let reads = 0;
  const scope = vm.createContext({
    ram_selected: () => ramSelected,
    ram: { deployment: () => ({ storage: 'RAM', version: '1.0.8-r2', generation: 'retained' }) },
    current_version: () => { reads++; if (failure) throw Error('invalid installed identity'); return '1.0.8-r2'; }
  });
  vm.runInContext(`function deployment() ${functionBody(source, 'deployment')}`, scope);
  return { read: () => plain(scope.deployment()), reads: () => reads };
}
test('FLASH status reports the verified installed package version', () => {
  const value = fixture();
  assert.deepEqual(value.read(), { storage: 'FLASH', version: '1.0.8-r2' });
  assert.equal(value.reads(), 1);
});
test('FLASH status keeps an unavailable version honest without breaking discovery', () => {
  const value = fixture({ failure: true });
  assert.deepEqual(value.read(), { storage: 'FLASH', version: null });
  assert.equal(value.reads(), 1);
});
test('RAM status retains its own generation and never reads a FLASH identity', () => {
  const value = fixture({ ramSelected: true });
  assert.deepEqual(value.read(), { storage: 'RAM', version: '1.0.8-r2', generation: 'retained' });
  assert.equal(value.reads(), 0);
});

test('FLASH ahead of a verified public package reports current without obtaining an unpublished rollback',()=>{
 function run(failure=null, comparison='>'){
  const state={revision:3,availability:'NOT_CHECKED'}, stages=[],files=[];
  const fail=error=>{throw Error(error)};
  const context=vm.createContext({
   require_authorized(){},clear_previous_staging(){},store:{directory(){}},progress:(_,stage)=>stages.push(stage),
   current_version:()=>{if(failure==='target')fail('UNSUPPORTED_TARGET');return '1.0.9-r1';},
   native:{prepare_keys:()=>({}),target:()=>({}),policy:()=>({releaseTag:'v1.0.9'}),
    latest:()=>{if(failure==='network')fail('RELEASE_UNAVAILABLE');return {tag_name:'v1.0.8'};},
    base_index:(tag)=>{files.push(tag);if(failure==='signature')fail('PACKAGE_VERIFICATION_FAILED');assert.equal(tag,'v1.0.8');return {row:{version:'1.0.8-r2'}};},
    base:()=>assert.fail('low-space router must not download an archive'),compare:()=>comparison},
   core_updates:{recent_current:()=>null,check:()=>{if(failure==='legacy')fail('UNSUPPORTED_TARGET');return null;}},
   reason:e=>e.message,model:{fail},registry:{read:()=>[]},current_state:()=>state,context:()=>({}),
   resources(){fail('NO_SPACE');},BASE_PREFLIGHT:{},transaction:fn=>fn(),index:(a,v)=>a.indexOf(v),length:a=>a.length,authorized:()=>true,
   same:()=>true,binding:x=>x,write(){},STATE:'state',wall:()=>123,
  });
  vm.runInContext(`function perform_check(job) ${functionBody(source,'perform_check')}`,context);
  return {state,files,stages,check:()=>context.perform_check({jobId:'fixture',automatic:false})};
 }
 const ok=run();ok.check();assert.deepEqual(ok.files,['v1.0.8']);
 assert.equal(ok.state.availability,'CURRENT');assert.equal(ok.state.availableVersion,'1.0.9-r1');
 assert.equal(ok.state.candidate,null);assert.equal(ok.stages.at(-1),'SUCCEEDED');
 const newer=run(null,'<');assert.throws(newer.check,/NO_SPACE/);assert.deepEqual(newer.files,['v1.0.8']);
 const legacy=run('legacy');legacy.check();assert.equal(legacy.state.availability,'CURRENT');
 assert.equal(legacy.state.coreAvailability,'UNKNOWN');assert.equal(legacy.state.coreCheckFailure,'UNSUPPORTED_TARGET');
 for(const [failure,cause] of [['target','UNSUPPORTED_TARGET'],['signature','PACKAGE_VERIFICATION_FAILED'],['network','RELEASE_UNAVAILABLE']]){
  const f=run(failure);assert.throws(f.check,new RegExp(cause));assert.notEqual(f.state.availability,'CURRENT');
 }
});

test('release asset downloads are restricted to the matching published asset from GitHub', async () => {
 const native = await read(`${packageRoot}/root/usr/share/foxhole/update-native.uc`);
 const fail = reason => { throw Error(reason); };
 const origin = 'https://github.com/foxhole-team/foxhole-openwrt-client/releases/download/';
 const endpoint = 'https://api.github.com/repos/foxhole-team/foxhole-openwrt-client/releases/';
 const asset = { id: 20, state: 'uploaded', name: 'base.adb', size: 512,
   url: endpoint + 'assets/20', browser_download_url: origin + 'v1.0.20/base.adb' };
 const release = { id: 10, url: endpoint + '10', tag_name: 'v1.0.20', assets: [asset] };
 const requested=[];
 const scope = vm.createContext({ guard: { release_tag: document => document.tag_name, fail },
   ram_metadata: { integer: Number.isSafeInteger }, type: value => Array.isArray(value) ? 'array' : typeof value,
   length: value => value.length, filter: (rows, fn) => rows.filter(fn),
   fetch: (url, size) => { requested.push([url,size]); return '/fixture/index'; },
   fs: { lstat: () => ({size:512}) } });
 vm.runInContext(`function release_asset(repository,release,name,maximum) ${functionBody(native,'release_asset')}`,scope);
 const run = value => scope.release_asset('foxhole-openwrt-client',value,'base.adb',1048576);
 assert.equal(run(release),'/fixture/index');
 for (const assets of [[asset,asset],[{...asset,id:0}],[{...asset,state:'new'}],
  [{...asset,url:'https://example.com/assets/20'}],[{...asset,browser_download_url:origin+'v1.0.19/base.adb'}]]) {
  assert.throws(() => run({...release,assets}), /RELEASE_UNAVAILABLE/);
 }
 assert.deepEqual(requested,[[endpoint+'assets/20',512]]);
});
