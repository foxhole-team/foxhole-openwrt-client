'use strict';
import * as fs from 'fs';
import * as registry from '/usr/share/foxhole/engine-registry.uc';
import * as engines from '/usr/share/foxhole/engine-model.uc';
import * as store from '/usr/share/foxhole/private-store.uc';
function fail() { die('FACTORY_ENGINE_REGISTRATION_REFUSED\n'); };
const cfg='/tmp/foxhole-ram-stage-boot-v1/adapters/factory/factory.json';
let st=fs.lstat(cfg);
if(fs.stat('/proc/self')?.uid!=0||length(ARGV)||st?.type!='file'||st.uid!=0||st.nlink!=1||(st.mode&0o022)||st.size<1||st.size>16384)fail();
let expected=json(fs.readfile(cfg,16385)).engine;
if(expected?.id!='hysteria2'||expected.storage!='RAM'||expected.architecture!='aarch64_cortex-a53')fail();
store.directory('/etc/foxhole');
let lock=fs.open('/etc/foxhole/engine.lock','a+',0o600);
if(!lock||!lock.lock('xn')||!store.file_metadata(fs.lstat('/etc/foxhole/engine.lock')))fail();
function verify() {
 let current=registry.catalog(), matching=filter(current.value.entries,row=>row.id==expected.id&&row.storage==expected.storage&&
  row.architecture==expected.architecture&&row.manifestSha256==expected.manifestSha256);
 if(length(matching)!=1||length(keys(matching[0]))!=length(keys(expected)))fail();
 for(let key in keys(expected))if(matching[0][key]!=expected[key])fail();
 registry.verify_slot(matching[0]);registry.running_executable(matching[0]);
 let old=registry.read(), selected=engines.selected(old,expected.id);
 if(selected?.manifestSha256==expected.manifestSha256)return;
 if(old.revision!=0||length(old.slots)||length(old.selected))fail();
 registry.write(engines.commit(old,matching,[],0));
 let actual=engines.selected(registry.read(),expected.id);
 if(actual?.manifestSha256!=expected.manifestSha256)fail();registry.verify_slot(actual);registry.running_executable(actual);
};
try{verify();}catch(err){lock.lock('u');lock.close();die(err);}
lock.lock('u');lock.close();
