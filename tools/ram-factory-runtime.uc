'use strict';
import * as fs from 'fs';
import * as digest from 'digest';

// This file executes from the verified native carrier after its complete inventory was checked.
const STAGE='/tmp/foxhole-ram-stage-boot-v1';
const DIR=STAGE+'/adapters/factory';
const TUN=STAGE+'/root/lib/modules/6.12.94/tun.ko';
function fail() { die('FACTORY_RAM_RUNTIME_REFUSED\n'); };
function read(path,max) {
 let before=fs.lstat(path);if(before?.type!='file'||before.uid!=0||before.nlink!=1||(before.mode&0o022)||before.size<1||before.size>max)fail();
 let text=fs.readfile(path,max+1),after=fs.lstat(path);
 if(text==null||length(text)!=before.size||before.inode!=after?.inode||before.ctime!=after.ctime)fail();
 return text;
};
function command(argv,timeout) { if(system(argv,timeout)!=0)fail(); };
function kernel() {
 if(trim(read('/tmp/sysinfo/board_name',128))!='cudy,wr3000-v1'||
    trim(fs.readfile('/proc/sys/kernel/osrelease',256)||'')!='6.12.94')fail();
 let profile=json(read(DIR+'/factory.json',16384));
 if(profile.schema!=1||profile.board!='cudy,wr3000-v1'||profile.osRelease!='25.12.5'||profile.target!='mediatek/filogic'||
    profile.architecture!='aarch64_cortex-a53'||profile.kernelRelease!='6.12.94')fail();
 let data=read(TUN,2097152);if(digest.sha256(data)!=profile.tunSha256||index(data,'vermagic=6.12.94 ')<0)fail();
 if(!fs.lstat('/sys/module/tun'))command(['/sbin/insmod',TUN],10000);
 // devtmpfs/hotplug owns this device. Never replace an existing node.
 for(let i=0;i<20;i++){
  let dev=fs.stat('/dev/net/tun');
  if(fs.stat('/sys/module/tun')?.type=='directory'&&dev?.type=='char'&&dev.rdev.major==10&&dev.rdev.minor==200)return;
  if(sleep(100)!=true)fail();
 }
 fail();
};
function provision() {
 let config='/etc/config/foxhole', source=STAGE+'/root/etc/config/foxhole';
 if(!fs.lstat(config)) {
  let data=read(source,32768),handle=fs.open(config,'wxe',0o600);
  if(!handle||handle.write(data)!=length(data)||handle.flush()!=true)fail();
  handle.close();
 } else {
  // This is the user's persistent file on later boots.
  read(config,262144);
 }
 command(['/usr/bin/ucode',DIR+'/ram-factory-register.uc'],30000);
};
function management() {
 for(let i=0;i<20;i++){
  let p=fs.popen("ubus -t 2 list foxhole",'r'),rpc=p?p.read(128):null,rc=p?p.close():1;
  let proc=fs.popen("ubus -t 2 call service list '{\"name\":\"foxhole-mobile\"}'",'r'),result=proc?proc.read(8192):null,code=proc?proc.close():1;
  let services=null;try{if(code==0&&result)services=json(result);}catch(_){}
  let instances=services?.['foxhole-mobile']?.instances;
  if(rc==0&&trim(rpc||'')=='foxhole'&&type(instances)=='object') {
   for(let name in keys(instances))if(instances[name]?.running==true&&fs.lstat('/etc/foxhole/mobile.crt')?.type=='file')return;
  }
  if(sleep(500)!=true)fail();
 }
 fail();
};
if(fs.stat('/proc/self')?.uid!=0||length(ARGV)!=1)fail();
if(ARGV[0]=='kernel')kernel();
else if(ARGV[0]=='provision')provision();
else if(ARGV[0]=='management')management();
else fail();
