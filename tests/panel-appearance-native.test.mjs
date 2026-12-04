import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { functionBody, packageRoot, read } from './helpers.mjs';

// Only the data directory, session and lock are fixtures. Execute both production
// handlers in native ucode and reopen their file from a fresh process.
test('authenticated pairing visibility persists separately and stale writes preserve newer choices', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'foxhole-panel-appearance-'));
  try {
    const path = join(directory,'appearance.json'), model = join(directory, 'model.uc');
    const rpc = await read(packageRoot+'/root/usr/share/rpcd/ucode/foxhole.uc');
    const definitions = `
import * as fs from 'fs';
const APPEARANCE_PATH = '${path}';
const store = {read: (p, size) => fs.readfile(p, size), write: (p, raw) => fs.writefile(p, raw)};
function fail(code) { die(code); };
function session(request) { if(request.args.token != 'fixture') fail('unauthorized'); };
function locked(fn) { return fn(); };
function valid_revision(value) ${functionBody(rpc,'valid_revision')};
export function panel_appearance() ${functionBody(rpc,'panel_appearance')};
export function set_pairings_visibility(request) ${functionBody(rpc,'set_pairings_visibility')};
`;
    await writeFile(model,definitions);
    const open = (command, expected) => {
      const result = spawnSync('ucode',['-e',`import * as m from '${model}'; ${command}`],{encoding:'utf8'});
      assert.equal(result.status === 0,expected,result.stderr || String(result.error));
      return result.stdout.trim();
    };
    const set = (token,revision,hidden) => `print(sprintf('%J',m.set_pairings_visibility({args:{token:'${token}',revision:${revision},hidePairedDevices:${hidden}}})));`;
    const get = () => JSON.parse(open("print(sprintf('%J',m.panel_appearance()));",true));
    assert.deepEqual(get(),{revision:0,hidePairedDevices:false});
    open(set('denied',0,true),false); open(set('fixture',0,1),false);
    assert.deepEqual(get(),{revision:0,hidePairedDevices:false});
    assert.deepEqual(JSON.parse(open(set('fixture',0,true),true)),{revision:1,hidePairedDevices:true});
    const before = await readFile(path,'utf8');
    open(set('fixture',0,true),true); open(set('fixture',0,false),false);
    assert.equal(await readFile(path,'utf8'),before);
    assert.deepEqual(get(),{revision:1,hidePairedDevices:true});
    open(set('fixture',1,false),true); assert.deepEqual(get(),{revision:2,hidePairedDevices:false});
    await writeFile(path,'{"schema":1,"revision":"unexpected","hidePairedDevices":true}');
    open('m.panel_appearance();',false);
  } finally { await rm(directory,{recursive:true,force:true}); }
});
