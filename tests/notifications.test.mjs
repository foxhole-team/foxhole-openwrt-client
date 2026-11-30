import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import { read, panelRoot, functionBody } from './helpers.mjs';

const source = await read(`${panelRoot}/app.js`);
function harness() {
  const notices = [];
  const context = vm.createContext({
    token: 'fixture', pinSetupRequired: false,
    state: { runtime: {}, servers: [{ id: 'one', name: 'VPN SERVER 01' }] },
    runtimeNoticeKey: null, VPN_NOTICE_TIMEOUT: 12000,
    t: (key, values) => values ? { key, values } : key,
    errorText: (error) => error.code,
    toast: (message, kind, duration, oneLine) =>
      notices.push({ message, kind, duration, oneLine })
  });
  vm.runInContext(`function renderRuntimeNotice() ${functionBody(source, 'renderRuntimeNotice')}`, context);
  return {
    notices,
    update(runtime) {
      context.state.runtime = runtime;
      vm.runInContext('renderRuntimeNotice()', context);
    }
  };
}

const connected = { phase: 'connected', connected: true,
  activeServerId: 'one', desiredServerId: 'one', since: 100 };

test('connection notice replaces the persistent progress notice immediately', () => {
  const h = harness();
  const connecting = { phase: 'connecting', connected: false, desiredServerId: 'one' };
  h.update(connecting);
  h.update(connecting);
  h.update(connected);
  h.update({ ...connected, country: 'NL' });
  assert.deepEqual(h.notices, [
    { message: 'dashboard.runtime_connecting', kind: 'info', duration: 0, oneLine: true },
    { message: 'server.connected_notice', kind: 'success', duration: 12000, oneLine: true }
  ]);
});

test('the next connection receives its own notice', () => {
  const h = harness();
  h.update(connected);
  h.update({ phase: 'disconnected', connected: false });
  h.update({ ...connected, since: 200 });
  assert.equal(h.notices.length, 3);
  assert.equal(h.notices[1].message, 'dashboard.runtime_disconnected');
  assert.equal(h.notices[2].message, 'server.connected_notice');
});

test('an old runtime error is quiet on entry but a new failure is announced', () => {
  const h = harness();
  const error = { phase: 'error', connected: false, error: 'runtime_failed' };
  h.update(error);
  h.update(error);
  assert.equal(h.notices.length, 0);
  h.update(connected);
  h.update(error);
  assert.equal(h.notices.length, 2);
  assert.equal(h.notices[1].kind, 'error');
});
