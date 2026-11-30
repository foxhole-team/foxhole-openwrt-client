import assert from 'node:assert/strict';

export async function checkSettingsHelp(browser, origin) {
 const results=[];
 for (const mobile of [false,true]) {
  const page=await browser.newPage({viewport:{width:mobile?390:1280,height:850},isMobile:mobile,hasTouch:mobile,reducedMotion:'reduce'});
  try {
   const state={schema:1,revision:1,settings:{language:'ru',theme:mobile?'light':'dark',vpnServerEnabled:true},countries:[],devices:[],sites:[],
    servers:[{id:'demo-server',name:'Demo server',protocol:'hysteria2',endpoint:'example.invalid:443'}],
    clients:[{id:'demo-client',name:'Demo',deviceType:'smartphone'}]};
   const clientConfig=Array.from({length:15},(_,i)=>`key_${i}: fixture`).join('\n');
   const exported={name:'Demo',config:clientConfig,qrSvg:'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 25 25"><rect width="25" height="25"/></svg>'};
   const updates={schema:1,supported:true,routerId:'a'.repeat(64),revision:3,busy:false,availability:'AVAILABLE',currentVersion:'1.0.9-r2',
    availableVersion:'1.0.10-r1',lastCheckedAtUnixMs:Date.now(),failureReason:null,installedModules:[],activeOwnJob:null,lastOwnJob:null,activeAutomaticJob:null,
    autoUpdate:{enabled:false,intervalSeconds:86400,lastAttemptAtUnixMs:null,nextCheckAtUnixMs:null,suspendedReason:null}};
   const calls=[], delayed=new Map();
   const hold=action=>{
    let release; delayed.set(action,new Promise(done=>{release=done;}));
    return ()=>{delayed.delete(action);release();};
   };
   await page.route('**/cgi-bin/foxhole',async route=>{
    const {action,payload}=route.request().postDataJSON();calls.push({action,id:payload?.id});
    if(delayed.has(action))await delayed.get(action);
    const checkJob={schema:1,routerId:updates.routerId,jobId:'update-job-'+'b'.repeat(32),planId:null,operation:'CHECK',automatic:false,
     state:'SUCCEEDED',step:'COMPLETED',progressPercent:100,revision:updates.revision,failureReason:null,previousConnectionRestored:null};
    return route.fulfill({json:action==='unlock'?{token:'fixture',state}:action==='updates.status'?updates:action==='updates.check'?checkJob:action==='telemetry'?{available:true}:
     action==='pair.list'?{devices:[{id:'pair-'+'a'.repeat(32),name:'Demo',created:1}]}:
     action==='client.status'?{schema:1,revision:state.revision,clients:[{id:'demo-client',online:!mobile,traffic:{received:4096,sent:1024}}]}:
     action==='client.get'?{id:'demo-client',name:'Demo',export:exported}:
     action==='client.save'?{state,client:exported}:action==='device.list'?{devices:[]}:state});
   });
   await page.goto(origin+'/luci-static/resources/foxhole/shell.html');
   await page.locator('#pin-input').fill('123456');
   await page.locator('#app-shell').waitFor();
   const headings=page.locator('#dashboard .section-heading-toggle > [data-i18n]:not(.visually-hidden)');
   assert.deepEqual(await headings.allInnerTexts(),['СТАТУС РОУТЕРА','VPN-СЕРВЕРЫ','VPN-КЛИЕНТЫ']);
   assert.equal(await page.locator('.topbar [data-action="open-help"]').count(),0);
   const logo=await page.locator('.brand img').boundingBox();
   assert.equal(logo.width,mobile?26:30);
   assert.equal(await page.locator('.pin-brand').textContent(),'FOXHOLE OPENWRT');
   assert.equal(await page.locator('.brand > span').textContent(),'FOXHOLE OPENWRT');
   const brand = await page.locator('.brand .brand-platform').evaluate(n=>getComputedStyle(n).color);
   assert.equal(brand, mobile ? 'rgb(102, 84, 64)' : 'rgb(179, 179, 179)');
   assert.equal(await page.locator('.pin-brand .brand-platform').evaluate(n=>getComputedStyle(n).color),brand);
   const openSettings=()=>page.locator('[data-action="open-settings"]').click();
   const back=()=>page.locator('dialog[open] [data-modal-close]').click();
   const close=()=>page.locator('dialog[open] [data-modal-close]').click();
   for (const [section, view, label] of [
    ['servers','server-config','Добавить VPN-сервер'],
    ['clients','client-device','Добавить VPN-клиент']
   ]) {
    const header=page.locator(`section[aria-labelledby="${section}-heading"] .section-heading`);
    const toggle=header.locator('[data-section-toggle]');
    const plus=header.getByRole('button',{name:label,exact:true});
    const [arrowSize,plusSize]=await Promise.all([toggle.boundingBox(),plus.boundingBox()]);
    assert.deepEqual([plusSize.width,plusSize.height],[arrowSize.width,arrowSize.height]);
    assert.ok(Math.abs(plusSize.y-arrowSize.y)<1 && arrowSize.x>plusSize.x+plusSize.width);
    await toggle.click();
    assert.equal(await toggle.getAttribute('aria-expanded'),'false');
    await plus.click();
    await page.locator(`dialog[open] [data-modal-view="${view}"]`).waitFor();
    assert.equal(await toggle.getAttribute('aria-expanded'),'false');
    await close();
    await header.locator('[data-section-id]').click();
    assert.equal(await toggle.getAttribute('aria-expanded'),'true');
   }
   const chartMessage=page.locator('[data-chart-empty="wrt"]');
   await chartMessage.waitFor();
   assert.equal(await chartMessage.textContent(),'Загрузка данных');
   const loadingText=chartMessage.locator('span');
   const animationName=()=>loadingText.evaluate(node=>getComputedStyle(node).animationName);
   assert.equal(await animationName(),'none');
   await page.emulateMedia({reducedMotion:'no-preference'});
   assert.equal(await animationName(),'chart-text-wave');
   await page.emulateMedia({reducedMotion:'reduce'});
   await openSettings();
   const entry=page.locator('dialog[open] [data-settings-help-entry]');
   await entry.evaluate(async el => {
    const dialog = el.closest('dialog');
    await Promise.allSettled(dialog.getAnimations().map(animation => animation.finished));
   });
   const bounds=await entry.evaluate(e=>({w:e.offsetWidth,h:e.offsetHeight,right:e.getBoundingClientRect().right,
    end:e.closest('header').getBoundingClientRect().right}));
   assert.ok(bounds.w>=44 && bounds.h>=44);
   const dismiss = await page.locator('dialog[open] [data-modal-close]').boundingBox();
   assert.ok(dismiss.x >= bounds.right && bounds.end - dismiss.x - dismiss.width < 18);
   assert.equal(await entry.locator('use').getAttribute('href'),'#icon-question');
   assert.equal(await entry.evaluate(e=>getComputedStyle(e).borderTopWidth),'0px');
   assert.equal(await entry.locator('svg').evaluate(el=>getComputedStyle(el).width),'16px');
   const normalToggle = await page.locator('#local-rules').evaluate(e=>e.closest('.setting-row').getBoundingClientRect().height);
   await page.getByText('Блокировка при потере VPN соединения',{exact:true}).waitFor();
   await entry.click();
   const topic=page.locator('dialog [data-help-topic="profiles"]');
   const summary=topic.locator('summary');
   const open=()=>topic.evaluate(d=>d.open);
   const column=await topic.evaluate(d=>({width:d.getBoundingClientRect().width,
    total:d.parentElement.getBoundingClientRect().width,count:getComputedStyle(d.parentElement).gridTemplateColumns.split(' ').length}));
   assert.ok(column.count===1 && Math.abs(column.width-column.total)<1);
   assert.equal(await open(),false);
   if(mobile){
    await summary.tap();assert.equal(await open(),true);
    await summary.tap();assert.equal(await open(),false);
   }else{
    await summary.hover();assert.equal(await open(),true);
    await topic.locator('.help-topic-content').hover();assert.equal(await open(),true);
    const outside=page.locator('dialog .modal-header');
    await outside.hover();
    await page.waitForFunction(()=>!document.querySelector('details[data-help-topic="profiles"]').open);
    await summary.hover();await summary.click();await outside.hover();
    assert.equal(await open(),true,'Click pins the hover preview');
    await summary.click();assert.equal(await open(),false);
   }
   await summary.focus();await page.keyboard.press('Enter');assert.equal(await open(),true);
   await page.keyboard.press('Space');assert.equal(await open(),false);
   await back();assert.ok(await entry.evaluate(e=>document.activeElement===e));
   await page.locator('dialog [data-action="open-about"]').click();
   assert.equal(await entry.isVisible(),false);
   assert.equal(await page.locator('dialog [data-i18n="about.description"]').count(),0);
   await back();
   const updateGeometry = () => page.locator('dialog[open]').evaluate(dialog => {
    const bounds = dialog.getBoundingClientRect();
    const action = dialog.querySelector('[data-update-primary]').getBoundingClientRect();
    return [dialog.offsetHeight, Math.round(bounds.bottom - action.bottom)];
   });
   for(const [available, spaceBlocked] of [[true,false],[false,false],[false,true]]){
    if(!available){updates.availability='CURRENT';updates.availableVersion=updates.currentVersion;}
    updates.baseSpaceBlocked=spaceBlocked;
    const releaseCheck=hold('updates.check');
    await page.locator('dialog [data-action="open-updates"]').click();
    await page.getByText('Проверка обновлений',{exact:true}).waitFor();
    assert.equal(await page.locator('dialog .update-versions').count(),0);
    const loadingGeometry = await updateGeometry();
    releaseCheck();
    await page.locator('dialog .'+(available?'download-mark':'success-mark')).waitFor();
    const primary=page.locator('.modal-footer [data-update-primary]');
    const [resultHeight, resultInset] = await updateGeometry();
    assert.equal(resultHeight,loadingGeometry[0],'Update modal keeps its height');
    assert.ok(Math.abs(resultInset-loadingGeometry[1])<=1,'Update action stays pinned');
    assert.equal(await page.locator('dialog [data-update-space]').isVisible(),spaceBlocked);
    if(spaceBlocked) assert.equal(await page.locator('dialog .modal-stage').evaluate(node=>getComputedStyle(node).scrollbarWidth),'none');
    assert.equal(await primary.getAttribute('data-action'),available?'update-install':'update-check');
    assert.equal(await primary.evaluate(e=>getComputedStyle(e).borderTopColor===getComputedStyle(e).color),true);
    assert.equal(await page.locator('[data-update-detail] button').count(),0);
    const toggleHeight = await page.locator('[data-update-detail] .setting-row').evaluate(e=>e.getBoundingClientRect().height);
    assert.ok(Math.abs(toggleHeight-normalToggle)<2);
    const marks=page.locator('dialog .update-versions .is-update-available');
    assert.equal(await marks.count(),available?2:0);
    if(available){
     assert.deepEqual(await marks.allTextContents(),['Доступная версия','1.0.10-r1']);
     await page.waitForFunction(() => {
      const cells = document.querySelectorAll('dialog[open] .update-versions .is-update-available');
      return cells.length === 2 && [...cells].every(el => Boolean(getComputedStyle(el).color));
     });
     const colors=await marks.evaluateAll(nodes=>nodes.map(e=>getComputedStyle(e).color));
     const iconColor=await page.locator('dialog .download-mark').evaluate(e=>getComputedStyle(e).color);
     assert.equal(colors[0],mobile?'rgb(18, 95, 159)':'rgb(181, 181, 181)');
     assert.deepEqual(colors,[iconColor,iconColor]);
     await page.getByText('Требуется обновление ПО',{exact:true}).waitFor();
    }else assert.equal(await page.getByText('Требуется обновление ПО',{exact:true}).count(),0);
    await back();
   }
   await close();
   const boundsOfModal=()=>page.locator('dialog[open]').evaluate(async d=>{
    await new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve)));
    const surfaces=[d,d.querySelector('.modal-stage'),d.querySelector('.modal-panel')].filter(Boolean);
    await Promise.allSettled(surfaces.flatMap(node=>node.getAnimations()).filter(a=>a.effect?.getComputedTiming().endTime<Infinity).map(a=>a.finished));
    await new Promise(resolve=>requestAnimationFrame(resolve));
    return [d.offsetHeight,d.querySelector('.modal-stage').clientHeight,d.querySelector('.modal-footer').offsetHeight];
   });
   const pairsDone=hold('pair.list');
   await page.locator('[data-paired-phone-button]').click();
   const pairStatus=page.locator('[data-pairing-status]');
   await pairStatus.waitFor();assert.equal(await pairStatus.textContent(),'Загрузка');
   assert.equal(await pairStatus.evaluate(p=>p.classList.contains('foxhole-loading')),true);
   assert.equal(await page.locator('[data-pairing-list]').isVisible(),false);
   const listBounds=await boundsOfModal();pairsDone();
   await page.locator('[data-pairing-list] tbody tr').waitFor();
   assert.deepEqual(await boundsOfModal(),listBounds);
   await close();
   await page.locator('[data-action="open-client-control"] .entity-status').filter({hasText:mobile?'Неактивен':'Подключён'}).waitFor();
   await page.locator('[data-action="open-client-control"]').click();
   const lastConnection=page.locator('[data-client-last-connection]');
   if(mobile) assert.equal(await lastConnection.textContent(),'Подключался');
   else assert.match(await lastConnection.textContent(), /\d/);
   const profile=page.locator('dialog .modal-footer [data-action="manage-client"]');
   assert.equal(await profile.locator('use').getAttribute('href'),'#icon-eye');
   const profileDone=hold('client.get');await profile.click();
   await page.locator('[data-client-pending]').waitFor();
   assert.equal(await page.locator('[data-client-pending]').textContent(),'Загрузка');
   assert.equal(await page.locator('[data-client-form]').isVisible(),false);
   assert.equal(await page.locator('[data-client-result]').isVisible(),false);
   assert.equal(await page.locator('dialog [data-action="delete-client"]').isDisabled(),true);
   profileDone();
   await page.locator('[data-client-result]').waitFor();
   await page.locator('[data-client-qr] svg').waitFor();
   assert.equal(await page.locator('[data-client-pending]').isVisible(),false);
   assert.deepEqual(calls.filter(row=>row.action==='client.get'),[{action:'client.get',id:'demo-client'}]);
   await back();
   await close();
   const width=page.viewportSize().width;
   await page.setViewportSize({width,height:1000});
   await page.locator('.section-add-button[data-action="add-client"]').click();
   await page.locator('[data-client-name]').fill('Demo');
   await page.locator('[data-action="generate-client"]').click();
   await page.locator('[data-client-qr] svg').waitFor();
   const result=page.locator('[data-client-result]');
   assert.equal(await result.locator('.success-mark').count(),0);
   assert.equal(await result.locator('[data-client-config]').textContent(),clientConfig);
   const stage=page.locator('dialog[open] .modal-stage');
   const fullExport=()=>stage.evaluate(node=>{
    const stage=node.getBoundingClientRect(), qr=node.querySelector('.qr-frame').getBoundingClientRect();
    const pre=node.querySelector('pre'), config=pre.getBoundingClientRect();
    return qr.top>=stage.top && config.top>=qr.bottom && config.bottom<=stage.bottom &&
     node.scrollHeight===node.clientHeight && pre.scrollHeight===pre.clientHeight;
   });
   assert.ok(await fullExport(),'Tall viewport shows the entire QR code and config');
   await page.setViewportSize({width,height:520});
   await page.waitForFunction(()=>{
    const stage=document.querySelector('dialog[open] .modal-stage');
    return stage.scrollHeight>stage.clientHeight;
   });
   await stage.evaluate(node=>{node.scrollTop=node.scrollHeight;});
   assert.ok(await stage.evaluate(node=>node.querySelector('pre').getBoundingClientRect().bottom<=node.getBoundingClientRect().bottom));
   await close();
   await page.setViewportSize({width,height:850});
   await page.locator('[data-action="open-add"]').click();
   await page.locator('dialog [data-modal-manage]').click();
   const dialog=page.locator('dialog.view-network-management');
   const list=dialog.locator('[data-management-clients]');
   const refresh=dialog.locator('[data-action="refresh-profiles"]');
   state.clients=[]; state.revision++;
   await refresh.click();
   await dialog.locator('[data-network-tab="clients"]').click();
   const empty=list.locator('.is-entity-empty');
   await empty.waitFor();
   assert.equal(await empty.locator('use').getAttribute('href'),'#icon-info');
   assert.equal(await empty.locator('strong').textContent(),'Клиенты VPN еще не добавлены');
   assert.ok(await empty.evaluate(node=>{
    const bounds=node.getBoundingClientRect(), icon=node.querySelector('svg').getBoundingClientRect();
    const text=node.querySelector('strong').getBoundingClientRect();
    return Math.abs((icon.left+text.right)-(bounds.left+bounds.right))<=2 &&
     Math.abs((icon.top+icon.bottom)-(text.top+text.bottom))<=2;
   }));
   const emptyHeight=await dialog.evaluate(node=>node.offsetHeight);
   let sixHeight;
   for (const count of [6,7]) {
    state.clients=Array.from({length:count},(_,id)=>({id:'demo-'+id,name:'Demo '+id,deviceType:'smartphone'}));
    state.revision++;
    await refresh.click();
    await page.waitForFunction(n=>document.querySelectorAll('[data-management-clients] .management-row').length===n,count);
    const metrics=await list.evaluate(node=>({height:node.clientHeight, scroll:node.scrollHeight,
     sixth:node.children[5].getBoundingClientRect().bottom-node.getBoundingClientRect().top}));
    assert.ok(metrics.height>=metrics.sixth-1);
    assert.equal(metrics.scroll>metrics.height,count>6);
    const height=await dialog.evaluate(node=>node.offsetHeight);
    if(count===6) { assert.ok(height>emptyHeight); sixHeight=height; }
    else assert.equal(height,sixHeight);
   }
   results.push({device:mobile?'touch/mobile':'mouse/desktop',logoWidth:logo.width,helpColumns:column.count,headerHitArea:[bounds.w,bounds.h]});
  }finally{await page.close();}
 }
 return results;
}
