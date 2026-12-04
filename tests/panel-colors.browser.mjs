import assert from 'node:assert/strict';

export async function checkPanelColors(browser, origin) {
  const url = origin + '/luci-static/resources/foxhole/shell.html';
  for (const [language, width, reducedMotion] of [['ru', 320, 'reduce'], ['en', 1024, 'no-preference']]) {
    const page = await browser.newPage({viewport:{width,height:900}, reducedMotion});
    if (width === 320) await page.addInitScript(() => {
      delete HTMLElement.prototype.showPopover;
      delete HTMLElement.prototype.hidePopover;
    });
    const errors = [];
    page.on('pageerror', error => errors.push(error.message));
    try {
      let settings = {language,theme:'dark',darkStyle:true}, revision = 1;
      let releaseSave, holdScan;
      let panelAppearance = {revision: 0, hidePairedDevices: false};
      await page.route('**/cgi-bin/foxhole', async route => {
        const {action,payload} = route.request().postDataJSON();
        if (action === 'settings.pairingsVisibility') {
          assert.equal(payload.revision, panelAppearance.revision);
          panelAppearance = {revision: panelAppearance.revision + 1, hidePairedDevices: payload.hidePairedDevices};
          return route.fulfill({json: panelAppearance});
        }
        if (action === 'engines.status' && holdScan) await holdScan;
        if (!['unlock','state','settings'].includes(action)) { await route.continue(); return; }
        if (action === 'settings') {
          if (releaseSave) await releaseSave;
          settings = {...settings,...payload.settings}; revision++;
        }
        const state = {schema:1, revision, settings, panelAppearance, servers:[], clients:[], devices:[], sites:[], countries:[]};
        await route.fulfill({json: action === 'unlock' ? {token:'panel-colors-fixture', state} : state});
      });
      const settingsPage = async () => {
        await page.locator('#pin-input').fill('123456');
        await page.locator('[data-action="open-settings"]').click();
        await page.locator('[data-action="open-interface-settings"]').click();
        await page.locator('dialog.view-interface-settings[open]').waitFor();
      };
      const row = kind => page.locator('[data-color-choice="'+kind+'"]').locator('..');
      const choose = async (kind, value) => {
        await row(kind).locator('[data-popup-trigger]').click();
        await page.locator('[role="option"][data-value="'+value+'"]:visible').click();
        await page.waitForFunction(({kind,value})=>document.documentElement.dataset[kind]===value,{kind,value});
      };
      await page.goto(url); await settingsPage();
      assert.equal(await page.locator('.setting-row[data-legacy-mode]').isVisible(), true);
      assert.equal(await page.locator('strong[data-i18n="settings.accent"]:visible').textContent(), language === 'ru' ? 'Акцент' : 'Accent');
      const paired = page.locator('[data-paired-phone-button]'), toggle = page.locator('[data-hide-pairings]');
      await toggle.check(); await paired.waitFor({state:'hidden'});
      assert.equal(panelAppearance.hidePairedDevices,true);
      assert.equal(await row('palette').locator('select option:checked').textContent(),
        language === 'ru' ? 'Оригинальная тема FoxHole' : 'FoxHole Original Theme');
      await row('palette').locator('[data-popup-trigger]').click();
      const options = page.locator('.color-menu:visible button');
      assert.equal(await options.count(), 12);
      const measured = await options.evaluateAll(rows => {
        const menu = rows[0].parentElement, rect = menu.getBoundingClientRect();
        return {
          clipped: rows.filter(r => {
            const text=r.lastElementChild, range=document.createRange(); range.selectNodeContents(text);
            return range.getClientRects().length!==1 || text.scrollWidth>text.clientWidth + 1;
          }).length,
          horizontal:menu.scrollWidth>menu.clientWidth+1, within:rect.left>=0 && rect.right<=innerWidth+1 && rect.top>=0 && rect.bottom<=innerHeight+1,
          full:menu.scrollHeight<=menu.clientHeight+1
        };
      });
      assert.deepEqual(measured,{clipped:0,horizontal:false,within:true,full:true});
      assert.deepEqual(await options.first().locator('i').evaluateAll(all => all.map(i => [i.offsetWidth, i.offsetHeight])), Array(5).fill([9,9]));
      if (width === 320) {
        const cdp = await page.context().newCDPSession(page);
        await cdp.send('Emulation.setPageScaleFactor',{pageScaleFactor:2});
        await page.waitForFunction(() => {
          const menu = document.querySelector('.color-menu:not([hidden])');
          return menu && menu.clientWidth <= visualViewport.width - 14 && menu.classList.contains('color-narrow');
        });
        const compact = await page.locator('.color-menu:visible').evaluate(el=>{
          const rect=el.getBoundingClientRect(), vv=visualViewport;
          el.scrollTop=el.scrollHeight;
          const last=el.lastElementChild.getBoundingClientRect();
          return {visible:rect.left >= vv.offsetLeft-1 && rect.right <= vv.offsetLeft+vv.width+1 &&
              rect.top >= vv.offsetTop-1 && rect.bottom <= vv.offsetTop+vv.height+1,
              horizontal:el.scrollWidth>el.clientWidth+1, last:last.bottom<=rect.bottom+1};
        });
        assert.deepEqual(compact,{visible:true,horizontal:false,last:true});
        await cdp.send('Emulation.setPageScaleFactor',{pageScaleFactor:1});
        await page.waitForFunction(()=>!document.querySelector('.color-menu:not([hidden])').classList.contains('color-narrow'));
        await cdp.detach();
      }
      await page.locator('.color-menu:visible [data-value="omarchy.nord"]').click();
      assert.equal(await page.locator('.setting-row[data-legacy-mode]').isVisible(), false);
      await choose('accent','coral');
      const accent = async () => row('accent').locator('[data-popup-trigger] .swatch-accent').evaluate(el => getComputedStyle(el).backgroundColor);
      assert.equal(await row('accent').locator('[data-popup-trigger] .color-preview i').count(),1);
      const nord = await accent();
      assert.notEqual(nord,'rgba(0, 0, 0, 0)');
      const activeColor = await page.evaluate(() => {
        const canvas = document.createElement('canvas'), context = canvas.getContext('2d');
        context.fillStyle = getComputedStyle(document.documentElement).getPropertyValue('--accent').trim();
        return context.fillStyle;
      });
      const hex = '#'+nord.match(/\d+/g).map(n => (+n).toString(16).padStart(2,'0')).join('');
      assert.equal(hex,activeColor);
      await choose('palette','foxhole.mint-arcade-day'); await choose('accent','blue');
      await choose('palette','omarchy.nord');
      assert.equal(await accent(),nord);
      assert.equal(await row('accent').locator('select').inputValue(),'coral');
      await page.reload();
      await page.waitForFunction(() => document.documentElement.dataset.palette === 'omarchy.nord' && document.documentElement.dataset.accent === 'coral');
      await settingsPage();
      assert.equal(await toggle.isChecked(),true); await paired.waitFor({state:'hidden'});
      await toggle.uncheck(); await paired.waitFor({state:'visible'});
      assert.equal(await accent(),nord);
      await choose('palette','foxhole.mint-arcade-day');
      assert.equal(await row('accent').locator('select').inputValue(),'blue');
      await choose('palette','foxhole.existing');
      assert.equal(await accent(),'rgb(240, 122, 20)');
      await choose('accent','gold');
      let done; releaseSave = new Promise(resolve => { done = resolve; });
      const mode = page.locator('[data-legacy-mode] [data-popup-trigger]');
      await mode.click(); await page.locator('[role="option"][data-value="dark"]:visible').click();
      await page.waitForFunction(() => document.querySelector('dialog').classList.contains('is-applying'));
      assert.equal(await row('accent').locator('[data-popup-trigger]').isDisabled(), true);
      assert.equal(await accent(),'rgb(255, 255, 255)');
      assert.equal(await page.locator('dialog h2:visible').evaluate(el => getComputedStyle(el,'::after').animationName), reducedMotion === 'reduce' ? 'none' : 'foxhole-orbit');
      done(); releaseSave = null;
      await page.waitForFunction(() => !document.querySelector('dialog').classList.contains('is-applying'));
      await mode.click(); await page.locator('[role="option"][data-value="light"]:visible').click();
      assert.equal(await row('accent').locator('select').inputValue(),'gold');
      await page.waitForFunction(() => !document.querySelector('dialog').classList.contains('is-applying'));
      assert.equal(await page.evaluate(() => JSON.parse(localStorage.getItem('foxhole.paletteAccents'))['omarchy.nord']), 'coral');
      await page.locator('dialog [data-modal-close]').click();
      let scanned; holdScan = new Promise(resolve => {scanned=resolve;});
      await page.locator('dialog [data-action="open-engines"]').click();
      const scan = page.locator('[data-engine-analysis]');
      await scan.waitFor(); const paint = await scan.evaluate(el => {
        const style = getComputedStyle(el,'::before'); return [style.animationName,style.backgroundImage,style.maskImage];
      });
      assert.equal(paint[0], reducedMotion === 'reduce' ? 'none' : 'foxhole-scan');
      assert.match(paint[1],/linear-gradient/); assert.equal(paint[2],'none');
      scanned(); holdScan = null;
      assert.deepEqual(errors,[]);
      console.log(language, width, 'palette, accent, reload, legacy mode and motion passed');
    } finally { await page.close(); }
  }
}
