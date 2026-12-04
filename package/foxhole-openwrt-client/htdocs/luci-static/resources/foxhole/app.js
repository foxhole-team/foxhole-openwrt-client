import { PanelPalettes } from './palette-picker.js?v=1.1.0-r1-ui35';
import { UpdatePanel, initializeUpdatePolicy } from './update-panel.js?v=1.1.0-r1-ui35';
import { EnginePanel } from './engine-panel.js?v=1.1.0-r1-ui35';
import { BackupPanel } from './backup-panel.js?v=1.1.0-r1-ui35';
import { LogsPanel } from './logs-panel.js?v=1.1.0-r1-ui35';
import { PairingPanel } from './pairing-panel.js?v=1.1.0-r1-ui35';
import { HelpPanel } from './help-content.js?v=1.1.0-r1-ui35';
import { hasHost, request, cancelPending, PanelError } from './bridge.js?v=1.1.0-r1-ui35';
import { Charts, formatBytes, setCountryLabel } from './charts.js?v=1.1.0-r1-ui35';
import {
  clientDeviceIcon, clientDeviceType, clone, countryCodes,
  countryFlagPath, finite, maskIpv4, maskMac, networkDeviceIcon,
  normalizeMac, normalizeRuntime, normalizeSitePattern, normalizedState, packageMetadata,
  panelTheme, setPanelTheme, randomId,
  serverCountryCode,
  validAddress
} from './frontend-model.js?v=1.1.0-r1-ui35';
import {
  bindVerticalDismiss, ModalFlow, PopupController, waitForMotion
} from './ui-controller.js?v=1.1.0-r1-ui35';

const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];
const storage = {
  get(key) { try { return localStorage.getItem(`foxhole.${key}`); } catch { return null; } },
  set(key, value) { try { localStorage.setItem(`foxhole.${key}`, value); } catch {} }
};
const supportedLanguages = ['en', 'ru', 'de', 'fr', 'es', 'ja', 'zh', 'ar'];
const languageFlags = { ru: 'RU', en: 'GB', ja: 'JP', de: 'DE', fr: 'FR', es: 'ES', zh: 'CN', ar: 'SA' };
const dictionary = {};
let language = supportedLanguages.includes(storage.get('language')) ? storage.get('language') : 'ru';
const palettes = new PanelPalettes(storage, document.querySelector('#tpl-interface-settings').content
  .querySelector('[data-color-choice="palette"]').options);
const savedTheme = storage.get('theme');
let preferredTheme = ['light', 'foxhole'].includes(savedTheme) ? savedTheme : 'dark';
let preferredPlainHeadings = storage.get('plainHeadings') === '1';
let token = null;
let pinSetupRequired = false;
let autoUpdateSetupEligible = false;
let initialAutoUpdateSupported = false;
const LICENSE_VERSION = 1;
let licenseRequired = false;
let licenseRequiredVersion = LICENSE_VERSION;
let state = null;
let pendingPairingsVisibility = null;
let clientObservations = new Map();
let clientStatusRevision = null;
let clientStatusNextPoll = 0;
let clientStatusNeedsTls = false;
let installedPackage = null;
let packageMetadataPending = null;
let draft = null;
let draftChange = 0;
let draftSaved = 0;
let draftGeneralChange = 0;
let draftGamesChange = 0;
let draftSaving = false;
let draftSession = 0;
let draftNoticeKey = null;
let dhcpDevices = [];
let busy = false;
let requestButton = null;
let pollTimer = 0;
let polling = false;
let failures = 0;
let pinRejectionTimer;
let pinCooldownDeadline = 0;
let pinCooldownTimer = null;
let epoch = 0;
let toastTimer = 0;
const VPN_NOTICE_TIMEOUT = 12000;
let runtimeNoticeKey = null;
const storedRuleFilter = storage.get('rules.filter');
let ruleFilter = ['country', 'address', 'site'].includes(storedRuleFilter)
  ? storedRuleFilter : 'all';
let telemetryAvailable = null;
let dhcpLoading = false;
let dhcpLoaded = false;
let dhcpFailed = false;

function t(key, values = {}) {
  let text = dictionary[language]?.[key] ?? dictionary.en?.[key] ?? key;
  for (const [name, value] of Object.entries(values)) text = text.replaceAll(`{${name}}`, String(value));
  return text;
}

const charts = new Charts(t);
const selectSizingRoots = new Set();
let selectSizingFrame = 0;
let pickerLabelSequence = 0;
let lastAppearance = null;
let renderedEntities = '';

function translate(root = document) {
  for (const node of $$('[data-i18n]', root)) node.textContent = t(node.dataset.i18n);
  for (const attribute of ['placeholder', 'title', 'aria-label']) {
    for (const node of $$(`[data-i18n-${attribute}]`, root)) {
      node.setAttribute(attribute, t(node.getAttribute(`data-i18n-${attribute}`)));
    }
  }
  palettes.render(root, preferredTheme, picker => popups.parts(picker).menu, t);
  syncSettingPickers(root);
  syncRoutePickers(root);
  syncFontStyleLabel(root);
  pairingPanel.renderHeader(state?.pairedDeviceCount);
  pairingPanel.render();
  helpPanel.updateFacts();
  selectSizingRoots.add(root);
  if (!selectSizingFrame) {
    selectSizingFrame = requestAnimationFrame(() => {
      selectSizingFrame = 0;
      for (const item of selectSizingRoots) sizeCompactSelects(item);
      selectSizingRoots.clear();
    });
  }
}

let selectMeasure;
const selectWidths = [56, 68, 80, 96, 112, 132, 156, 190, 224];
const periodWidths = [46, 52, 58, 64, 72, 80, 96, 116, 140];

function syncFontStyleLabel(root = document) {
  const input = $('[data-setting="plainHeadings"]', root);
  if (!input) return;
  const key = preferredPlainHeadings ? 'font.jetbrains_mono' : 'font.tiny5';
  const label = `${t('settings.font')}: ${t(key)}`;
  if (input.getAttribute('aria-label') !== label) input.setAttribute('aria-label', label);
}

function selectTextWidth(select, text) {
  selectMeasure ||= document.createElement('canvas').getContext('2d');
  const style = getComputedStyle(select);
  selectMeasure.font = style.font;
  const padding = Number.parseFloat(style.paddingLeft) +
    Number.parseFloat(style.paddingRight) + 2;
  return Math.ceil(selectMeasure.measureText(text).width + padding);
}

function sizeCompactSelect(select) {
  const selected = select.selectedOptions[0]?.textContent?.trim() || '';
  const closed = Math.max(select.hasAttribute('data-period') ? 46 : 54, selectTextWidth(select, selected));
  const widths = select.hasAttribute('data-period') ? periodWidths : selectWidths;
  const bucket = (width) => {
    const index = widths.findIndex((candidate) => width <= candidate);
    return String(index < 0 ? widths.length - 1 : index);
  };
  select.dataset.closedSize = bucket(closed);
}

function sizeCompactSelects(root = document) {
  for (const select of $$('select.compact-select', root))
    sizeCompactSelect(select);
}

function errorText(error) {
  if (error?.code === 'pin_cooldown' && Number.isInteger(error.retryAfterSeconds) && error.retryAfterSeconds >= 1 && error.retryAfterSeconds <= 300)
    return t('auth.pin_cooldown', { seconds: error.retryAfterSeconds });
  const key = `error.${error?.code || 'unavailable'}`;
  return dictionary[language]?.[key] ? t(key) : t('error.unavailable');
}

function icon(name) {
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  const use = document.createElementNS('http://www.w3.org/2000/svg', 'use');
  use.setAttribute('href', `#icon-${name}`);
  svg.append(use);
  svg.setAttribute('aria-hidden', 'true');
  return svg;
}

function element(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text != null) node.textContent = text;
  return node;
}

function flagImage(code, className = 'country-flag', deferred = false) {
  const image = element('img', className);
  const source = countryFlagPath(code);
  if (deferred) image.dataset.flagSrc = source;
  else image.src = source;
  image.alt = '';
  image.width = 16;
  image.height = 12;
  image.loading = 'lazy';
  return image;
}

function actionButton(action, name, label, id) {
  const button = element('button', 'icon-button compact-icon');
  if (name === 'trash') button.classList.add('is-danger');
  button.type = 'button';
  button.dataset.action = action;
  if (id) button.dataset.id = id;
  button.setAttribute('aria-label', t(label));
  button.title = t(label);
  button.append(icon(name));
  return button;
}

const modalDefinitions = {
  'vpn-server-disable': { icon: 'server', actions: () => [{ action: 'confirm-vpn-server-disable', icon: 'power', label: 'vpn_server.disable', tone: 'danger' }] },
  'vpn-server-enable': { icon: 'server', actions: view => [{ action: 'confirm-vpn-server', icon: 'check', label: 'action.confirm', tone: 'accent', disabled: view.data.plan?.available !== true }] },
  'add-choice': { icon: 'shield', manage: true },
  'server-config': {
    icon: 'server', layout: 'server-config', actions: view => [view.data.id
      ? { action: 'cancel-server-edit', icon: 'close', label: 'action.cancel' }
      : { action: 'test-server', icon: 'activity', label: 'action.test' }, {
      action: 'save-server', icon: 'check', label: 'action.save',
      tone: 'accent'
    }]
  },
  'server-control': {
    icon: 'server', actions: () => [{
      action: 'connect-server', icon: 'play', label: 'action.connect',
      tone: 'accent', marker: 'serverToggle'
    }]
  },
  'client-device': {
    icon: 'mobile', actions: (view) => {
      if (view.data.managed) return [{
        action: 'delete-client', icon: 'trash', label: 'action.delete',
        tone: 'danger', id: view.data.id, disabled: !view.data.export
      }];
      if (!view.data.export) return [{
        action: 'generate-client', icon: 'chevron', label: 'action.next', tone: 'accent'
      }];
      return [];
    }
  },
  'client-control': {
    icon: 'mobile', actions: (view) => [{
      action: 'manage-client', icon: 'eye', label: 'action.open_profile',
      tone: 'accent', id: view.data.id
    }]
  },
  'engines': { icon: 'network' },
  'engine-plan': { icon: 'download', actions: () => [{ action: 'engine-apply', icon: 'check', label: 'action.confirm', tone: 'accent' }] },
  'engine-progress': { icon: 'download' },
  'updates': { icon: 'download', actions: () => [{action:'update-check',icon:'refresh',label:'updates.check',marker:'updatePrimary',disabled:true}] },
  'logs': { icon: 'logs' },
  'settings-home': {
    icon: 'settings'
  },
  'interface-settings': {
    icon: 'moon'
  },
  'about': { icon: 'info' },
  exceptions: {
    icon: 'globe', layout: 'route-rules', actions: () => [
      { action: 'test-rules', icon: 'activity', label: 'action.test' },
      { action: 'save-rules', icon: 'check', label: 'action.save' }
    ]
  },
  'manual-address': {
    icon: 'devices', actions: () => [{
      action: 'save-manual-address', icon: 'plus', label: 'action.add',
      tone: 'accent'
    }]
  },
  'network-management': {
    icon: 'settings', actions: () => [{action:'refresh-profiles',icon:'refresh',label:'pairing.refresh'}]
  },
  'pin-change': {
    icon: 'key', actions: () => [...(pinSetupRequired ? [{
      action: 'lock', icon: 'lock', label: 'action.lock'
    }] : []), {
      action: 'save-pin', icon: 'check', label: 'action.save',
      tone: 'accent', disabled: true
    }]
  },
  pairings: {
    icon: 'mobile', actions: () => [{
      action: 'pairing-refresh', icon: 'refresh', label: 'pairing.refresh'
    }]
  },
  'pairing-revoke': {
    icon: 'trash', actions: () => [{
      action: 'pairing-revoke', icon: 'trash', label: 'pairing.revoke', tone: 'danger'
    }]
  },
  backup: {
    icon: 'floppy'
  },
  'confirm-delete': {
    icon: 'trash', actions: () => [{
      action: 'confirm-delete', icon: 'trash', label: 'action.confirm',
      tone: 'danger'
    }]
  },
  'confirm-regenerate': {
    icon: 'refresh', actions: () => [{
      action: 'confirm-regenerate', icon: 'refresh', label: 'action.confirm',
      tone: 'accent'
    }]
  },
  'router-stats': {
    icon: 'activity'
  },
  help: { icon: 'info' }
};

function modalDefinition(view) {
  return modalDefinitions[view.name] || { icon: 'shield' };
}

function renderModalChrome(view) {
  const definition = modalDefinition(view);
  const template = $(`#tpl-${view.name}`);
  const titleKey = view.data?.titleKey ||
    template?.content.firstElementChild?.dataset.titleKey || 'modal.title';
  $('[data-modal-title]').textContent = t(titleKey);
  const server = view.name === 'server-config'
    ? state?.servers.find((item) => item.id === view.data.id) : null;
  setCountryLabel($('[data-modal-country]'),
    server ? serverCountryCode(server, state.runtime) : '');
  $('[data-modal-icon]').setAttribute('href',
    `#icon-${definition.icon}`);
  const clientExport = view.name === 'client-device' && (view.data.managed || view.data.export || view.data.creating);
  const dialog = $('#modal-shell');
  $('[data-settings-help-entry]', dialog).hidden = view.name !== 'settings-home';
  const refreshLogs = $('[data-log-refresh]', dialog);
  refreshLogs.hidden = view.name !== 'logs';
  refreshLogs.disabled = view.name !== 'logs' || Boolean(logsPanel.loading);
  $('[data-modal-close]', dialog).hidden = pinSetupRequired;
  $('[data-modal-manage]', dialog).hidden = !definition.manage;
  dialog.className = `modal view-${view.name}${clientExport
    ? ' has-client-export' : ''}`;

  const footer = $('[data-modal-footer]');
  footer.className = `modal-footer layout-${definition.layout || 'default'}`;
  const actions = definition.actions?.(view) || [];
  footer.hidden = actions.length === 0;
  footer.classList.toggle('is-single', actions.length === 1);
  footer.replaceChildren(...actions.map((action) => {
    const button = element('button', `outline-button${action.tone
      ? ` is-${action.tone}` : ''}`);
    button.type = 'button';
    button.dataset.action = action.action;
    if (action.id) button.dataset.id = action.id;
    if (action.topic) button.dataset.helpTopic = action.topic;
    if (action.marker === 'serverToggle') button.dataset.serverToggle = '';
    if (action.marker === 'updatePrimary') button.dataset.updatePrimary = '';
    button.disabled = action.disabled === true;
    const label = element('span', '', t(action.label));
    label.dataset.i18n = action.label;
    button.append(icon(action.icon), label);
    return button;
  }));
  if (view.name === 'updates') updatePanel.renderFooter();
}

function prepareModalView(view) {
  renderModalChrome(view);
  for (const entry of $$('[data-vpn-server-only]')) entry.hidden = state?.settings.vpnServerEnabled !== true;
  if (view.name === 'vpn-server-enable') renderVpnServerPlan(view.data.plan);
  if (view.name === 'vpn-server-disable') {
    const checkbox = $('[data-vpn-server-remove-component]');
    if (checkbox) { checkbox.checked = false; checkbox.disabled = view.data.plan?.removalAvailable !== true; }
    const shared = $('[data-vpn-server-shared]');
    if (shared) shared.hidden = view.data.plan == null || view.data.plan.removalAvailable === true || view.data.plan.available !== true;
  }
  if (view.name === 'updates') void updatePanel.open(false, true);
  if (view.name === 'logs') void logsPanel.open();
  if (view.name === 'about') {
    renderAbout();
    void refreshPackageMetadata().then(() => {
      if (modal.current?.name === 'about') renderAbout();
    });
  }
  if (view.name === 'help') helpPanel.render($('[data-help-content]'), view.data.topic);
  if (view.name === 'pairings') void pairingPanel.open();
  if (view.name === 'pairing-revoke') $('[data-pairing-revoke-name]').textContent = view.data.name;
  if (view.name === 'settings-home') {
    void updatePanel.summary();
    const entry = $('[data-backup-entry]');
    if (entry) {
      entry.disabled = true;
      entry.setAttribute('aria-busy', 'true');
      void backupPanel.capability().then(supported => {
        if (!entry.isConnected) return;
        entry.disabled = !supported;
        entry.removeAttribute('aria-busy');
        entry.title = supported ? '' : t('error.backup_unavailable');
      });
    }
  }
  if (view.name === 'backup') {
    backupPanel.render();
    void backupPanel.status().catch(error => toast(errorText(error), 'error'));
  }
  if (view.name === 'engines') void enginePanel.open();
  if (view.name === 'engine-plan') enginePanel.renderPlan();
  if (view.name === 'engine-progress') enginePanel.renderJob();
  const stage = $('[data-modal-stage]');
  translate(stage.firstElementChild);
  if (view.name === 'settings-home' ||
      view.name === 'interface-settings') renderSettings();
  if (view.name === 'exceptions') renderExceptions();
  if (view.name === 'manual-address') syncManualFields();
  if (view.name === 'network-management') renderManagement();
  if (view.name === 'server-config') {
    $('[data-server-config]').value = view.data.config || '';
    syncServerTestAction(view);
    const name = $('[data-server-name]');
    name.required = Boolean(view.data.id);
    name.value = [...(view.data.name ?? t('server.default_name'))].slice(0, 13).join('');
  }
  if (view.name === 'server-control') renderServerControl(view.data);
  if (view.name === 'client-device') renderClientView(view.data);
  if (view.name === 'client-control') renderClientControl(view.data);
  if (view.name === 'confirm-delete')
    $('[data-delete-name]').textContent = view.data.item.name;
  if (view.name === 'router-stats') renderRouterStats();
  if (view.name === 'pin-change') {
    $('[data-pin-setup-copy]').hidden = !pinSetupRequired;
    $('[data-pin-change-warning]').hidden = pinSetupRequired;
    renderLicenseGate();
    syncPinSaveState();
  }
  syncViewport();
}

function finishModal() {
  enginePanel.close();
  updatePanel.close();
  backupPanel.close();
  logsPanel.close();
  pairingPanel.close();
  presentToast();
  popups.closeAll();
  charts.setSuspended(false);
  renderLists();
  if (!draft) return;
  draft = null;
  draftSession += 1;
  if (state) appearance(state.settings);
}

const modal = new ModalFlow({
  dialog: $('#modal-shell'),
  stage: $('[data-modal-stage]'),
  title: $('[data-modal-title]'),
  createPanel: (view) => {
    const template = $(`#tpl-${view.name}`);
    if (!template) throw new Error(`Unknown modal view: ${view.name}`);
    return template.content.firstElementChild.cloneNode(true);
  },
  prepare: prepareModalView,
  closed: finishModal
});
const views = modal.views;
const popups = new PopupController($('#modal-shell'));
const footerYear = $('[data-footer-year]');
footerYear.textContent = footerYear.dateTime = String(new Date().getFullYear());
const updatePanel = new UpdatePanel({
  call: api, text: t, element, icon, scope: () => epoch,
  confirmPlan: message => window.confirm(message),
  error: (error) => toast(errorText(error), 'error')
});
const enginePanel = new EnginePanel({
  call: api, text: t, element, icon, show: openView, scope: () => epoch,
  error: (error) => toast(errorText(error), 'error'), notice: toast
});
const backupPanel = new BackupPanel({
  call: api, text: t, scope: () => epoch, revision: () => state.revision, notice: toast,
  restored: async () => {
    draft = null;
    applyState(await api('state'));
    beginSettingsDraft();
  }
});

const logsPanel = new LogsPanel({ call: api, text: t, scope: () => epoch, bytes: formatBytes,
  error: error => { if (['locked', 'unauthorized', 'luci_required'].includes(error.code)) localLock(); } });

const helpPanel = new HelpPanel({ text: t, element, icon, facts: () => versionFacts() });

const pairingPanel = new PairingPanel({
  call: api, text: t, element, icon, scope: () => epoch, language: () => language,
  error: error => {
    if (['locked', 'unauthorized', 'luci_required'].includes(error.code)) localLock();
    else toast(errorText(error), 'error');
  },
  confirm: device => openView('pairing-revoke', { id: device.id, name: device.name }),
  refreshed: async () => {
    const scope = epoch;
    const next = await api('state');
    if (scope === epoch && token) applyState(next);
  }
});

function latency(value) {
  const amount = finite(value);
  return amount == null ? '—' : `${amount.toFixed(amount < 10 ? 1 : 0)} ms`;
}

function metric(label, value, name) {
  const cell = element('span', 'metric');
  cell.dataset.metric = label;
  const caption = element('small');
  caption.append(icon(name), element('span', '', t(label)));
  cell.append(caption, element('strong', '', value));
  return cell;
}

function serverMetrics(server) {
  const values = server.metrics || {};
  return [
    ['server.received', formatBytes(finite(values.received) ?? 0), 'download'],
    ['server.sent', formatBytes(finite(values.sent) ?? 0), 'upload'],
    ['server.average_latency', latency(values.averageLatency), 'clock'],
    ['server.ping', latency(values.ping), 'activity'],
    ['server.protocol', server.protocol === 'hysteria2'
      ? 'Hysteria 2' : '—', 'shield']
  ];
}

function serverMetricGrid(server) {
  const grid = element('div', 'metrics server-metrics');
  grid.append(...serverMetrics(server).map((values) => metric(...values)));
  return grid;
}

function lastConnection(value) {
  if (value == null) return '—';
  const date = new Date(value);
  if (!Number.isFinite(date.getTime())) return '—';
  return new Intl.DateTimeFormat(language, {
    dateStyle: 'short', timeStyle: 'short'
  }).format(date);
}

function appearance(settings, renderEntities = true) {
  const next = {
    language: supportedLanguages.includes(settings.language) ? settings.language : 'ru',
    theme: panelTheme(settings),
    darkCharts: settings.darkCharts === true,
    plainHeadings: settings.plainHeadings === true,
    hideRouterStatus: settings.hideRouterStatus === true
  };
  const first = !lastAppearance;
  const languageChanged = first || next.language !== lastAppearance.language;
  const chartsChanged = first || next.theme !== lastAppearance.theme ||
    next.darkCharts !== lastAppearance.darkCharts || languageChanged;
  language = next.language;
  preferredTheme = next.theme;
  palettes.apply(preferredTheme);
  document.documentElement.lang = language === 'zh' ? 'zh-CN' : language;
  document.documentElement.dir = language === 'ar' ? 'rtl' : 'ltr';
  document.documentElement.classList.toggle('theme-light',
    preferredTheme === 'light');
  document.documentElement.classList.toggle('theme-dark',
    preferredTheme === 'dark');
  document.documentElement.classList.toggle('theme-foxhole',
    preferredTheme === 'foxhole');
  document.documentElement.classList.remove('theme-ui-gray');
  document.documentElement.classList.toggle('theme-charts-gray',
    next.darkCharts);
  document.documentElement.classList.toggle('theme-plain-headings',
    next.plainHeadings);
  for (const node of $$('[data-router-status]'))
    node.hidden = next.hideRouterStatus;
  document.querySelector('meta[name="theme-color"]')?.setAttribute('content',
    getComputedStyle(document.documentElement).getPropertyValue('--bg').trim());
  storage.set('theme', preferredTheme);
  preferredPlainHeadings = next.plainHeadings;
  storage.set('plainHeadings', preferredPlainHeadings ? '1' : '0');
  syncFontStyleLabel();
  if (languageChanged) {
    translate();
    if (modal.current) renderModalChrome(modal.current);
    if (renderEntities && state) renderLists();
    renderRuntimeNotice();
  }
  if (chartsChanged) charts.invalidateStyles();
  else if (next.hideRouterStatus !== lastAppearance?.hideRouterStatus)
    charts.draw();
  lastAppearance = next;
}

function hideToast() {
  const node = $('[data-toast]');
  if (node.hidePopover && node.matches(':popover-open'))
    node.hidePopover();
  node.hidden = true;
}

function presentToast() {
  const node = $('[data-toast]');
  if (node.hidden) return;
  if (node.hidePopover && node.matches(':popover-open'))
    node.hidePopover();
  ($('#modal-shell').open ? $('#modal-shell') : document.body)
    .append(node);
  node.showPopover?.();
}

function toast(message, kind = 'success', duration = 5000, oneLine = false) {
  clearTimeout(toastTimer);
  const node = $('[data-toast]');
  $('[data-toast-text]', node).replaceChildren(message);
  const toastIcon = {
    success: '#icon-check', error: '#icon-close', info: '#icon-info'
  }[kind] ?? '#icon-info';
  $('[data-toast-icon]', node).setAttribute('href', toastIcon);
  node.className = `toast is-${kind}`;
  node.classList.toggle('toast-vpn-status', oneLine);
  node.hidden = false;
  presentToast();
  if (duration > 0) toastTimer = setTimeout(hideToast, duration);
}

function setBusy(value) {
  busy = value;
  if (value && requestButton?.isConnected && requestButton.tagName === 'BUTTON') {
    requestButton.setAttribute('aria-busy', 'true');
    requestButton.dataset.waiting = '';
  } else if (!value) {
    for (const button of $$('button[data-waiting]')) {
      delete button.dataset.waiting;
      button.removeAttribute('aria-busy');
    }
  }
  for (const node of $$('button, input, textarea, select', $('#modal-shell'))) {
    if (value) { node.dataset.wasDisabled = String(node.disabled); node.disabled = true; }
    else { node.disabled = node.dataset.wasDisabled === 'true'; delete node.dataset.wasDisabled; }
  }
  $('#modal-shell').setAttribute('aria-busy', String(value));
}

async function api(action, payload = {}) {
  const response = await request(action, action === 'package.status' ? {} : { ...payload, token });
  return response;
}

function refreshPackageMetadata() {
  const scope = epoch;
  if (packageMetadataPending?.scope === scope) return packageMetadataPending.promise;
  const promise = api('package.status').then(packageMetadata).then(value => {
    if (!token || scope !== epoch) return null;
    installedPackage = value;
    helpPanel.updateFacts();
    return value;
  }).catch(() => null).finally(() => {
    if (packageMetadataPending?.promise === promise) packageMetadataPending = null;
  });
  packageMetadataPending = { scope, promise };
  return promise;
}

function versionFacts() {
  return { version: installedPackage?.version || null,
    storage: installedPackage?.storage || null, modules: installedPackage?.installedModules ?? null,
    hysteriaComponent: installedPackage?.hysteriaComponent ?? null,
    routerInfo: installedPackage?.routerInfo || null, homeServerEnabled: installedPackage?.homeServerEnabled ?? null };
}

function renderAbout() {
  const root = $('[data-modal-view="about"]');
  if (!root) return;
  const unavailable = t('about.unavailable');
  const facts = versionFacts();
  $('[data-about-version]', root).textContent = facts.version || unavailable;
  const storage = $('[data-about-storage]', root);
  storage.replaceChildren();
  if (facts.storage) storage.append(icon(facts.storage === 'RAM' ? 'memory' : 'floppy'), document.createTextNode(facts.storage));
  else storage.textContent = unavailable;
  $('[data-about-firmware]', root).textContent = facts.routerInfo?.firmwareVersion || unavailable;
  $('[data-about-model]', root).textContent = facts.routerInfo?.model || unavailable;
  $('[data-about-address]', root).textContent = facts.routerInfo?.lanAddress || unavailable;
  $('[data-about-home-server]', root).textContent = facts.homeServerEnabled == null
    ? unavailable : t(facts.homeServerEnabled ? 'about.enabled' : 'about.disabled');
  const modules = (facts.modules || []).map(item => ({...item, name: `FoxHole Core ${item.id}`}));
  if (facts.hysteriaComponent) modules.push({ ...facts.hysteriaComponent, name: 'Hysteria 2' });
  const list = $('[data-about-modules]', root);
  list.replaceChildren();
  if (modules.length) for (const item of modules) {
    const row = element('p', 'about-module');
    row.append(icon('network'), document.createTextNode(`${item.name}: ${item.version}`),
      icon(item.storage === 'RAM' ? 'memory' : 'floppy'), document.createTextNode(item.storage));
    list.append(row);
  } else list.textContent = Array.isArray(facts.modules) ? t('about.no_modules') : unavailable;
}

function applyState(next) {
  if (!next || next.schema !== 1 || !next.settings || !Array.isArray(next.servers) || !Array.isArray(next.clients)) throw new PanelError('unavailable');
  const previousAppearance = state?.panelAppearance;
  state = normalizedState(next);
  if (previousAppearance && state.panelAppearance && previousAppearance.revision > state.panelAppearance.revision)
    state.panelAppearance = previousAppearance;
  showPairingsPreference();
  pairingPanel.renderHeader(state.pairedDeviceCount);
  syncVpnContext();
  if (!draft) appearance(state.settings, false);
  else if (!routeRulesView() && draftSaved === draftChange && state.revision > draft.revision) {
    draft = settingsDraft();
    refreshDraftView();
  }
  renderLists();
  renderRuntimeNotice();
}

function syncVpnContext() {
  const activeId = state.runtime?.activeServerId || null;
  const desiredId = state.runtime?.desiredServerId || null;
  const selected = state.servers.find((item) => item.id ===
    (activeId || desiredId)) ||
    state.servers.at(-1) || null;
  charts.setVpnContext({
    connected: Boolean(state.runtime?.connected && activeId),
    serverId: activeId || selected?.id || null,
    name: selected?.name || '',
    address: state.runtime?.address || '',
    country: state.runtime?.country || ''
  });
}

function applyRuntime(next, sample = null) {
  if (!state || !next) return;
  state.runtime = normalizeRuntime(next);
  const active = state.servers.find((item) =>
    item.id === state.runtime.activeServerId);
  if (active && sample?.vpn) {
    active.metrics = {
      ...active.metrics,
      received: finite(sample.vpn.rx) ?? active.metrics?.received ?? 0,
      sent: finite(sample.vpn.tx) ?? active.metrics?.sent ?? 0,
      averageLatency: state.runtime.latency,
      ping: state.runtime.latency
    };
  }
  syncVpnContext();
  renderLists();
  const current = views.at(-1);
  if (current?.name === 'server-control') renderServerControl(current.data);
  renderRuntimeNotice();
}

function entityRenderKey() {
  return JSON.stringify({
    language,
    runtime: [state.runtime?.phase, state.runtime?.activeServerId,
      state.runtime?.desiredServerId, state.runtime?.country,
      state.runtime?.error],
    servers: state.servers.map((item) => [item.id, item.name,
      item.protocol, item.country]),
    clients: state.clients.map((item) => [item.id, item.name,
      item.deviceType])
  });
}

function updateServerMetrics(row, server) {
  for (const [label, value] of serverMetrics(server)) {
    const node = $(`[data-metric="${label}"] strong`, row);
    if (node && node.textContent !== value) node.textContent = value;
  }
}

function emptyEntity(type) {
  const empty = element('div', 'empty-state is-entity-empty');
  empty.append(icon('info'), element('strong', '', t(`${type}s.empty_title`)));
  return empty;
}

function clientObservation(id) {
  const observed = clientObservations.get(id);
  if (clientStatusRevision === state.revision) return observed;
  return observed ? { lastSeen: observed.lastSeen } : undefined;
}

function renderClientStatus(node, id) {
  const online = clientObservation(id)?.online;
  node.textContent = t(online === true ? 'server.connected' :
    online === false ? 'client.inactive' : 'client.status_unknown');
  node.classList.toggle('is-online', online === true);
  node.title = clientStatusNeedsTls ? t('client.status_tls') : '';
}

function renderLists() {
  if (!state) return;
  $('[data-vpn-server-section]').hidden = state.settings.vpnServerEnabled !== true;
  if ($('#modal-shell').open) return;
  const renderKey = entityRenderKey();
  if (renderKey === renderedEntities) {
    for (const server of state.servers) {
      const row = $(`[data-server-list] [data-id="${server.id}"]`);
      if (row) updateServerMetrics(row, server);
    }
    for (const client of state.clients) {
      const status = $(`[data-client-list] [data-id="${client.id}"] .entity-status`);
      if (status) renderClientStatus(status, client.id);
    }
    return;
  }
  renderedEntities = renderKey;
  for (const type of ['server', 'client']) {
    const items = state[`${type}s`];
    const list = $(`[data-${type}-list]`);
    const fragment = document.createDocumentFragment();
    if (!items.length) {
      fragment.append(emptyEntity(type));
      list.replaceChildren(fragment);
      continue;
    }
    for (const item of items) {
      const row = element('button', `entity-row ${type}-row`);
      row.type = 'button';
      row.dataset.action = type === 'server'
        ? 'open-server-control' : 'open-client-control';
      row.dataset.id = item.id;
      const identity = element('div', 'entity-identity');
      identity.append(icon(type === 'server' ? 'server' :
        clientDeviceIcon(item.deviceType)));
      identity.append(element('strong', 'entity-name', item.name));
      const active = type === 'server' && state.runtime?.connected &&
        state.runtime?.activeServerId === item.id;
      const desired = type === 'server' &&
        state.runtime?.desiredServerId === item.id;
      const status = element('span', 'entity-status',
        type === 'server' ? t(active ? 'server.connected' :
          desired ? `server.${state.runtime.phase}` : 'server.stopped') : '');
      row.classList.toggle('is-active', Boolean(active));
      status.classList.toggle('is-online', Boolean(active));
      status.classList.toggle('is-offline', type === 'server' &&
        !active && (!desired || state.runtime.phase === 'disconnected'));
      if (type === 'server') {
        const country = element('span', 'inline-country');
        setCountryLabel(country, serverCountryCode(item, state.runtime));
        identity.append(country);
        const main = element('span', 'entity-main');
        main.append(identity);
        main.append(status);
        row.append(main, serverMetricGrid(item));
      } else {
        renderClientStatus(status, item.id);
        row.append(identity, status);
      }
      fragment.append(row);
    }
    list.replaceChildren(fragment);
  }
}

function renderRuntimeNotice() {
  if (!token || !state || pinSetupRequired) return;
  const runtime = state.runtime;
  const connecting = runtime.phase === 'connecting' && !runtime.error;
  const key = [runtime.phase, runtime.activeServerId,
    runtime.desiredServerId, runtime.connected ? runtime.since : null, runtime.error].join(':');
  if (key === runtimeNoticeKey) return;
  const previous = runtimeNoticeKey;
  runtimeNoticeKey = key;
  if (runtime.connected) {
    toast(t('server.connected_notice'), 'success', VPN_NOTICE_TIMEOUT, true);
  } else if (previous || connecting) {
    toast(runtime.error ? errorText({ code: runtime.error }) :
      t(`dashboard.runtime_${runtime.phase}`),
    ['error', 'blocked'].includes(runtime.phase) ? 'error' : 'info',
    connecting ? 0 : VPN_NOTICE_TIMEOUT, connecting);
  }
}

async function openView(name, data = {}, reset = false) {
  if (busy || modal.transitioning) return;
  popups.closeAll();
  if (reset) {
    if (draft && name !== 'settings-home') {
      draft = null;
      draftSession += 1;
      appearance(state.settings);
    }
  }
  charts.setSuspended(true);
  const opened = await modal.open(name, data, reset);
  if (opened && name === 'help' && modal.current?.name === 'help')
    helpPanel.focusTopic($('[data-help-content]'), data.topic);
  presentToast();
}

async function back() {
  if (busy || modal.transitioning || pinSetupRequired) return;
  popups.closeAll();
  if (modal.current?.name === 'exceptions') beginSettingsDraft();
  if (modal.current?.name === 'engines') enginePanel.close();
  if (modal.current?.name === 'updates') updatePanel.close();
  if (modal.current?.name === 'logs') logsPanel.close();
  if (modal.current?.name === 'pairings') pairingPanel.close();
  await modal.back();
}

async function closeModal() {
  if (busy || modal.transitioning || pinSetupRequired) return;
  popups.closeAll();
  await modal.close();
}

function renderVpnServerPlan(plan) {
  const root = $('[data-vpn-server-plan]');
  if (!root) return;
  root.replaceChildren();
  if (plan?.available !== true) {
    root.append(element('p', 'muted', t('vpn_server.unavailable')));
    return;
  }
  root.append(element('p', '', t(plan.action === 'install' ? 'vpn_server.install' : 'vpn_server.reuse', { version: plan.component.version })));
  if (plan.action === 'install' && Array.isArray(plan.components)) {
    const list = element('ul', 'vpn-server-components');
    for (const component of plan.components) list.append(element('li', '', `${component.name} ${component.version}`));
    root.append(list);
  }
  root.append(element('strong', '', t('vpn_server.download', { mb: (plan.downloadBytes / 1000000).toLocaleString(language, { maximumFractionDigits: 6 }) })));
}

async function requestVpnServerEnable() {
  if (draftSaving) { renderSettings(); return; }
  let approved;
  await operation(async () => {
    const candidate = await api('vpnServer.plan');
    const plan = candidate;
    if (plan?.schema !== 1 || plan.revision !== state.revision || typeof plan.available !== 'boolean' ||
        typeof plan.planSha256 !== 'string' || !/^[a-f0-9]{64}$/.test(plan.planSha256) ||
        !['reuse', 'install', 'unavailable'].includes(plan.action) ||
        (plan.action === 'install' && (!['RAM', 'FLASH'].includes(plan.storage) ||
         !Array.isArray(plan.components) || plan.components.length > 64 ||
         !plan.components.every(row => typeof row?.name === 'string' && /^[A-Za-z0-9][A-Za-z0-9_.+-]{0,159}$/.test(row.name) &&
          typeof row.version === 'string' && /^[0-9][A-Za-z0-9_.~+-]{0,159}$/.test(row.version)))) ||
        (plan.available === true && ((!Number.isSafeInteger(plan.downloadBytes) || plan.downloadBytes < 0) ||
         (plan.action === 'reuse' && plan.downloadBytes !== 0) ||
         plan.component?.protocol !== 'hysteria2' || !['verified-legacy-server', 'verified-managed-server', 'verified-server-package'].includes(plan.component.kind) ||
         !/^[0-9]+\.[0-9]+\.[0-9]+(?:-r[1-9][0-9]*)?$/.test(plan.component.version))))
      throw new PanelError('unavailable');
    approved = candidate;
  });
  renderSettings();
  if (approved) await openView('vpn-server-enable', { plan: approved });
}

async function requestVpnServerDisable() {
  if (draftSaving) { renderSettings(); return; }
  if (state.settings.vpnServerEnabled !== true) { renderSettings(); return; }
  await openView('vpn-server-disable', { plan: null });
  void api('vpnServer.plan').then((plan) => {
    if (modal.current?.name !== 'vpn-server-disable' || plan?.schema !== 1 ||
        plan.revision !== state.revision || typeof plan.available !== 'boolean' ||
        typeof plan.planSha256 !== 'string' || !/^[a-f0-9]{64}$/.test(plan.planSha256) ||
        (plan.removalAvailable !== undefined && typeof plan.removalAvailable !== 'boolean') ||
        (plan.removalAvailable === true && (plan.action !== 'reuse' || plan.component?.kind !== 'verified-managed-server'))) return;
    modal.current.data.plan = plan;
    const checkbox = $('[data-vpn-server-remove-component]');
    if (checkbox) checkbox.disabled = plan.removalAvailable !== true;
    const shared = $('[data-vpn-server-shared]');
    if (shared) shared.hidden = plan.removalAvailable === true || plan.available !== true;
  }).catch(() => {});
}

function renderVpnServerProgress(job) {
  const root = $('[data-vpn-server-plan]');
  if (!root) return;
  const percent = Math.max(0, Math.min(100, Number(job.progressPercent) || 0));
  const progress = element('progress', 'vpn-server-progress');
  progress.max = 100; progress.value = percent;
  progress.setAttribute('aria-label', t('vpn_server.progress', { percent }));
  root.replaceChildren(element('p', '', t('vpn_server.progress', { percent })), progress);
}

async function setVpnServer(enabled, removeComponent = false) {
  if (draftSaving) { renderSettings(); return; }
  const plan = views.at(-1)?.data.plan;
  if (removeComponent && (enabled || plan?.removalAvailable !== true)) throw new PanelError('unavailable');
  let saved = false;
  await operation(async () => {
    let next = await api('vpnServer.set', { revision: state.revision, enabled,
      confirmed: enabled || removeComponent,
      planSha256: enabled || removeComponent ? plan?.planSha256 || '' : '', removeComponent });
    if (next?.jobId) {
      const started = Date.now();
      while (!['SUCCEEDED', 'FAILED', 'RECOVERY_REQUIRED'].includes(next.state)) {
        renderVpnServerProgress(next);
        if (Date.now() - started > 960000) throw new PanelError('unavailable');
        await new Promise(resolve => setTimeout(resolve, 750));
        next = await api('vpnServer.job', { jobId: next.jobId });
      }
      renderVpnServerProgress(next);
      if (next.state !== 'SUCCEEDED') throw new PanelError(next.failureReason || 'vpn_server_unavailable');
      next = await api('state');
    }
    applyState(next);
    if (draft) { draft.revision = state.revision; draft.settings.vpnServerEnabled = state.settings.vpnServerEnabled; }
    saved = true;
    toast(t('settings.saved'));
  });
  if (saved && (enabled || views.at(-1)?.name === 'vpn-server-disable')) await back();
  renderSettings();
}

function showPairingsPreference() {
  const prefs = state?.panelAppearance;
  const hidden = pendingPairingsVisibility ?? (prefs?.hidePairedDevices === true);
  const entry = $('[data-paired-phone-button]');
  if (entry) entry.hidden = hidden;
  const toggle = $('[data-hide-pairings]');
  if (!toggle) return;
  toggle.closest('.setting-row').hidden = !prefs;
  toggle.checked = hidden;
  toggle.disabled = pendingPairingsVisibility !== null;
}

async function setPairingsVisibility(hidden) {
  if (!state?.panelAppearance || pendingPairingsVisibility !== null) return;
  const generation = epoch;
  pendingPairingsVisibility = hidden;
  showPairingsPreference();
  try {
    const result = await api('settings.pairingsVisibility', {revision: state.panelAppearance.revision, hidePairedDevices: hidden});
    if (generation !== epoch) return;
    if (!Number.isInteger(result?.revision) || result.hidePairedDevices !== hidden) throw new PanelError('unavailable');
    if (result.revision >= state.panelAppearance.revision) state.panelAppearance = result;
  } catch (error) {
    if (generation !== epoch) return;
    try {
      const actual = await api('state');
      if (generation === epoch) applyState(actual);
    } catch {}
    if (generation === epoch) toast(errorText(error), 'error');
  } finally {
    if (generation === epoch) { pendingPairingsVisibility = null; showPairingsPreference(); }
  }
}

function renderSettings() {
  if (!draft) return;
  showPairingsPreference();
  const serverToggle = $('[data-vpn-server-toggle]');
  if (serverToggle) serverToggle.checked = state.settings.vpnServerEnabled === true;
  for (const node of $$('[data-setting]')) {
    const value = node.dataset.setting === 'theme' ? panelTheme(draft.settings) : draft.settings[node.dataset.setting];
    if (node.type === 'checkbox') {
      node.checked = node.hasAttribute('data-setting-inverted')
        ? !Boolean(value) : Boolean(value);
    }
    else node.value = value;
  }
  palettes.render(document, panelTheme(draft.settings), picker => popups.parts(picker).menu, t);
  syncGamesControls();
  const languageSelect = $('[data-language]');
  if (languageSelect) languageSelect.value = draft.settings.language;
  const languageFlag = $('[data-language-flag]');
  if (languageFlag)
    languageFlag.src = countryFlagPath(languageFlags[draft.settings.language] || 'RU');
  const themeIcon = $('[data-theme-icon]');
  if (themeIcon) themeIcon.dataset.assetIcon =
    draft.settings.theme === 'light' ? 'sun' : 'moon';
  const scopeIcon = $('[data-scope-icon]');
  if (scopeIcon) scopeIcon.dataset.assetIcon =
    draft.settings.localScope === 'selected' ? 'devices' : 'world';
  syncSettingPickers($('[data-modal-stage]'));
}

function renderServerControl(data) {
  const server = state.servers.find((item) => item.id === data.id);
  if (!server) return;
  const active = Boolean(state.runtime?.connected &&
    state.runtime?.activeServerId === server.id);
  const desired = state.runtime?.desiredServerId === server.id;
  const card = $('[data-server-control-card]');
  card.dataset.id = server.id;
  card.setAttribute('aria-label', `${t('action.edit')} · ${server.name}`);
  $('[data-server-control-name]').textContent = server.name;
  setCountryLabel($('[data-server-control-country]'),
    serverCountryCode(server, state.runtime));
  const status = $('[data-server-control-status]');
  const label = t(active ? 'server.connected' : desired ?
    `server.${state.runtime.phase}` : 'server.stopped');
  if (status.textContent !== label) status.textContent = label;
  status.classList.toggle('is-online', active);
  status.classList.toggle('is-offline', !active &&
    (!desired || state.runtime.phase === 'disconnected'));
  const metrics = $('[data-server-control-metrics]');
  if (!metrics.childElementCount) metrics.append(serverMetricGrid(server));
  else updateServerMetrics(metrics, server);
  for (const button of $$('[data-server-toggle]')) {
    button.dataset.id = server.id;
    button.dataset.action = desired ? 'stop-server' : 'connect-server';
    button.classList.toggle('is-danger', desired);
    button.classList.toggle('is-accent', !desired);
    button.querySelector('span').textContent = t(desired
      ? 'action.stop' : 'action.connect');
    button.querySelector('use').setAttribute('href', desired
      ? '#icon-stop' : '#icon-play');
  }
}

function renderClientControl(data) {
  const client = state.clients.find((item) => item.id === data.id);
  if (!client) return;
  const card = $('[data-client-control-card]');
  card.dataset.id = client.id;
  card.setAttribute('aria-label', `${t('action.open_profile')} · ${client.name}`);
  $('[data-client-control-name]').textContent = client.name;
  const type = clientDeviceType(client.deviceType);
  $('[data-client-control-type]').textContent = t(`client.${type}`);
  $('[data-client-control-icon] use').setAttribute('href',
    `#icon-${clientDeviceIcon(type)}`);
  renderClientStatus($('[data-client-control-status]'), client.id);
  const observation = clientObservation(client.id);
  const received = observation?.traffic?.received ?? finite(client.metrics?.received) ?? 0;
  const sent = observation?.traffic?.sent ?? finite(client.metrics?.sent) ?? 0;
  $('[data-client-incoming]').textContent = formatBytes(received);
  $('[data-client-outgoing]').textContent = formatBytes(sent);
  const connected = observation?.lastSeen || client.metrics?.lastConnected;
  $('[data-client-last-connection]').textContent = connected
    ? lastConnection(connected)
    : received > 0 || sent > 0 ? t('client.connected_before') : '—';
}

const regionCaches = new Map();
const countryOptionStates = new WeakMap();
const countryFlagFrames = new WeakMap();
const countryOptionHeight = 42;

function regionCache() {
  if (regionCaches.has(language)) return regionCaches.get(language);
  let displayNames = null;
  try {
    displayNames = new Intl.DisplayNames([language], { type: 'region' });
  } catch {}
  const items = countryCodes.map((code) => ({
    code, label: displayNames?.of(code) || code
  })).sort((left, right) => left.label.localeCompare(
    right.label, language));
  const result = {
    items,
    labels: new Map(items.map((item) => [item.code, item.label]))
  };
  regionCaches.set(language, result);
  return result;
}

function regionName(code) {
  return regionCache().labels.get(code) || code;
}

function loadVisibleCountryFlags(list) {
  countryFlagFrames.delete(list);
  const first = Math.max(0,
    Math.floor(list.scrollTop / countryOptionHeight) - 2);
  const count = Math.ceil(list.clientHeight / countryOptionHeight) + 4;
  for (let index = first;
    index < Math.min(list.children.length, first + count); index += 1) {
    const image = $('[data-flag-src]', list.children[index]);
    if (!image) continue;
    image.src = image.dataset.flagSrc;
    delete image.dataset.flagSrc;
  }
}

function queueVisibleCountryFlags(list) {
  if (!list || countryFlagFrames.has(list)) return;
  countryFlagFrames.set(list, requestAnimationFrame(() =>
    loadVisibleCountryFlags(list)));
}

function syncPickerLabel(picker, current) {
  const trigger = $('[data-popup-trigger]', picker);
  const key = trigger?.dataset.pickerLabelKey;
  if (!key || !current) return;
  let label = $('[data-picker-label-text]', trigger);
  if (!label) {
    label = element('span', 'visually-hidden');
    label.dataset.pickerLabelText = '';
    label.id = `foxhole-picker-label-${++pickerLabelSequence}`;
    trigger.prepend(label);
  }
  if (!current.id) current.id = `foxhole-picker-value-${++pickerLabelSequence}`;
  label.dataset.i18n = key;
  label.textContent = t(key);
  trigger.setAttribute('aria-labelledby', `${label.id} ${current.id}`);
}

function syncRoutePicker(picker) {
  if (!picker) return;
  const input = $('[data-route-value]', picker);
  const route = input?.value === 'direct' ? 'direct' : 'vpn';
  if (input) input.value = route;
  $('[data-route-icon] use', picker)?.setAttribute('href',
    `#icon-${route === 'direct' ? 'globe' : 'shield'}`);
  const current = $('[data-route-current]', picker);
  if (current) {
    current.dataset.i18n = `route.${route}`;
    current.textContent = t(current.dataset.i18n);
  }
  syncPickerLabel(picker, current);
  for (const option of $$('[data-route]', picker))
    option.setAttribute('aria-selected', String(option.dataset.route === route));
}

function syncSettingPicker(picker) {
  if (!picker) return;
  const input = $('select', picker);
  const current = $('[data-setting-current]', picker);
  const selected = input?.selectedOptions[0];
  if (current) current.textContent = selected?.textContent?.trim() || '';
  syncPickerLabel(picker, current);
  for (const option of $$('[data-value]', picker))
    option.setAttribute('aria-selected', String(option.dataset.value ===
      input?.value));
  const typeIcon = $('[data-client-type-icon] use', picker);
  if (typeIcon) typeIcon.setAttribute('href',
    `#icon-${clientDeviceIcon(input?.value)}`);
}

function syncSettingPickers(root = document) {
  for (const picker of $$('[data-setting-picker]', root))
    syncSettingPicker(picker);
}

function syncRoutePickers(root = document) {
  for (const picker of $$('[data-route-picker]', root))
    syncRoutePicker(picker);
}

function setCountrySelection(code = '') {
  const input = $('[data-country-input]');
  const value = $('[data-country-selection]');
  if (!input || !value) return;
  input.value = countryCodes.includes(code) ? code : '';
  value.replaceChildren();
  if (input.value) {
    value.append(flagImage(input.value),
      element('span', '', regionName(input.value)),
      element('small', '', input.value));
  } else {
    value.textContent = t('exceptions.country_placeholder');
  }
  $('[data-country-add]').disabled = !input.value;
}

function renderCountryOptions(force = false) {
  const list = $('[data-country-options]');
  if (!list || !draft) return;
  const selected = $('[data-country-input]')?.value || '';
  const saved = new Set(draft.countries.map((item) => item.code));
  if (list.dataset.language !== language) {
    if (!force) return;
    const fragment = document.createDocumentFragment();
    for (const { code, label } of regionCache().items) {
      const button = element('button', 'country-option');
      button.type = 'button';
      button.dataset.action = 'select-country';
      button.dataset.code = code;
      button.setAttribute('role', 'option');
      button.disabled = saved.has(code);
      const active = selected === code;
      button.classList.toggle('is-selected', active);
      button.setAttribute('aria-selected', String(active));
      button.append(flagImage(code, 'country-flag', true),
        element('span', '', label),
        element('small', '', code));
      fragment.append(button);
    }
    list.replaceChildren(fragment);
    list.dataset.language = language;
    list.addEventListener('scroll', () =>
      queueVisibleCountryFlags(list), { passive: true });
    countryOptionStates.set(list, { saved, selected });
    return;
  }
  const prior = countryOptionStates.get(list) || {
    saved: new Set(), selected: ''
  };
  for (const code of new Set([...prior.saved, ...saved])) {
    if (prior.saved.has(code) === saved.has(code)) continue;
    const button = $(`[data-code="${code}"]`, list);
    if (button) button.disabled = saved.has(code);
  }
  for (const code of new Set([prior.selected, selected])) {
    if (!code) continue;
    const button = $(`[data-code="${code}"]`, list);
    if (!button) continue;
    const active = selected === code;
    button.classList.toggle('is-selected', active);
    button.setAttribute('aria-selected', String(active));
  }
  countryOptionStates.set(list, { saved, selected });
}

function renderExceptions() {
  if (!draft) return;
  setSectionCollapsed('saved-rules',
    storage.get('section.saved-rules') === '1');
  const filter = $('[data-rule-filter]');
  if (filter) {
    filter.value = ruleFilter;
  }
  setCountrySelection();
  syncRoutePickers($('[data-modal-stage]'));
  renderRules();
  renderDevicePicker();
  syncSiteAddState();
  void loadDhcpDevices();
}

function inlineRuleRoute(type, id, route) {
  const picker = element('span', 'route-picker rule-inline-route');
  picker.dataset.routePicker = '';
  picker.dataset.popup = '';
  const input = element('input');
  input.type = 'hidden';
  input.value = route;
  input.dataset.routeValue = '';
  input.dataset.ruleInline = '';
  input.dataset.ruleType = type;
  input.dataset.ruleId = id;
  const trigger = element('button', 'route-picker-trigger');
  trigger.type = 'button';
  trigger.dataset.action = 'toggle-popup';
  trigger.dataset.popupTrigger = '';
  trigger.setAttribute('aria-expanded', 'false');
  trigger.dataset.pickerLabelKey = 'exceptions.route_label';
  const current = element('span');
  current.dataset.routeCurrent = '';
  const routeIcon = icon(route === 'direct' ? 'globe' : 'shield');
  routeIcon.dataset.routeIcon = '';
  trigger.append(routeIcon, current, icon('chevron'));
  picker.append(input, trigger);
  syncRoutePicker(picker);
  return picker;
}

function prepareRuleMenu(picker) {
  if (!picker?.matches('.rule-inline-route') ||
      $('[data-popup-menu]', picker)) return;
  const menu = element('div', 'route-picker-menu rule-route-menu');
  menu.dataset.routeMenu = '';
  menu.dataset.popupMenu = '';
  menu.hidden = true;
  menu.setAttribute('role', 'listbox');
  for (const option of ['vpn', 'direct']) {
    const button = element('button');
    button.append(icon(option === 'direct' ? 'globe' : 'shield'),
      element('span', '', t(`route.${option}`)));
    button.type = 'button';
    button.dataset.action = 'select-route';
    button.dataset.route = option;
    button.setAttribute('role', 'option');
    menu.append(button);
  }
  picker.append(menu);
  syncRoutePicker(picker);
}

function syncGamesControls() {
  if (!draft) return;
  const disabled = !draft.settings.localRules || draft.settings.localScope !== 'all' ||
    !draft.countries.some(item => item.route === 'direct');
  for (const input of $$('[data-setting="gamesDirect"]')) {
    input.checked = draft.settings.gamesDirect === true;
    input.disabled = disabled;
  }
}

function renderRules() {
  const list = $('[data-saved-rule-list]');
  const table = $('[data-rule-table="saved"]');
  if (!list || !table || !draft) return;
  list.replaceChildren();
  const append = (type, id, name, symbol, details, route, remove) => {
    const row = element('div', 'rule-row');
    row.dataset.ruleType = type;
    row.dataset.ruleId = id;
    const copy = element('span', 'rule-copy', name);
    if (details) copy.append(element('small', '', details));
    const identity = element('span', 'rule-name-cell');
    identity.append(symbol, copy);
    const routeCell = element('span', 'rule-route-cell');
    routeCell.append(inlineRuleRoute(type, id, route));
    const actions = element('span', 'rule-actions');
    actions.append(actionButton(remove, 'trash', 'action.delete', id));
    row.append(identity, routeCell, actions);
    list.append(row);
  };
  if (ruleFilter === 'all' || ruleFilter === 'country') {
    for (const country of draft.countries) {
      append('country', country.code, regionName(country.code),
        flagImage(country.code), '', country.route, 'remove-country');
    }
  }
  if (ruleFilter === 'all' || ruleFilter === 'address') {
    for (const device of draft.devices) {
      const label = device.name || device.address || device.mac;
      const details = [device.address, device.mac].filter((value) =>
        value && value !== label).join(' · ');
      append('address', device.id, label, icon(networkDeviceIcon(device)),
        details, device.route, 'remove-address');
    }
  }
  if (ruleFilter === 'all' || ruleFilter === 'site') {
    for (const site of draft.sites) {
      append('site', site.id, site.pattern, icon('globe'), '',
        site.route, 'remove-site');
    }
  }
  const total = draft.countries.length + draft.devices.length +
    draft.sites.length;
  const visible = list.childElementCount;
  table.classList.toggle('is-empty', !visible);
  list.classList.toggle('is-empty', !visible);
  $('[data-rule-table-head]').hidden = !visible ||
    $('[data-section-toggle="saved-rules"]').getAttribute('aria-expanded') === 'false';
  if (!visible) {
    const empty = element('div',
      'empty-state is-entity-empty is-rule-empty');
    empty.append(icon('info'), element('strong', '',
      t(total ? 'exceptions.no_filtered_rules' :
        'exceptions.no_saved_rules')));
    list.append(empty);
  }
  renderCountryOptions();
}

function addCountry() {
  const code = $('[data-country-input]').value;
  if (!countryCodes.includes(code) ||
      draft.countries.some((item) => item.code === code)) return;
  const route = $('[data-country-route]').value === 'vpn' ? 'vpn' : 'direct';
  draft.countries.push({ code, route });
  setCountrySelection();
  popups.setOpen($('[data-country-picker]'), false);
  renderRules();
}

async function submitRouteRules(save) {
  if (modal.current?.name !== 'exceptions' || !draft) return;
  await operation(async () => {
    const payload = clone(draft);
    if (!save) {
      const result = await api('routing.test', payload);
      if (result?.valid !== true) throw new PanelError('invalid_settings');
      toast(t('exceptions.rules_valid'));
      return;
    }
    applyState(await api('settings', payload));
    toast(t('settings.saved'));
    return true;
  }, save);
}

function routeRulesView() {
  return modal.find('exceptions');
}

function selectedDeviceMacs() {
  const view = routeRulesView();
  if (!view) return [];
  view.data.selectedDevices ||= [];
  return view.data.selectedDevices;
}

function renderDevicePicker() {
  const list = $('[data-dhcp-device-list]');
  const value = $('[data-device-selection]');
  if (!list || !value) return;
  const selected = selectedDeviceMacs();
  list.replaceChildren();
  if (dhcpLoading) {
    list.append(element('p', 'list-empty foxhole-loading foxhole-scan', t('exceptions.devices_loading')));
  } else if (!dhcpDevices.length) {
    list.append(element('p', 'list-empty', t(dhcpFailed
      ? 'exceptions.devices_unavailable' : 'exceptions.no_devices')));
  }
  for (const device of dhcpDevices) {
    const row = element('label', 'device-table-row');
    const input = document.createElement('input');
    input.type = 'checkbox';
    input.value = device.mac;
    input.checked = selected.includes(device.mac);
    input.dataset.dhcpDevice = '';
    const deviceName = element('span', 'device-name');
    deviceName.append(icon(networkDeviceIcon(device)),
      element('span', 'device-name-text', device.name));
    row.append(input, deviceName,
      element('span', '', device.address), element('span', '', device.mac));
    list.append(row);
  }
  syncDevicePickerSelection();
  popups.invalidate(list.closest('[data-popup]'));
}

function syncDevicePickerSelection() {
  const value = $('[data-device-selection]');
  if (!value) return;
  const selected = selectedDeviceMacs();
  for (const input of $$('[data-dhcp-device]')) {
    const checked = selected.includes(input.value);
    input.checked = checked;
    input.closest('.device-table-row')?.classList.toggle('is-selected',
      checked);
  }
  const names = selected.map((mac) =>
    dhcpDevices.find((item) => item.mac === mac)?.name || mac);
  value.textContent = names.length ? names.join(' · ') :
    t('exceptions.device_placeholder');
  const add = $('[data-device-add]');
  if (add) add.disabled = !selected.length;
}

function syncSiteAddState() {
  const input = $('[data-site-input]');
  const add = $('[data-site-add]');
  if (input && add) add.disabled = !input.value.trim();
}

async function loadDhcpDevices() {
  if (dhcpLoading || dhcpLoaded || !token) return;
  dhcpLoading = true;
  dhcpFailed = false;
  renderDevicePicker();
  try {
    const result = await api('device.list');
    dhcpDevices = (Array.isArray(result?.devices) ? result.devices : [])
      .map((item) => ({
        name: String(item.name || item.address || '').slice(0, 64),
        address: String(item.address || ''),
        mac: normalizeMac(item.mac)
      }))
      .filter((item) => item.name && validAddress(item.address) && item.mac);
    dhcpLoaded = true;
  } catch {
    dhcpFailed = true;
  } finally {
    dhcpLoading = false;
    renderDevicePicker();
  }
}

function addSelectedDevices() {
  const form = $('[data-selected-device-form]');
  const selected = selectedDeviceMacs();
  if (!selected.length) throw new PanelError('device_required');
  const route = form.elements.route.value === 'direct' ? 'direct' : 'vpn';
  let added = 0;
  for (const mac of selected) {
    const device = dhcpDevices.find((item) => item.mac === mac);
    if (!device || draft.devices.some((item) => item.mac === mac)) continue;
    draft.devices.push({
      id: randomId('device'), name: device.name,
      address: device.address, mac, bindMac: true, route
    });
    added += 1;
  }
  if (!added) throw new PanelError('duplicate_rule');
  routeRulesView().data.selectedDevices = [];
  popups.setOpen($('[data-device-picker]').closest('[data-popup]'), false);
  renderRules();
  renderDevicePicker();
  return true;
}

function syncManualFields() {
  const form = $('[data-manual-device-form]');
  if (!form) return;
  const mac = form.elements.kind.value === 'mac';
  const input = form.elements.value;
  input.value = mac ? maskMac(input.value) : maskIpv4(input.value);
  input.maxLength = mac ? 17 : 18;
  input.inputMode = mac ? 'text' : 'decimal';
  input.placeholder = t(mac ? 'exceptions.mac_placeholder' :
    'exceptions.ip_placeholder');
  $('[data-manual-bind-row]').hidden = mac;
  form.elements.bindMac.disabled = mac;
  syncRoutePickers(form);
}

function selectedRule(data) {
  if (!draft || !data) return null;
  if (data.type === 'country') return draft.countries.find((item) =>
    item.code === data.id);
  if (data.type === 'address') return draft.devices.find((item) =>
    item.id === data.id);
  if (data.type === 'site') return draft.sites.find((item) =>
    item.id === data.id);
  return null;
}

async function saveManualDevice() {
  let saved = false;
  await operation(async () => {
    const form = $('[data-manual-device-form]');
    const kind = form.elements.kind.value;
    const value = form.elements.value.value.trim();
    const route = form.elements.route.value === 'direct' ? 'direct' : 'vpn';
    let address = null, mac = null;
    let bindMac = kind === 'mac' || form.elements.bindMac.checked;
    if (kind === 'mac') {
      mac = normalizeMac(value);
      if (!mac) throw new PanelError('invalid_mac');
    } else {
      address = value;
      if (!validAddress(address)) throw new PanelError('invalid_address');
      if (bindMac) {
        const result = await api('device.resolve', { address });
        mac = normalizeMac(result?.mac);
        if (!mac) throw new PanelError('mac_not_found');
      }
    }
    const duplicate = draft.devices.some((item) =>
      mac ? item.mac === mac : item.address === address);
    if (duplicate) throw new PanelError('duplicate_rule');
    draft.devices.push({
      id: randomId('device'), name: value, address, mac, bindMac,
      route
    });
    saved = true;
    return true;
  });
  if (saved) await back();
}

function addSite() {
  const form = $('[data-site-form]');
  const pattern = normalizeSitePattern(form.elements.pattern.value);
  const route = form.elements.route.value === 'direct' ? 'direct' : 'vpn';
  if (draft.sites.some((site) => site.pattern.toLowerCase() === pattern.toLowerCase())) {
    throw new PanelError('duplicate_site');
  }
  draft.sites.push({ id: randomId('site'), pattern, route });
  form.elements.pattern.value = '';
  syncSiteAddState();
  renderRules();
  return true;
}

function renderManagement() {
  const view = views[views.length - 1];
  const selected = view.data.tab || 'servers';
  for (const type of ['server', 'client']) {
    const list = $(`[data-management-${type}s]`);
    const items = state[`${type}s`];
    const rows = document.createDocumentFragment();
    for (const item of items) {
      const row = element('div', 'management-row');
      row.append(icon(type === 'server' ? 'server' :
        clientDeviceIcon(item.deviceType)));
      const name = element('span', 'management-name');
      const title = element('span', 'server-title');
      title.append(element('strong', '', item.name));
      if (type === 'server') {
        const country = element('span', 'inline-country');
        setCountryLabel(country, serverCountryCode(item, state.runtime));
        title.append(country);
      }
      name.append(title);
      if (type === 'client') name.append(element('small', '',
        t(item.provisioned ? 'client.ready' : 'client.inactive')));
      const actions = element('div', 'row-actions');
      actions.append(actionButton(type === 'server' ? 'edit-server' : 'view-client', type === 'server' ? 'edit' : 'eye', type === 'server' ? 'action.edit' : 'action.view', item.id));
      actions.append(actionButton(`delete-${type}`, 'trash', 'action.delete', item.id));
      row.append(name, actions);
      rows.append(row);
    }
    if (!items.length) rows.append(emptyEntity(type));
    list.replaceChildren(rows);
    $(`[data-${type}-count]`).textContent = items.length;
  }
  for (const button of $$('[data-network-tab]')) {
    const active = button.dataset.networkTab === selected;
    button.setAttribute('aria-selected', String(active));
    button.classList.toggle('is-active', active);
    button.tabIndex = active ? 0 : -1;
  }
  for (const panel of $$('[data-network-panel]')) panel.hidden = panel.dataset.networkPanel !== selected;
}

function safeQr(markup) {
  if (typeof markup !== 'string' || markup.length > 500000) return null;
  const parsed = new DOMParser().parseFromString(markup, 'image/svg+xml');
  if (parsed.querySelector('parsererror') || parsed.documentElement.localName !== 'svg') return null;
  const tags = new Set(['svg', 'g', 'rect', 'path', 'title']);
  const attributes = new Set(['xmlns', 'version', 'viewBox', 'width', 'height', 'x', 'y', 'd', 'fill', 'stroke', 'stroke-width', 'shape-rendering', 'transform', 'rx', 'ry']);
  for (const node of [parsed.documentElement, ...parsed.documentElement.querySelectorAll('*')]) {
    if (!tags.has(node.localName)) { node.remove(); continue; }
    for (const attribute of [...node.attributes]) {
      if (!attributes.has(attribute.name) || /url\s*\(|javascript:|data:/i.test(attribute.value)) node.removeAttribute(attribute.name);
    }
  }
  parsed.documentElement.setAttribute('shape-rendering', 'crispEdges');
  parsed.documentElement.setAttribute('preserveAspectRatio', 'xMidYMid meet');
  return document.importNode(parsed.documentElement, true);
}

function renderClientView(data) {
  const exported = data.export;
  const pending = data.creating || (data.managed && !exported && !data.failure);
  $('[data-client-form]').hidden = Boolean(exported || pending || data.failure);
  $('[data-client-pending]').hidden = !pending;
  $('[data-client-failure]').hidden = !data.failure;
  if (data.failure) $('[data-client-failure-message]').textContent = errorText(data.failure);
  if (pending || data.failure) { $('[data-client-result]').hidden = true; return; }
  if (!exported) {
    $('[data-client-name]').value = data.name || '';
    $('[data-client-type]').value = clientDeviceType(data.deviceType);
    syncSettingPicker($('[data-client-type]').closest(
      '[data-setting-picker]'));
    return;
  }
  $('[data-client-form]').hidden = true;
  $('[data-client-result]').hidden = false;
  $('[data-client-result-name]').textContent = exported.name;
  $('[data-client-lan-row]').hidden = !exported.provisioned || !exported.lanAccessConfigurable;
  $('[data-client-lan]').checked = exported.allowLan === true;
  $('[data-client-config]').textContent = exported.config || exported.uri || '';
  const qr = safeQr(exported.qrSvg);
  const qrFrame = $('[data-client-qr]');
  qrFrame.replaceChildren(...(qr ? [qr] : []));
  qrFrame.hidden = !qr;
  if (!qr) toast(t('client.qr_unavailable'), 'error');
  setClientNameEditing(false);
}

function setClientNameEditing(editing) {
  const form = $('[data-client-rename-form]');
  if (!form) return;
  form.hidden = !editing;
  $('[data-client-result-title]').hidden = editing;
  $('[data-action="regenerate-client-config"]').disabled = editing;

  if (editing) {
    const input = $('[data-client-rename-input]');
    input.value = modal.current.data.export.name;
    input.focus({ preventScroll: true });
    input.select();
  }
}

async function saveClientName() {
  const view = modal.current;
  if (view?.name !== 'client-device' || !view.data.export) return;
  let exported;
  await operation(async () => {
    const name = $('[data-client-rename-input]').value.trim();
    if (!name || name.length > 48 || /[\u0000-\u001f\u007f]/.test(name))
      throw new PanelError('invalid_name');
    const result = await api('client.update', {
      revision: state.revision, id: view.data.export.id, name
    });
    applyState(result.state);
    if (draft) draft.revision = state.revision;
    exported = result.client;
  });
  if (!exported) return;
  view.data.export = exported;
  renderClientView(view.data);
  $('[data-action="edit-client-name"]').focus({ preventScroll: true });
  toast(t('client.renamed'));
}

async function regenerateClient() {
  const clientView = modal.find('client-device');
  if (!clientView?.data.export) return;
  let exported;
  await operation(async () => {
    const result = await api('client.get', { id: clientView.data.export.id });
    exported = result.export;
  });
  if (!exported) return;
  clientView.data.export = exported;
  await back();
  toast(t('client.regenerated'));
}

function settingsDraft(source = state) {
  return {
    revision: source.revision,
    settings: clone(source.settings),
    countries: clone(source.countries),
    devices: clone(source.devices),
    sites: clone(source.sites)
  };
}

function beginSettingsDraft() {
  draftSession += 1;
  draft = settingsDraft();
  draftChange = 0;
  draftSaved = 0;
  draftGeneralChange = 0;
  draftGamesChange = 0;
  draftNoticeKey = null;
}

function refreshDraftView() {
  const name = views.at(-1)?.name;
  appearance(draft?.settings || state.settings);
  if (name === 'settings-home' || name === 'interface-settings')
    renderSettings();
  if (name === 'exceptions') renderExceptions();
}

async function persistDraft() {
  if (!draft || draftSaving || draftSaved >= draftChange) return;
  const session = draftSession;
  draftSaving = true;
  const stage = $('[data-modal-stage]');
  stage.setAttribute('aria-busy', 'true');
  dialog.classList.add('is-applying');
  let retried = false;
  try {
    while (draft && session === draftSession &&
        draftSaved < draftChange) {
      const version = draftChange;
      const noticeKey = draftNoticeKey;
      const gamesOnly = draftGeneralChange <= draftSaved;
      const payload = gamesOnly ? settingsDraft() : clone(draft);
      if (gamesOnly) payload.settings.gamesDirect = draft.settings.gamesDirect;
      else if (draftGamesChange <= draftSaved) delete payload.settings.gamesDirect;
      try {
        const next = await api('settings', {
          revision: payload.revision,
          settings: payload.settings,
          countries: payload.countries,
          devices: payload.devices,
          sites: payload.sites
        });
        applyState(next);
        if (!draft || session !== draftSession) break;
        draft.revision = state.revision;
        draftSaved = version;
        if (draftSaved >= draftChange) {
          draft.settings.gamesDirect = state.settings.gamesDirect;
          syncGamesControls();
          if (gamesOnly && retried) {
            draft = settingsDraft();
            refreshDraftView();
          }
          if (noticeKey) {
            toast(t(noticeKey));
            draftNoticeKey = null;
          }
        }
        retried = false;
        storage.set('language', state.settings.language);

      } catch (error) {
        if (error.code === 'revision_conflict' && !retried) {
          retried = true;
          try {
            applyState(await api('state'));
            if (draft && session === draftSession)
              draft.revision = state.revision;
            continue;
          } catch {}
        }
        const text = errorText(error);
        toast(text, 'error');
        if (draft && session === draftSession) {
          draft = settingsDraft();
          draftSaved = draftChange;
          refreshDraftView();
        }
        break;
      }
    }
  } finally {
    draftSaving = false;
    stage.removeAttribute('aria-busy');
    dialog.classList.remove('is-applying');
    if (draft && draftSaved < draftChange) void persistDraft();
  }
}

function queueDraftSave(noticeKey = 'settings.saved', gamesOnly = false) {
  if (!draft) return;
  draftNoticeKey = noticeKey;
  draftChange += 1;
  if (gamesOnly) draftGamesChange = draftChange;
  else draftGeneralChange = draftChange;
  void persistDraft();
}

function serverTestNotice(result) {
  if (result?.valid !== true) return { key: 'server.test_invalid', tone: 'error' };
  const check = result.reachability;
  if (check?.reachable === true && check.code === 'reachable') {
    if (check.scope === 'tcp') return { key: 'server.test_tcp', tone: 'success' };
    if (check.scope === 'host') return { key: 'server.test_host', tone: 'info' };
  }
  if (check?.code === 'blocked_address') return { key: 'server.test_blocked', tone: 'info' };
  return { key: 'server.test_unconfirmed', tone: 'info' };
}

function newServerSubscription(view, config) {
  return view?.name === 'server-config' && !view.data.id && /^(https|ttps):\/\//.test(config.trim());
}

function syncServerTestAction(view) {
  const config = $('[data-server-config]'), button = $('[data-action="test-server"]');
  if (config && button) {
    button.hidden = newServerSubscription(view, config.value);
    button.closest('.modal-footer').classList.toggle('is-single', button.hidden);
  }
}

async function testServer() {
  const config = $('[data-server-config]').value, view = views.at(-1);
  if (newServerSubscription(view, config)) return;
  await operation(async () => {
    toast(t('server.testing'), 'info');
    const result = await api('server.test', {
      config, engine: view?.data.engine || '', reachability: true
    });
    const notice = serverTestNotice(result);
    toast(t(notice.key), notice.tone);
  });
}

async function saveServer() {
  await operation(async () => {
    const view = views[views.length - 1];
    const name = $('[data-server-name]').value.trim();
    if (view.data.id && !name) throw new PanelError('invalid_name');
    const next = await api('server.save', {
      revision: state.revision, name,
      config: $('[data-server-config]').value,
      engine: view.data.engine || '',
      subscription: view.data.subscription || {},
      ...(view.data.id ? { id: view.data.id } : {})
    });
    applyState(next);
    if (draft) draft.revision = state.revision;
    toast(t('server.saved_notice'));
    return true;
  }, true);
}

async function controlServer(id, stop) {
  await operation(async () => {
    const next = await api(stop ? 'server.stop' : 'server.start', {
      revision: state.revision,
      ...(!stop ? { id } : {})
    });
    applyState(next);
    const current = views.at(-1);
    if (current?.name === 'server-control') renderServerControl(current.data);
    return true;
  });
  if (token) void poll();
}

async function createClient() {
  const view = modal.current;
  if (view?.name !== 'client-device' || view.data.managed || view.data.export) return;
  let exported;
  await operation(async () => {
    const form = $('[data-client-form]');
    const name = form.elements.name.value.trim();
    const deviceType = form.elements.deviceType.value;
    if (!name || name.length > 48 || /[\u0000-\u001f\u007f]/.test(name)) throw new PanelError('invalid_name');
    view.data.name = name; view.data.deviceType = deviceType; view.data.creating = true;
    $('#modal-shell').classList.add('has-client-export');
    renderClientView(view.data);
    const result = await api('client.save', { revision: state.revision, name, deviceType, ...(state.servers[0] ? { serverId: state.servers[0].id } : {}) });
    applyState(result.state);
    if (draft) draft.revision = state.revision;
    exported = result.client;
  });
  if (view !== modal.current) return;
  delete view.data.creating;
  if (exported) {
    view.data = { export: exported, titleKey: 'client.export_title' };
    renderModalChrome(view);
    renderClientView(view.data);
    toast(t('client.saved_notice'));
  } else {
    $('#modal-shell').classList.remove('has-client-export');
    renderClientView(view.data);
  }
}

async function savePin() {
  const form = $('[data-pin-change-form]');
  const first = $('[data-new-pin]').value;
  const repeat = $('[data-repeat-pin]').value;
  if (!/^\d{6}$/.test(first) || first !== repeat) {
    form.classList.remove('is-error');
    void form.offsetWidth;
    form.classList.add('is-error');
    toast(t('error.pin_mismatch'), 'error');
    return;
  }
  form.classList.remove('is-error');
  const accepted = $('[data-license-accept]')?.checked === true;
  if (licenseRequired && (!accepted || licenseRequiredVersion !== LICENSE_VERSION)) {
    toast(t('error.license_required'), 'error');
    return;
  }
  const setup = pinSetupRequired;
  const setupUpdates = autoUpdateSetupEligible;
  const autoUpdates = $('[data-initial-auto-update]')?.checked === true;
  let saved = false;
  let policyError = null;
  await operation(async () => {
    const result = await api('pin.change', { newPin: first,
      ...(setupUpdates && initialAutoUpdateSupported ? { initialAutoUpdateEnabled: autoUpdates } : {}),
      licenseAccepted: licenseRequired && accepted, licenseVersion: licenseRequired && accepted ? LICENSE_VERSION : 0 });
    if (typeof result.token !== 'string' || !/^[a-f0-9]{64}$/.test(result.token)) throw new PanelError('unavailable');
    token = result.token;
    pinSetupRequired = false;
    autoUpdateSetupEligible = false;
    licenseRequired = false;
    $('[data-pin-change-form]').reset();
    saved = true;
    if (setupUpdates && !initialAutoUpdateSupported && result.autoUpdateSetupEligible === true) {
      try { await initializeUpdatePolicy(true, autoUpdates, api); }
      catch (error) { policyError = error; }
    }
  });
  if (!saved) return;
  if (policyError) {
    toast(errorText(policyError), 'error');
    await openView('updates', {}, true);
    return;
  }
  toast(t('pin_change.success'));
  if (setup) {
    await openView('help', {}, true);
    void poll();
  } else await back();
}

function renderLicenseGate() {
  $$('[data-auto-update-setup]').forEach(node => { node.hidden = !autoUpdateSetupEligible; });
  const updates = $('[data-initial-auto-update]');
  if (updates) updates.disabled = !autoUpdateSetupEligible;
  $$('[data-license-setup]').forEach(node => { node.hidden = !licenseRequired; });
  const accept = $('[data-license-accept]');
  if (accept) {
    accept.required = licenseRequired;
    accept.disabled = !licenseRequired;
  }
}

function syncPinSaveState() {
  const first = $('[data-new-pin]')?.value || '';
  const repeat = $('[data-repeat-pin]')?.value || '';
  const disabled = !/^[0-9]{6}$/.test(first) || first !== repeat || (licenseRequired &&
    (!$('[data-license-accept]')?.checked || licenseRequiredVersion !== LICENSE_VERSION));
  const save = $('[data-modal-footer] [data-action="save-pin"]');
  if (save) save.disabled = disabled;
  $('[data-pin-change-form]')?.classList.remove('is-error');
}

function setSectionCollapsed(id, collapsed) {
  const button = $(`[data-section-toggle="${id}"]`);
  const body = $(`[data-section-body="${id}"]`);
  if (!button || !body) return;
  const key = collapsed ? 'action.expand' : 'action.collapse';
  button.classList.toggle('is-collapsed', collapsed);
  button.setAttribute('aria-expanded', String(!collapsed));
  const heading = $(`[data-section-id="${id}"]`);
  heading?.setAttribute('aria-expanded', String(!collapsed));
  button.setAttribute('aria-label', t(key));
  button.title = t(key);
  button.dataset.i18nTitle = key;
  button.dataset.i18nAriaLabel = key;
  const label = heading?.querySelector('[data-collapse-label]') || $('.visually-hidden[data-i18n]', button);
  if (label) {
    label.dataset.i18n = key;
    label.textContent = t(key);
  }
  body.classList.toggle('is-collapsed', collapsed);
  body.closest('.entity-section')?.classList.toggle('is-collapsed',
    collapsed);
  body.inert = collapsed;
  body.setAttribute('aria-hidden', String(collapsed));
  storage.set(`section.${id}`, collapsed ? '1' : '0');
  if (id === 'saved-rules' && $('[data-rule-table-head]'))
    $('[data-rule-table-head]').hidden = collapsed ||
      $('[data-rule-table="saved"]')?.classList.contains('is-empty');
  if (id === 'status') {
    $('[data-period-control]').hidden = collapsed;
    $('.intro').classList.toggle('is-collapsed', collapsed);
    charts.draw();
  }
}

async function operation(task, closeOnSuccess = false) {
  if (busy) return;
  setBusy(true);

  let success = false;
  try { success = await task(); }
  catch (error) {
    if (error.code === 'revision_conflict') {
      try { applyState(await api('state')); } catch {}
    }
    if (error.code === 'locked' || error.code === 'unauthorized' ||
        error.code === 'luci_required') localLock();
    else {
      const text = errorText(error);
      toast(text, 'error');
    }
  } finally { setBusy(false); }
  if (closeOnSuccess && success) {
    if (views.length > 1 && views.some((view) => view.name === 'network-management')) await back();
    else await closeModal();
  }
}

async function readClientProfile(view) {
  if (!view?.data.managed || view.data.reading || view.data.export) return;
  const scope = epoch, id = view.data.id;
  const active = () => epoch === scope && token && modal.current === view && !modal.transitioning;
  view.data.reading = true;
  delete view.data.failure;
  renderClientView(view.data);
  try {
    const reply = await api('client.get', { id });
    if (!active()) return;
    const profile = reply?.export || reply;
    if (!profile || typeof profile !== 'object' || typeof profile.name !== 'string' ||
        (reply.id != null && reply.id !== id) || (profile.id != null && profile.id !== id)) throw new PanelError('unavailable');
    view.data.export = profile;
  } catch (error) {
    if (!active()) return;
    if (['locked','unauthorized','luci_required'].includes(error.code)) { localLock(); return; }
    view.data.failure = error;
  } finally {
    view.data.reading = false;
    if (active()) {
      renderClientView(view.data);
      const remove = $('[data-modal-footer] [data-action="delete-client"]');
      if (remove) remove.disabled = !view.data.export;
    }
  }
}

async function loadEntity(type, id) {
  if (type === 'client') {
    await openView('client-device', { id, managed: true, titleKey: 'client.export_title' });
    const view = modal.current;
    if (view?.name === 'client-device' && view.data.id === id) await readClientProfile(view);
    return;
  }
  let data;
  await operation(async () => { data = await api('server.get', { id }); });
  if (data) await openView('server-config', { id: data.id, name: data.name, config: data.config,
    engine: data.engine || '', subscription: data.subscription || null, titleKey: 'server.edit_title' });
}

async function deleteEntity() {
  const { type, item } = views[views.length - 1].data;
  if (type === 'country') {
    draft.countries = draft.countries.filter((entry) => entry.code !== item.id);
  } else if (type === 'address') {
    draft.devices = draft.devices.filter((entry) => entry.id !== item.id);
  } else if (type === 'site') {
    draft.sites = draft.sites.filter((entry) => entry.id !== item.id);
  }
  if (['country', 'address', 'site'].includes(type)) {
    await back();
    return;
  }
  let deleted = false;
  await operation(async () => {
    if (type === 'server' || type === 'client') {
      const next = await api(`${type}.delete`, {
        revision: state.revision, id: item.id
      });
      applyState(next);
      if (draft) draft.revision = state.revision;
    } else {
      throw new PanelError('unavailable');
    }
    deleted = true;
    return true;
  });
  if (!deleted) return;
  toast(t('delete.success'));
  const parent = views.at(-2);
  if (parent?.name === 'server-control' || parent?.name === 'client-control' ||
      (parent?.name === 'client-device' && parent.data?.managed))
    await closeModal();
  else await back();
}

async function copyConfig() {
  const config = $('[data-client-config]').textContent;
  try {
    if (navigator.clipboard?.writeText) await navigator.clipboard.writeText(config);
    else {
      const field = element('textarea', 'copy-buffer');
      field.value = config;
      $('#modal-shell').append(field);
      field.select();
      const copied = document.execCommand('copy');
      field.remove();
      if (!copied) throw new Error();
    }
    toast(t('client.copied'));
  } catch { toast(t('error.copy_failed'), 'error'); }
}

function renderRouterStats() {
  if (!$('[data-router-metrics]')) return;
  const stats = charts.stats();
  const latest = stats.latest;
  const metrics = $('[data-router-metrics]');
  metrics.replaceChildren();
  const uptime = latest?.uptime == null ? '—' : t('router.uptime_value', { hours: Math.floor(latest.uptime / 3600), minutes: Math.floor(latest.uptime % 3600 / 60) });
  const values = { uptime, load: latest?.load == null ? '—' : latest.load.toFixed(2), cpu: latest?.cpu == null ? '—' : `${latest.cpu.toFixed(1)}%`, ram: latest?.ram == null ? '—' : `${latest.ram.toFixed(1)}%` };
  for (const [key, value] of Object.entries(values)) {
    const card = element('div', 'router-metric');
    card.append(element('small', '', t(`router.${key}`)), element('strong', '', value));
    metrics.append(card);
  }
  for (const key of ['wan', 'lan']) {
    const body = $(`[data-interface-stats="${key}"]`);
    body.replaceChildren();
    for (const direction of ['rx', 'tx']) {
      const row = element('tr');
      row.append(element('th', '', t(`router.${direction}`)));
      row.append(element('td', '', formatBytes(stats[key][direction].total)));
      row.append(element('td', '', formatBytes(stats[key][direction].average, true)));
      row.append(element('td', '', formatBytes(stats[key][direction].peak, true)));
      const chart = element('td', 'router-history');
      chart.append(rateSparkline(charts.rateSeries(key, direction)));
      row.append(chart);
      body.append(row);
    }
  }
}

function rateSparkline(series) {
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  svg.classList.add('router-sparkline');
  svg.setAttribute('viewBox', '0 0 72 24');
  svg.setAttribute('aria-hidden', 'true');
  const line = document.createElementNS('http://www.w3.org/2000/svg',
    'polyline');
  const values = series.map((item) => item.value);
  const peak = Math.max(1, ...values);
  const start = series[0]?.time || Date.now() - 360000;
  const end = Math.max(start + 1, series.at(-1)?.time || Date.now());
  line.setAttribute('points', series.map((item) => {
    const x = 1 + (item.time - start) / (end - start) * 70;
    const y = 22 - item.value / peak * 20;
    return `${x.toFixed(1)},${y.toFixed(1)}`;
  }).join(' '));
  svg.append(line);
  return svg;
}

function showTelemetryStatus(key) {
  const notice = $('[data-telemetry-notice]');
  notice.hidden = !key;
  if (key) { notice.dataset.i18n = key; notice.textContent = t(key); }
  else { delete notice.dataset.i18n; notice.textContent = ''; }
}

function stopPolling() { clearTimeout(pollTimer); pollTimer = 0; }

async function refreshClientStatuses() {
  if (!state?.settings.vpnServerEnabled || !state.clients.length ||
      clientStatusNeedsTls || performance.now() < clientStatusNextPoll) return;
  clientStatusNextPoll = performance.now() + 15000;
  const scope = epoch, revision = state.revision;
  try {
    const value = await api('client.status', { includeTraffic: true });
    if (scope !== epoch || revision !== state?.revision) return;
    if (value.schema !== 1 || value.revision !== revision || !Array.isArray(value.clients)) {
      clientStatusRevision = null;
    } else {
      const profiles = new Set(state.clients.map(client => client.id));
      const observed = new Map();
      for (const row of value.clients) {
        if (!profiles.has(row?.id)) continue;
        observed.set(row.id, {
          online: typeof row.online === 'boolean' ? row.online : null,
          traffic: row.traffic,
          lastSeen: row.online === true ? Date.now() : clientObservations.get(row.id)?.lastSeen
        });
      }
      clientObservations = observed;
      clientStatusRevision = revision;
    }
  } catch (error) {
    if (scope !== epoch || revision !== state?.revision) return;
    clientStatusRevision = null;
    clientStatusNeedsTls = error.code === 'tls_required';
  }
  renderLists();
  const view = modal.current;
  if (view?.name === 'client-control' && !modal.transitioning) renderClientControl(view.data);
}

async function poll() {
  stopPolling();
  if (!token || document.hidden || polling) return;
  polling = true;
  void refreshClientStatuses();
  const currentEpoch = epoch;
  try {
    const payload = await api('telemetry', {currentOnly: false});
    if (currentEpoch !== epoch) return;
    telemetryAvailable = payload.available === true;
    showTelemetryStatus(telemetryAvailable ? null : 'dashboard.no_telemetry');
    if (payload.runtime) applyRuntime(payload.runtime, payload.sample);
    if (telemetryAvailable) charts.update(payload);
    failures = 0;
    renderRouterStats();
  } catch (error) {
    if (currentEpoch !== epoch) return;
    if (error.code === 'locked' || error.code === 'unauthorized' ||
        error.code === 'luci_required') localLock();
    else { failures++; showTelemetryStatus('dashboard.stale_notice'); }
  } finally {
    polling = false;
    renderRuntimeNotice();
    if (token && !document.hidden) pollTimer = setTimeout(poll, Math.min(60000, 5000 * 2 ** Math.min(failures, 4)));
  }
}

function renderPinCooldown() {
  clearTimeout(pinCooldownTimer);
  pinCooldownTimer = null;
  const seconds = Math.max(0, Math.ceil((pinCooldownDeadline - performance.now()) / 1000));
  $('#pin-input').disabled = !hasHost || seconds > 0;
  $('#pin-prompt').textContent = seconds ? t('auth.pin_cooldown', { seconds }) : t('auth.pin_prompt');
  if (seconds && !document.hidden && !$('#pin-gate').hidden)
    pinCooldownTimer = setTimeout(renderPinCooldown, Math.min(1000, Math.max(1, pinCooldownDeadline - performance.now() - (seconds - 1) * 1000)));
}

function localLock() {
  enginePanel.close();
  updatePanel.close();
  updatePanel.forget();
  backupPanel.close();
  logsPanel.close();
  pairingPanel.close();
  clearTimeout(toastTimer);
  hideToast();
  runtimeNoticeKey = null;
  epoch += 1;
  token = null;
  pinSetupRequired = false;
  autoUpdateSetupEligible = false;
  licenseRequired = false;
  licenseRequiredVersion = LICENSE_VERSION;
  state = null;
  pendingPairingsVisibility = null;
  clientObservations.clear();
  clientStatusRevision = null;
  clientStatusNextPoll = 0;
  clientStatusNeedsTls = false;
  installedPackage = null;
  packageMetadataPending = null;
  draft = null;
  popups.closeAll();
  modal.reset();
  stopPolling();
  cancelPending();
  charts.clear();
  charts.setSuspended(false);
  dhcpDevices = [];
  dhcpLoaded = false;
  dhcpLoading = false;
  dhcpFailed = false;
  telemetryAvailable = null;
  showTelemetryStatus(null);
  failures = 0;
  $('#app-shell').hidden = true;
  $('#app-shell').inert = false;
  $('#pin-gate').hidden = false;
  $('#pin-input').value = '';
  clearTimeout(pinRejectionTimer);
  $('#pin-input').removeAttribute('aria-invalid');
  $('#pin-error-feedback').textContent = '';
  $('#pin-input').disabled = !hasHost;
  $$('[data-pin-dot]').forEach((dot) => dot.classList.remove('is-filled'));
  $('#pin-gate').classList.remove('is-loading', 'is-unlocking', 'pin-rejected');
  renderPinCooldown();
  if (!$('#pin-input').disabled) $('#pin-input').focus({preventScroll:true});
}

async function unlock(event) {
  event.preventDefault();
  if (!hasHost || $('#pin-input').disabled) return;
  const pin = $('#pin-input').value;
  if (!/^\d{6}$/.test(pin)) return;
  $('#pin-input').disabled = true;
  $('#pin-gate').classList.add('is-loading');
  $('#pin-prompt').textContent = t('auth.loading');
  try {
    const result = await request('unlock', { pin });
    pinCooldownDeadline = 0;
    clearTimeout(pinCooldownTimer);
    token = result.token;
    pinSetupRequired = result.pinChangeRequired === true;
    autoUpdateSetupEligible = result.autoUpdateSetupEligible === true && pinSetupRequired;
    initialAutoUpdateSupported = result.initialAutoUpdateSupported === true;
    const initialUpdates = $('[data-initial-auto-update]');
    if (initialUpdates && autoUpdateSetupEligible) initialUpdates.checked = result.initialAutoUpdateDefault !== false;
    licenseRequired = result.licenseRequired === true || (result.licenseRequired == null && pinSetupRequired);
    licenseRequiredVersion = result.licenseVersion == null ? LICENSE_VERSION : result.licenseVersion;
    if (licenseRequired && licenseRequiredVersion !== LICENSE_VERSION) throw new PanelError('unavailable');
    if (!token) throw new PanelError('unavailable');
    applyState(result.state);
    $('#app-shell').hidden = false;
    $('#pin-gate').classList.add('is-unlocking');
    await waitForMotion($('.pin-card'));
    $('#pin-gate').hidden = true;
    $('#pin-input').value = '';
    epoch += 1;
    void refreshPackageMetadata();
    if (!pinSetupRequired) void updatePanel.warm();
    if (pinSetupRequired) await openView('pin-change', {
      titleKey: 'pin_setup.title'
    }, true);
    else await poll();
  } catch (error) {
    if (error.code === 'pin_cooldown' && Number.isInteger(error.retryAfterSeconds) && error.retryAfterSeconds >= 1 && error.retryAfterSeconds <= 300)
      pinCooldownDeadline = performance.now() + error.retryAfterSeconds * 1000;
    localLock();
    if (error.code === 'invalid_pin') {
      void $('#pin-gate').offsetWidth;
      $('#pin-gate').classList.add('pin-rejected');
      $('#pin-input').setAttribute('aria-invalid', 'true');
      $('#pin-error-feedback').textContent = errorText(error);
      pinRejectionTimer = setTimeout(() => $('#pin-gate').classList.remove('pin-rejected'), 520);
    } else toast(errorText(error), 'error');
    $('#pin-input').focus();
  }
}

async function perform(action, target) {
  if (action === 'lock') {
    const sessionToken = token;
    localLock();
    try { await request('lock', { token: sessionToken }); } catch (error) { toast(errorText(error), 'error'); }
    return;
  }
  if (busy || modal.transitioning) return;
  const id = target.dataset.id;
  switch (action) {
    case 'scroll-top': {
      const reduced = matchMedia('(prefers-reduced-motion: reduce)').matches;
      $('#app-shell').scrollTo({ top: 0, behavior: reduced ? 'instant' : 'smooth' });
      break;
    }
    case 'toggle-section': {
      const section = target.dataset.sectionToggle || target.dataset.sectionId;
      setSectionCollapsed(section,
        target.getAttribute('aria-expanded') === 'true');
      break;
    }
    case 'open-add': await openView('add-choice', {}, true); break;
    case 'open-logs': await openView('logs'); break;
    case 'open-about': await openView('about'); break;
    case 'logs-refresh': await logsPanel.refresh(); break;
    case 'logs-older': await logsPanel.refresh(true); break;
    case 'open-settings':
      beginSettingsDraft();
      await openView('settings-home', {}, true); break;
    case 'add-server': await openView('server-config'); break;
    case 'add-client': if (state.settings.vpnServerEnabled === true) await openView('client-device'); break;
    case 'confirm-vpn-server': await setVpnServer(true); break;
    case 'confirm-vpn-server-disable': await setVpnServer(false, $('[data-vpn-server-remove-component]')?.checked === true); break;
    case 'open-server-control': await openView('server-control', { id }, true); break;
    case 'open-client-control': await openView('client-control', { id }, true); break;
    case 'manage-client': await loadEntity('client', id); break;
    case 'retry-client': await readClientProfile(modal.current); break;
    case 'cancel-server-edit':
    case 'modal-dismiss': await back(); break;
    case 'test-rules': await submitRouteRules(false); break;
    case 'save-rules': await submitRouteRules(true); break;
    case 'save-server': await saveServer(); break;
    case 'save-pin': await savePin(); break;
    case 'save-manual-address': await saveManualDevice(); break;
    case 'generate-client': await createClient(); break;
    case 'open-exceptions':
      if (!draft) beginSettingsDraft();
      await openView('exceptions'); break;
    case 'refresh-profiles': {
      const view = modal.current, scope = epoch;
      if (view?.name !== 'network-management') break;
      await operation(async () => {
        const next = await api('state');
        if (scope !== epoch || modal.current !== view) return;
        applyState(next); renderManagement();
      });
      break;
    }
    case 'open-networks': await openView('network-management'); break;
    case 'open-manual-address': await openView('manual-address'); break;
    case 'toggle-popup': {
      const popup = target.closest('[data-popup]');
      prepareRuleMenu(popup);
      const countryPicker = popup?.matches('[data-country-picker]');
      if (countryPicker && !popup.classList.contains('is-open'))
        renderCountryOptions(true);
      popups.toggle(target);
      if (countryPicker && popup.classList.contains('is-open'))
        queueVisibleCountryFlags($('[data-country-options]', popup));
      break;
    }
    case 'select-country':
      setCountrySelection(target.dataset.code);
      popups.setOpen(popups.popupFor(target), false);
      renderCountryOptions();
      break;
    case 'select-setting-option': {
      const picker = popups.popupFor(target);
      const input = $('select', picker);
      input.value = target.dataset.value;
      popups.setOpen(picker, false);
      syncSettingPicker(picker);
      input.dispatchEvent(new Event('change', { bubbles: true }));
      break;
    }
    case 'select-route': {
      const picker = popups.popupFor(target);
      const input = $('[data-route-value]', picker);
      input.value = target.dataset.route === 'direct' ? 'direct' : 'vpn';
      popups.setOpen(picker, false);
      syncRoutePicker(picker);
      if (input.matches('[data-rule-inline]')) {
        const rule = selectedRule({
          type: input.dataset.ruleType,
          id: input.dataset.ruleId
        });
        if (rule) {
          rule.route = input.value;
        }
      }
      break;
    }
    case 'open-pin-change':
      if (pinSetupRequired) await openView('pin-change');
      else window.top.location.assign('/cgi-bin/luci/admin/services/foxhole/pin');
      break;
    case 'open-pairings': await openView('pairings'); break;
    case 'pairing-refresh': await pairingPanel.open(); break;
    case 'pairing-revoke': {
      if (modal.current?.name !== 'pairing-revoke') break;
      const pairingId = modal.current.data.id;
      let revoked = false;
      await operation(async () => { revoked = await pairingPanel.revoke(pairingId); });
      if (revoked) { await back(); toast(t('pairing.revoked')); }
      break;
    }
    case 'open-updates': await openView('updates'); break;
    case 'update-check': await updatePanel.action('check'); break;
    case 'update-install': await updatePanel.install(); break;
    case 'open-engines': await openView('engines'); break;
    case 'engine-plan': await enginePanel.prepare(id, target.dataset.operation); break;
    case 'engine-apply': await enginePanel.apply(); break;
    case 'engine-refresh': await enginePanel.open(); break;
    case 'engine-job': await enginePanel.showJob(); break;
    case 'open-interface-settings': await openView('interface-settings'); break;
    case 'open-backup':
      if (draftSaving || draftSaved < draftChange) { toast(t('error.backup_busy'), 'error'); break; }
      if (!backupPanel.supported) { toast(t('error.backup_unavailable'), 'error'); break; }
      await openView('backup'); break;
    case 'backup-save': await operation(() => backupPanel.save()); backupPanel.render(); break;
    case 'backup-choose':
      try { backupPanel.choose(); } catch (error) { toast(errorText(error), 'error'); }
      break;
    case 'backup-status': await operation(() => backupPanel.status()); backupPanel.render(); break;
    case 'open-help': await openView('help', { topic: target.dataset.helpTopic || null }); break;
    case 'open-router-stats': await openView('router-stats', {}, true); break;
    case 'test-server': await testServer(); break;
    case 'connect-server': await controlServer(id, false); break;
    case 'stop-server': await controlServer(id, true); break;
    case 'copy-client-config': await copyConfig(); break;
    case 'edit-client-name': setClientNameEditing(true); break;
    case 'cancel-client-rename': setClientNameEditing(false); break;
    case 'regenerate-client-config':
      await openView('confirm-regenerate'); break;
    case 'confirm-regenerate': await regenerateClient(); break;
    case 'edit-server': await loadEntity('server', id); break;
    case 'view-client': await loadEntity('client', id); break;
    case 'delete-server': case 'delete-client': {
      const type = action.split('-')[1];
      const item = state[`${type}s`].find((entry) => entry.id === id);
      if (item) await openView('confirm-delete', { type, item });
      break;
    }
    case 'confirm-delete': await deleteEntity(); break;
    case 'remove-country': {
      await openView('confirm-delete', {
        type: 'country', item: { id, name: regionName(id) }
      });
      break;
    }
    case 'remove-address': {
      const entry = draft.devices.find((item) => item.id === id);
      if (entry) await openView('confirm-delete', {
        type: 'address',
        item: { ...entry, name: entry.name || entry.address || entry.mac }
      });
      break;
    }
    case 'remove-site': {
      const entry = draft.sites.find((item) => item.id === id);
      if (entry) await openView('confirm-delete', {
        type: 'site', item: { ...entry, name: entry.pattern }
      });
      break;
    }
  }
}

document.addEventListener('click', (event) => {
  popups.closeOutside(event.target);
  const row = event.target.closest('.setting-row');
  if (row && !event.target.closest('button, a, input, select, label')) {
    const input = row.querySelector('input[type="checkbox"]');
    if (input && !input.disabled) input.click();
  }
  const target = event.target.closest('[data-action]');
  if (!target || target.type === 'submit') return;
  event.preventDefault();
  requestButton = target;
  void perform(target.dataset.action, target);
});

document.addEventListener('submit', (event) => {
  const form = event.target;
  requestButton = event.submitter || null;
  if (form.matches('[data-pin-form]')) { void unlock(event); return; }
  event.preventDefault();
  if (busy || modal.transitioning || !token) return;
  if (form.matches('[data-server-form]')) void saveServer();
  if (form.matches('[data-client-form]')) void createClient();
  if (form.matches('[data-client-rename-form]')) void saveClientName();
  if (form.matches('[data-country-form]')) addCountry();
  if (form.matches('[data-selected-device-form]')) {
    void operation(addSelectedDevices);
  }
  if (form.matches('[data-manual-device-form]')) void saveManualDevice();
  if (form.matches('[data-site-form]')) void operation(addSite);
  if (form.matches('[data-pin-change-form]')) void savePin();
});

document.addEventListener('input', (event) => {
  const input = event.target;
  if (input.id === 'pin-input') {
    clearTimeout(pinRejectionTimer);
    input.removeAttribute('aria-invalid');
    $('#pin-error-feedback').textContent = '';
    $('#pin-gate').classList.remove('pin-rejected');
    input.value = input.value.replace(/\D/g, '').slice(0, 6);
    $$('[data-pin-dot]').forEach((dot, index) => dot.classList.toggle('is-filled', index < input.value.length));
    if (input.value.length === 6) $('#pin-form').requestSubmit();
  }
  const current = views[views.length - 1];
  if (current?.name === 'server-config') {
    if (input.matches('[data-server-config]')) {
      current.data.config = input.value;
      current.data.subscription = null;
      syncServerTestAction(current);
    }
    if (input.matches('[data-server-name]'))
      current.data.name = input.value;
  }
  if (current?.name === 'client-device' && input.matches('[data-client-name]')) current.data.name = input.value;
  if (input.matches('[data-manual-value]')) {
    input.value = $('[data-manual-kind]').value === 'mac'
      ? maskMac(input.value) : maskIpv4(input.value);
  }
  if (input.matches('[data-site-input]')) syncSiteAddState();
  if (input.matches('[data-license-accept]')) syncPinSaveState();
  if (input.matches('[data-new-pin], [data-repeat-pin]')) {
    input.value = input.value.replace(/\D/g, '').slice(0, 6);
    syncPinSaveState();
  }
});

document.addEventListener('change', (event) => {
  const input = event.target;
  if (input.matches('[data-backup-file]')) {
    const file = input.files?.[0];
    input.value = '';
    if (file) void operation(() => backupPanel.restore(file)).finally(() => backupPanel.render());
    return;
  }
  if (input.matches('[data-client-lan]')) {
    const view = modal.current;
    if (!view?.data?.export) return;
    input.disabled = true;
    void operation(async () => {
      const result = await api('client.access', {
        revision: state.revision, id: view.data.export.id,
        allowLan: input.checked
      });
      applyState(result.state);
      view.data.export = result.client;
      toast(t('client.access_saved'));
    }).finally(() => {
      input.checked = view.data.export.allowLan === true;
      input.disabled = false;
    });
  }
  if (input.matches('select.compact-select')) {
    sizeCompactSelect(input);
  }
  if (input.matches('[data-rule-filter]')) {
    ruleFilter = ['country', 'address', 'site'].includes(input.value)
      ? input.value : 'all';
    storage.set('rules.filter', ruleFilter);
    renderRules();
  }
  if (input.matches('[data-period]')) { charts.setPeriod(input.value); storage.set('period', input.value); renderRouterStats(); }
  if (input.matches('[data-vpn-server-toggle]')) {
    if (input.checked) void requestVpnServerEnable();
    else void requestVpnServerDisable();
    return;
  }
  if (input.matches('[data-hide-pairings]')) { void setPairingsVisibility(input.checked); return; }
  if (input.matches('[data-color-choice]') && draft) {
    palettes.select(input.dataset.colorChoice, input.value);
    palettes.apply(preferredTheme);
    renderSettings();
    charts.invalidateStyles();
    document.querySelector('meta[name="theme-color"]')?.setAttribute('content',
      getComputedStyle(document.documentElement).getPropertyValue('--bg').trim());
    return;
  }
  if (input.matches('[data-setting]') && draft) {
    if (input.dataset.valueType === 'boolean' && !['true', 'false'].includes(input.value)) return;
    const value = input.type === 'checkbox' ? input.checked : input.dataset.valueType === 'boolean' ? input.value === 'true' : input.value;
    if (input.dataset.setting === 'theme') setPanelTheme(draft.settings, value);
    else draft.settings[input.dataset.setting] = input.hasAttribute(
      'data-setting-inverted') ? !value : value;
    if (input.dataset.setting === 'gamesDirect') {
      syncGamesControls();
      queueDraftSave('settings.saved', true);
      return;
    }
    appearance(draft.settings);
    renderSettings();
    queueDraftSave();
  }
  if (input.matches('[data-language]') && draft) {
    draft.settings.language = input.value;
    appearance(draft.settings);
    renderSettings();
    queueDraftSave();
  }
  if (input.name === 'deviceType' && views.length) views[views.length - 1].data.deviceType = input.value;
  if (input.matches('[data-manual-kind]')) syncManualFields();
  if (input.matches('[data-dhcp-device]')) {
    const selected = selectedDeviceMacs();
    const index = selected.indexOf(input.value);
    if (input.checked && index < 0) selected.push(input.value);
    if (!input.checked && index >= 0) selected.splice(index, 1);
    syncDevicePickerSelection();
  }
});

for (const button of $$('[data-chart-toggle]')) {
  const id = button.dataset.chartToggle;
  const card = button.closest('[data-chart-card]');
  const setCollapsed = (value) => {
    card.classList.toggle('is-collapsed', value);
    button.setAttribute('aria-expanded', String(!value));
    const panel = $(`#chart-panel-${id}`);
    panel.inert = value;
    panel.setAttribute('aria-hidden', String(value));
    storage.set(`chart.${id}`, value ? '1' : '0');
    charts.draw();
  };
  setCollapsed(storage.get(`chart.${id}`) === '1');
  button.addEventListener('click', () => setCollapsed(!card.classList.contains('is-collapsed')));
}

$('.intro').addEventListener('click', event => {
  if (event.target.closest('button, select, label, input, a')) return;
  const control = $('[data-section-toggle="status"]');
  setSectionCollapsed('status', control.getAttribute('aria-expanded') === 'true');
});

for (const button of $$('[data-section-toggle]')) {
  const id = button.dataset.sectionToggle;
  setSectionCollapsed(id, storage.get(`section.${id}`) === '1');
}

document.addEventListener('click', (event) => {
  const tab = event.target.closest('[data-network-tab]');
  if (tab && views.length) { views[views.length - 1].data.tab = tab.dataset.networkTab; renderManagement(); }
});

const dialog = $('#modal-shell');
dialog.addEventListener('cancel', (event) => {
  event.preventDefault();
  if (!popups.closeActive()) void back();
});
dialog.addEventListener('click', (event) => {
  if (event.target !== dialog) return;
  const bounds = dialog.getBoundingClientRect();
  const outside = event.clientX < bounds.left ||
    event.clientX > bounds.right || event.clientY < bounds.top ||
    event.clientY > bounds.bottom;
  if (outside) void closeModal();
});

document.addEventListener('keydown', (event) => {
  if (event.key === 'Escape' &&
      event.target.closest('[data-client-rename-form]')) {
    event.preventDefault();
    setClientNameEditing(false);
    $('[data-action="edit-client-name"]').focus({ preventScroll: true });
    return;
  }
  if (popups.keydown(event)) return;
  if (event.target.matches('canvas[data-action]') && ['Enter', ' '].includes(event.key)) {
    event.preventDefault();
    void perform(event.target.dataset.action, event.target);
  }
  if (event.target.matches('[data-network-tab]') && ['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(event.key)) {
    event.preventDefault();
    const tabs = $$('[data-network-tab]');
    const index = tabs.indexOf(event.target);
    const step = (event.key === 'ArrowRight' ? 1 : -1) *
      (document.documentElement.dir === 'rtl' ? -1 : 1);
    const next = event.key === 'Home' ? 0 : event.key === 'End' ? tabs.length - 1
      : (index + step + tabs.length) % tabs.length;
    tabs[next].click();
    tabs[next].focus();
  }
});

function syncViewport() {
  const visual = window.visualViewport;
  document.documentElement.style.setProperty('--viewport-height', `${visual?.height || window.innerHeight}px`);
  document.documentElement.style.setProperty('--viewport-top', `${visual?.offsetTop || 0}px`);
  const editing = document.activeElement?.matches('input:not([type="checkbox"]):not([type="radio"]), textarea');
  const keyboard = Boolean(editing && visual && window.innerHeight - visual.height > 100);
  document.documentElement.classList.toggle('has-visual-keyboard', keyboard);
  popups.requestReposition();
}

window.visualViewport?.addEventListener('resize', syncViewport);
window.visualViewport?.addEventListener('scroll', syncViewport);
window.addEventListener('resize', syncViewport);
const scrollShell = $('#app-shell');
const topbar = $('#topbar');
let scrollIdleTimer;
function clearTopbarBlur() {
  topbar.classList.remove('is-scrolled');
}
scrollShell.addEventListener('scroll', () => {
  topbar.classList.toggle('is-scrolled', scrollShell.scrollTop > 0);
  if (!('onscrollend' in scrollShell)) {
    clearTimeout(scrollIdleTimer);
    scrollIdleTimer = setTimeout(clearTopbarBlur, 150);
  }
}, { passive: true });
scrollShell.addEventListener('scrollend', clearTopbarBlur);
document.addEventListener('focusin', syncViewport);
document.addEventListener('focusout', () => requestAnimationFrame(syncViewport));
const mobileSheet = matchMedia('(max-width: 720px)');
const canSwipeModal = event => mobileSheet.matches && dialog.open && !busy && !modal.transitioning &&
  !pinSetupRequired && !$('[data-modal-close]').hidden &&
  !event.target.closest('button, a, label, input, textarea, select, [contenteditable]');
for (const handle of $$('[data-modal-grab], .modal-header', dialog))
  bindVerticalDismiss(handle, 1, canSwipeModal, () => void back());
const toastSurface = $('[data-toast]');
bindVerticalDismiss(toastSurface, -1, () => mobileSheet.matches && !toastSurface.hidden, hideToast);
document.addEventListener('visibilitychange', () => {
  logsPanel.visibilityChanged();
  if (document.hidden) { stopPolling(); clearTimeout(pinCooldownTimer); }
  else { syncViewport(); if (!$('#pin-gate').hidden) renderPinCooldown(); void poll(); }
});
window.addEventListener('pagehide', () => { stopPolling(); clearTimeout(pinCooldownTimer); cancelPending(); });

async function boot() {
  try {
    await Promise.all(supportedLanguages.map(async locale => {
      const response = await fetch(new URL(`./locales/${locale}.json`, import.meta.url), { cache: 'no-store', credentials: 'same-origin' });
      if (!response.ok) throw new Error();
      dictionary[locale] = await response.json();
    }));
    $('#pin-input').disabled = !hasHost;
    appearance({ language, theme: preferredTheme === 'light' ? 'light' : 'dark',
      darkStyle: preferredTheme === 'foxhole', darkCharts: true,
      plainHeadings: preferredPlainHeadings });
    const period = storage.get('period') || '24h';
    charts.setPeriod(period);
    $('[data-period]').value = charts.period;
    syncViewport();
    if (hasHost && !$('#pin-gate').hidden && !$('#pin-input').disabled &&
        (!document.activeElement || document.activeElement === document.body))
      $('#pin-input').focus({preventScroll:true});
    if (!hasHost) {
      $('#pin-input').disabled = true;
      toast(t('error.host_required'), 'error');
    }
  } catch {
    $('#pin-input').disabled = true;
    $('#pin-prompt').textContent = dictionary[language]?.['auth.loading'] ?? (language === 'ru' ? 'Загрузка' : 'Loading');
    toast(t('error.locale_unavailable'), 'error');
  }
}

void boot();
