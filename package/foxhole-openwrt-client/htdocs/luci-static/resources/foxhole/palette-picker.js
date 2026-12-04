const original = 'foxhole.existing';
const accentIds = ['default', 'mint', 'coral', 'gold', 'blue'];

function preview(kind) {
  const strip = document.createElement('span');
  strip.className = 'color-preview';
  strip.setAttribute('aria-hidden', 'true');
  for (const name of kind === 'palette' ? ['bg', 'surface-active', 'muted', 'fg', 'accent'] : ['accent']) {
    const swatch = document.createElement('i');
    swatch.className = 'swatch-' + name;
    strip.append(swatch);
  }
  return strip;
}

export class PanelPalettes {
  constructor(storage, options) {
    this.storage = storage;
    this.ids = new Set(Array.from(options, option => option.value));
    const saved = storage.get('palette');
    this.current = this.ids.has(saved) ? saved : original;
    this.accents = new Map();
    try {
      for (const [key, value] of Object.entries(JSON.parse(storage.get('paletteAccents') || '{}'))) {
        if (this.ids.has(key) && accentIds.includes(value) && value !== 'default') this.accents.set(key, value);
      }
    } catch {}
  }

  select(kind, value) {
    if (kind === 'palette' && this.ids.has(value)) {
      this.current = value;
      this.storage.set('palette', value);
    } else if (kind === 'accent' && accentIds.includes(value)) {
      if (value === 'default') this.accents.delete(this.current);
      else this.accents.set(this.current, value);
      this.storage.set('paletteAccents', JSON.stringify(Object.fromEntries(this.accents)));
    }
  }

  effective(id, theme) {
    return id === original && theme === 'dark' ? 'default' : this.accents.get(id) || 'default';
  }

  apply(theme) {
    const {dataset} = document.documentElement;
    dataset.legacyTheme = theme;
    dataset.palette = this.current;
    dataset.accent = this.effective(this.current, theme);
  }

  render(root, theme, menuFor, text) {
    const legacy = root.querySelector('[data-legacy-mode]');
    if (!legacy) return;
    legacy.hidden = this.current !== original;
    for (const select of root.querySelectorAll('[data-color-choice]')) {
      const kind = select.dataset.colorChoice;
      const picker = select.closest('[data-setting-picker]');
      const menu = menuFor(picker);
      const legend = text(kind === 'palette' ? 'palette.legend' : 'settings.accent');
      const trigger = picker.querySelector('[data-popup-trigger]');
      const fixed = kind === 'accent' && this.current === original && theme === 'dark';
      trigger.disabled = fixed;
      const value = kind === 'palette' ? this.current : this.effective(this.current, theme);
      select.value = value;
      if (!menu.children.length) {
        for (const option of select.options) {
          const button = document.createElement('button');
          button.type = 'button';
          button.setAttribute('role', 'option');
          button.dataset.action = 'select-setting-option';
          button.dataset.value = option.value;
          button.append(preview(kind), document.createElement('span'));
          menu.append(button);
        }
        trigger.prepend(preview(kind));
      }
      for (const [index, button] of Array.from(menu.children).entries()) {
        const id = button.dataset.value;
        button.lastElementChild.textContent = select.options[index].textContent;
        button.firstElementChild.title = legend;
        button.firstElementChild.dataset.palette = kind === 'palette' ? id : this.current;
        button.firstElementChild.dataset.accent = kind === 'palette' ? this.effective(id, theme) : fixed ? 'default' : id;
        button.setAttribute('aria-selected', String(id === value));
      }
      const swatches = trigger.querySelector('.color-preview');
      swatches.title = legend;
      swatches.dataset.palette = this.current;
      swatches.dataset.accent = this.effective(this.current, theme);
    }
  }
}
