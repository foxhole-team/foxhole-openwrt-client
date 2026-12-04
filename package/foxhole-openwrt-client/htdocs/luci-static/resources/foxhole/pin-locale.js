if (location.protocol === 'http:' && location.pathname === '/foxhole.html') {
  const url = new URL(location.href);
  url.protocol = 'https:';
  url.port = '';
  location.replace(url.href);
}

// Apply the saved appearance before the PIN form is painted.
try {
  const theme = localStorage.getItem('foxhole.theme');
  document.documentElement.classList.toggle('theme-foxhole', theme === 'foxhole');
  document.documentElement.classList.toggle('theme-light', theme === 'light');
  const root = document.documentElement;
  const mode = ['light','foxhole'].includes(theme) ? theme : 'dark';
  const palette = localStorage.getItem('foxhole.palette');
  root.dataset.palette = /^(foxhole|omarchy)\.[a-z-]+$/.test(palette || '') ? palette : 'foxhole.existing';
  root.dataset.legacyTheme = mode;
  root.classList.toggle('theme-dark', mode === 'dark');
  root.dataset.accent = 'default';
  try {
    const accent = JSON.parse(localStorage.getItem('foxhole.paletteAccents') || '{}')[root.dataset.palette];
    if (['mint','coral','gold','blue'].includes(accent) && !(mode === 'dark' && root.dataset.palette === 'foxhole.existing')) root.dataset.accent = accent;
  } catch {}
  const chosen = localStorage.getItem('foxhole.language');
  if (['en', 'ru', 'de', 'fr', 'es', 'ja', 'zh', 'ar'].includes(chosen))
    document.documentElement.lang = chosen;
} catch {}
