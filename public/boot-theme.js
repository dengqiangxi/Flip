(() => {
  try {
    const raw = window.localStorage.getItem('flip:boot-theme');
    const cached = raw ? JSON.parse(raw) : null;
    const bg = (cached && typeof cached.uiBg === 'string' && cached.uiBg) || '#0c0d10';
    const surface = (cached && typeof cached.uiSurface === 'string' && cached.uiSurface) || bg;
    const termBg = (cached && typeof cached.termBg === 'string' && cached.termBg) || bg;
    const scheme = cached && cached.isLight ? 'light' : 'dark';
    const doc = document.documentElement;
    doc.dataset.colorScheme = scheme;
    doc.style.colorScheme = scheme;
    if (cached && typeof cached.uiStyle === 'string') {
      doc.dataset.uiStyle = cached.uiStyle;
    }
    if (cached && typeof cached.highContrast === 'boolean') {
      doc.dataset.highContrast = cached.highContrast ? 'true' : 'false';
    }
    doc.style.backgroundColor = bg;
    doc.style.setProperty('--ui-bg', bg);
    doc.style.setProperty('--ui-surface', surface);
    doc.style.setProperty('--term-bg', termBg);
  } catch {
    document.documentElement.style.backgroundColor = '#0c0d10';
  }
})();
