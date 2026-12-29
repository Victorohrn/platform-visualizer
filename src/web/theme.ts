import { useEffect, useState } from 'react';

export type ThemePreference = 'system' | 'light' | 'dark';
export const THEME_STORAGE_KEY = 'theme';

export function readThemePreference(): ThemePreference {
  try {
    const saved = localStorage.getItem(THEME_STORAGE_KEY);
    return saved === 'light' || saved === 'dark' ? saved : 'system';
  } catch {
    return 'system';
  }
}

function setDocumentTheme(pref: ThemePreference) {
  if (pref === 'system') delete document.documentElement.dataset.theme;
  else document.documentElement.dataset.theme = pref;
}

export function applyThemePreference(pref: ThemePreference): void {
  setDocumentTheme(pref);
  try {
    if (pref === 'system') localStorage.removeItem(THEME_STORAGE_KEY);
    else localStorage.setItem(THEME_STORAGE_KEY, pref);
  } catch {
    // The current tab can still switch themes when storage is blocked.
  }
}

export function useTheme(): [ThemePreference, (next: ThemePreference) => void] {
  const [theme, setTheme] = useState(readThemePreference);

  useEffect(() => {
    const sync = (event?: StorageEvent) => {
      if (event && event.key !== THEME_STORAGE_KEY && event.key !== null) return;
      const next = readThemePreference();
      setDocumentTheme(next);
      setTheme(next);
    };
    sync();
    window.addEventListener('storage', sync);
    return () => window.removeEventListener('storage', sync);
  }, []);

  return [theme, (next) => {
    applyThemePreference(next);
    setTheme(next);
  }];
}
