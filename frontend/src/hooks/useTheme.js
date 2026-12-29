import { useEffect, useState } from 'react';

const KEY = 'clarix-theme'; // index.html reads it too, before the first paint
const systemDark = window.matchMedia('(prefers-color-scheme: dark)');

function saved() {
  try {
    const theme = localStorage.getItem(KEY);
    return theme === 'light' || theme === 'dark' ? theme : 'system';
  } catch {
    return 'system'; // the browser blocks storage
  }
}

// "system" follows the light or dark setting of the computer, also when it changes later.
export function useTheme() {
  const [theme, setTheme] = useState(saved);

  useEffect(() => {
    const apply = () => document.documentElement.classList.toggle('dark', theme === 'dark' || (theme === 'system' && systemDark.matches));
    apply();
    systemDark.addEventListener('change', apply);
    return () => systemDark.removeEventListener('change', apply);
  }, [theme]);

  const choose = (next) => {
    setTheme(next);
    try {
      localStorage.setItem(KEY, next);
    } catch { /* the choice then lasts until the page is closed */ }
  };
  return [theme, choose];
}
