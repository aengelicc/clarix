import { Monitor, Moon, Sun } from 'lucide-react';
import { useTheme } from '../hooks/useTheme';

const THEMES = [
  ['system', 'Same as this computer', Monitor],
  ['light', 'Light', Sun],
  ['dark', 'Dark', Moon],
];

export default function ThemeSwitch() {
  const [theme, choose] = useTheme();
  return (
    <div role="group" aria-label="Theme" className="flex p-0.5 bg-slate-200 rounded-md">
      {THEMES.map(([id, label, Icon]) => (
        <button
          key={id} type="button" onClick={() => choose(id)} aria-pressed={theme === id} aria-label={label} title={label}
          className={`p-1.5 rounded transition-colors ${theme === id ? 'bg-white text-blue-600 shadow-sm' : 'text-slate-600 hover:text-slate-900'}`}
        >
          <Icon size={16} />
        </button>
      ))}
    </div>
  );
}
