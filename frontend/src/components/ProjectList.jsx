import { useEffect, useState } from 'react';
import { requestJson } from '../lib/api';

// Also lists projects whose scans were all deleted, because their history stays. `scans` tells when to look again.
export default function ProjectList({ scans, onOpen }) {
  const [projects, setProjects] = useState([]);
  const state = scans.map((s) => `${s.id}${s.status}`).join();
  useEffect(() => {
    let current = true;
    requestJson('/projects').then((list) => current && setProjects(list)).catch(() => {});
    return () => { current = false; };
  }, [state]);

  const listed = projects.filter((p) => p.scans > 0);
  if (!listed.length) return null;
  return (
    <div className="card mt-6">
      <h2 className="text-sm font-semibold text-slate-900">Projects</h2>
      <p className="text-xs text-slate-500">What was found, fixed and decided over all scans.</p>
      <ul className="mt-2 divide-y divide-slate-200">
        {listed.map((p) => (
          <li key={p.id} className="py-3 flex items-start justify-between gap-3">
            <div className="min-w-0">
              <p className="text-sm font-medium text-slate-900 truncate" title={p.addresses.join('\n')}>{p.name}</p>
              <p className="text-xs text-slate-500">
                {p.open.toLocaleString()} open · {p.scans} scan{p.scans === 1 ? '' : 's'} · last {new Date(p.last_scan).toLocaleDateString()}
              </p>
              {p.same_as && <p className="text-xs text-amber-800">Another project is the same repository. Open the history to join them.</p>}
            </div>
            <button type="button" onClick={() => onOpen(p.id)} className="btn-secondary text-xs !px-2.5 !py-1.5 shrink-0">History</button>
          </li>
        ))}
      </ul>
    </div>
  );
}
