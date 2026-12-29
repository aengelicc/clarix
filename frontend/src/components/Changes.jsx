import { useEffect, useState } from 'react';
import { FileCheck } from 'lucide-react';
import { apiFetch, errorMessage, requestJson } from '../lib/api';
import { downloadBlob } from '../lib/download';
import FrameworkSelect from './FrameworkSelect';
import { SEVERITY_COLORS } from './IssueList';

const SECTIONS = [
  { key: 'new', label: 'New', color: 'text-red-700' },
  { key: 'unconfirmed', label: 'Not confirmed as fixed', color: 'text-amber-700',
    help: 'No longer reported, but this scan could not have shown them or cannot settle it. They count as open.' },
  { key: 'remaining', label: 'Still open', color: 'text-orange-700' },
  { key: 'accepted', label: 'Marked as false positives', color: 'text-slate-700' },
  { key: 'fixed', label: 'Fixed', color: 'text-green-700', help: 'This scan looked for them again and did not find them.' },
];
const MAX_LISTED = 200;

function Section({ section, items }) {
  if (!items.length) return null;
  return (
    <details className="card" open={section.key === 'new' || section.key === 'unconfirmed'}>
      <summary className="cursor-pointer font-medium text-slate-900">{section.label} ({items.length})</summary>
      {section.help && <p className="mt-1 text-xs text-slate-500">{section.help}</p>}
      <ul className="mt-3 divide-y divide-slate-100">
        {items.slice(0, MAX_LISTED).map(({ issue, reason }, i) => (
          <li key={i} className="py-2 text-sm">
            <span className={`badge ${SEVERITY_COLORS[issue.severity]} capitalize mr-2`}>{issue.severity}</span>
            <span className="text-xs font-mono text-slate-500 break-all">{issue.file}{issue.line ? `:${issue.line}` : ''}</span>
            <p className="mt-1 text-slate-800 break-words">{issue.description}</p>
            {reason && <p className="text-xs text-slate-600">{reason}</p>}
          </li>
        ))}
        {items.length > MAX_LISTED && <li className="py-2 text-xs text-slate-500">{items.length - MAX_LISTED} more in the audit report</li>}
      </ul>
    </details>
  );
}

export default function Changes({ scanId, scans, checklists, framework: initial }) {
  const scan = scans.find((s) => s.id === scanId);
  const at = scans.indexOf(scan);
  // The list is newest first.
  const earlier = scan ? scans.slice(at + 1).filter((s) => s.has_report && s.project_id === scan.project_id) : [];
  const [chosen, setChosen] = useState(null);
  const baseline = chosen || earlier[0]?.id || '';
  const [framework, setFramework] = useState(initial);
  const [comparison, setComparison] = useState(null);
  const [error, setError] = useState(null);

  useEffect(() => {
    let current = true;
    setComparison(null);
    setError(null);
    if (!baseline) return undefined;
    requestJson(`/scans/${scanId}/comparison?baseline=${baseline}`)
      .then((c) => current && setComparison(c))
      .catch((e) => current && setError(e.message));
    return () => { current = false; };
  }, [scanId, baseline]);

  const downloadAudit = async () => {
    setError(null);
    const params = new URLSearchParams();
    if (baseline) params.set('baseline', baseline);
    if (framework) params.set('framework', framework);
    try {
      const response = await apiFetch(`/scans/${scanId}/audit-report?${params}`);
      if (!response.ok) throw new Error(await errorMessage(response, `Server error ${response.status}`));
      downloadBlob(await response.blob(), `clarix-audit-report${framework ? `-${framework}` : ''}.html`);
    } catch (e) {
      setError(e.message);
    }
  };

  return (
    <div className="space-y-4">
      <div className="card space-y-3">
        <div className="flex flex-wrap items-end gap-3">
          {earlier.length > 0 && (
            <label className="text-xs font-medium text-slate-700">
              Compare with
              <select value={baseline} onChange={(e) => setChosen(e.target.value)} className="input-field mt-1 text-sm">
                {earlier.map((s) => <option key={s.id} value={s.id}>{new Date(s.created_at).toLocaleString()}</option>)}
              </select>
            </label>
          )}
          <FrameworkSelect checklists={checklists} value={framework} onChange={setFramework} />
          <button type="button" onClick={downloadAudit} className="btn-secondary text-sm">
            <FileCheck size={16} /> Audit report
          </button>
        </div>
        <p className="text-xs text-slate-500">
          The audit report is one HTML file with the scope, tools, gaps, controls and findings. For PDF or Word, press Report at the top.
          The framework applies to the audit report only.
        </p>
        {!earlier.length && (
          <p className="text-sm text-slate-700">
            There is no earlier scan of this code to compare with. After fixing something, press Rescan to see what changed.
          </p>
        )}
        {error && <p role="alert" className="text-sm text-red-700">{error}</p>}
      </div>
      {comparison && (
        <>
          <div className="grid grid-cols-2 md:grid-cols-5 gap-3">
            {SECTIONS.map((s) => (
              <div key={s.key} className="card text-center !p-4">
                <p className={`text-2xl font-bold ${s.color}`}>{comparison[s.key].length}</p>
                <p className="text-xs text-slate-600">{s.label}</p>
              </div>
            ))}
          </div>
          {comparison.notes.length > 0 && (
            <ul className="card list-disc pl-9 text-sm text-slate-700">
              {comparison.notes.map((n) => <li key={n}>{n}</li>)}
            </ul>
          )}
          {SECTIONS.map((s) => <Section key={s.key} section={s} items={comparison[s.key]} />)}
        </>
      )}
    </div>
  );
}
