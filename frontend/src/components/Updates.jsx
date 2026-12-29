import { Loader2, RefreshCw } from 'lucide-react';

const STATES = {
  newer: ['Newer available', 'bg-amber-100 text-amber-800'],
  current: ['Up to date', 'bg-green-100 text-green-700'],
  unknown: ['Not checked', 'bg-slate-100 text-slate-600'],
};

function Entry({ item }) {
  const [label, colors] = STATES[item.state];
  return (
    <li className="py-2.5 flex items-start justify-between gap-4">
      <div className="min-w-0">
        <p className="text-sm font-medium text-slate-800">{item.name}</p>
        {'tested' in item && (
          <p className="text-xs text-slate-500">
            Installed: {item.installed === null ? 'no' : item.installed || 'unknown'} · Tested with: {item.tested} · Newest: {item.latest || 'unknown'}
          </p>
        )}
        <p className="text-xs text-slate-600 break-words">{item.text}</p>
        {item.changes?.length > 0 && (
          <ul className="mt-1 list-disc pl-4 text-xs text-slate-600">
            {item.changes.map((c) => <li key={c.version}>{c.version}: {c.text}</li>)}
          </ul>
        )}
        {item.id !== 'rules' && !('tested' in item) && /^https:\/\//.test(item.source) && (
          <a href={item.source} target="_blank" rel="noreferrer" className="text-xs text-blue-600 hover:underline">Publisher</a>
        )}
      </div>
      <span className={`shrink-0 text-xs font-medium px-2 py-0.5 rounded-full ${colors}`}>{label}</span>
    </li>
  );
}

export default function Updates({ report, checking, error, check }) {
  return (
    <section className="card mb-6">
      <div className="flex items-start justify-between gap-4">
        <div>
          <h2 className="font-semibold text-slate-900">Newer frameworks, rules and scanners</h2>
          <p className="text-xs text-slate-500 mt-0.5">
            {report ? `Last checked on ${new Date(report.at).toLocaleString()}. ` : 'Not checked yet. '}
            This only looks. Nothing changes until you update Clarix or a scanner.
          </p>
        </div>
        <button onClick={check} disabled={checking} className="btn-secondary text-sm flex items-center gap-1.5 shrink-0">
          {checking ? <Loader2 size={14} className="animate-spin" /> : <RefreshCw size={14} />} Check now
        </button>
      </div>
      {error && <p className="text-xs text-red-700 mt-2">The check failed: {error}</p>}
      {report && (
        <>
          <ul className="mt-3 divide-y divide-slate-100">
            {[report.rules, ...report.frameworks].map((c) => <Entry key={c.id} item={c} />)}
          </ul>
          <details className="mt-3" open={report.scanners.some((s) => s.state === 'newer')}>
            <summary className="text-sm font-medium text-slate-700 cursor-pointer">Scanners</summary>
            <ul className="divide-y divide-slate-100">{report.scanners.map((c) => <Entry key={c.id} item={c} />)}</ul>
          </details>
        </>
      )}
    </section>
  );
}
