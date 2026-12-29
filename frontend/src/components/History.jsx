import { useCallback, useEffect, useState } from 'react';
import { Download, Loader2 } from 'lucide-react';
import { Bar, BarChart, CartesianGrid, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { apiFetch, errorMessage, requestJson } from '../lib/api';
import { downloadBlob } from '../lib/download';
import { SEVERITY_COLORS } from './IssueList';

const MAX_LISTED = 100;
const FORMATS = [['html', 'HTML'], ['docx', 'Word'], ['csv', 'CSV'], ['json', 'JSON']];
// One hue in steps, because severity is an order: the worst stands out most from the card. The colors are in index.css.
const SERIES = [
  { key: 'low', name: 'Low and info', color: 'var(--severity-low)' },
  { key: 'medium', name: 'Medium', color: 'var(--severity-medium)' },
  { key: 'high', name: 'High', color: 'var(--severity-high)' },
  { key: 'critical', name: 'Critical', color: 'var(--severity-critical)' },
];
const EVENTS = {
  opened: 'Found', unconfirmed: 'Not confirmed as fixed', fixed: 'Fixed', reopened: 'Reopened', false_positive: 'False positive',
  accepted_risk: 'Accepted risk', not_applicable: 'Not applicable', duplicate: 'Merged into another finding', note: 'Note', open: 'Open',
};
const isOpen = (f) => f.state === 'open' || f.state === 'unconfirmed';
const day = (at) => (at ? at.slice(0, 10) : '');
const place = (f) => `${f.file}${f.line ? `:${f.line}` : ''}`;

function useAction() {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const run = async (action) => {
    setBusy(true);
    setError(null);
    try {
      await action();
    } catch (e) {
      setError(e.message);
    }
    setBusy(false);
  };
  return { busy, error, run };
}

function DecisionForm({ projectId, finding, onDone, onCancel }) {
  const { busy, error, run } = useAction();
  const decided = ['false_positive', 'accepted_risk', 'not_applicable', 'duplicate'].includes(finding.state) || finding.expired;
  const choices = [
    ...(finding.state === 'unconfirmed' ? ['fixed'] : []),
    ...(!['fixed', 'duplicate'].includes(finding.state) ? ['false_positive', 'accepted_risk', 'not_applicable'] : []),
    ...(decided ? ['reopened'] : []),
    'note',
  ];
  const [form, setForm] = useState({ decision: choices[0], reason: '', person: '', owner: '', until: '' });
  const field = (name) => ({ value: form[name], onChange: (e) => setForm({ ...form, [name]: e.target.value }) });
  const risk = form.decision === 'accepted_risk';

  const save = (e) => {
    e.preventDefault();
    run(async () => {
      await requestJson(`/projects/${projectId}/findings/${finding.id}/decisions`, {
        method: 'POST',
        body: JSON.stringify({
          decision: form.decision, reason: form.reason, person: form.person,
          ...(risk && { owner: form.owner, until: form.until }),
        }),
      });
      await onDone();
    });
  };

  return (
    <form onSubmit={save} className="mt-2 grid gap-2 sm:grid-cols-2 text-xs font-medium text-slate-700">
      <label>
        Decision
        <select {...field('decision')} className="input-field mt-1">
          {choices.map((c) => <option key={c} value={c}>{c === 'reopened' ? (finding.state === 'duplicate' ? 'It is a separate problem' : 'Take the decision back') : EVENTS[c]}</option>)}
        </select>
      </label>
      <label>Decided by<input required maxLength={200} {...field('person')} className="input-field mt-1" /></label>
      {risk && <label>Owner of the risk<input required maxLength={200} {...field('owner')} className="input-field mt-1" /></label>}
      {risk && <label>Accepted until<input required type="date" {...field('until')} className="input-field mt-1" /></label>}
      <label className="sm:col-span-2">
        Reason, shown in the report
        <input required maxLength={2000} {...field('reason')} className="input-field mt-1" />
      </label>
      <div className="sm:col-span-2 flex gap-2">
        <button type="submit" disabled={busy} className="btn-primary text-xs">{busy && <Loader2 size={14} className="animate-spin" />} Save</button>
        <button type="button" onClick={onCancel} className="btn-secondary text-xs">Cancel</button>
      </div>
      {error && <p role="alert" className="sm:col-span-2 text-red-700">{error}</p>}
    </form>
  );
}

function FindingRow({ finding: f, projectId, onDone }) {
  const [deciding, setDeciding] = useState(false);
  return (
    <li className="py-3 text-sm">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0 flex-1">
          <span className={`badge ${SEVERITY_COLORS[f.severity]} capitalize mr-2`}>{f.severity}</span>
          <span className="text-xs font-mono text-slate-500 break-all">{place(f)}</span>
          <p className="mt-1 text-slate-800 break-words">{f.description}</p>
          <p className="text-xs text-slate-600">
            {EVENTS[f.state]} · first seen {day(f.first_seen)}
            {f.fixed_at ? ` · fixed ${day(f.fixed_at)}` : ` · ${f.days_open} day${f.days_open === 1 ? '' : 's'} open`}
          </p>
          {f.expired && <p className="text-xs text-amber-800">The risk was accepted until {f.decision?.until}, so it counts as open again.</p>}
          {f.note && <p className="text-xs text-slate-600 break-words">{f.note}</p>}
          <details className="mt-1 text-xs text-slate-600">
            <summary className="cursor-pointer">What happened</summary>
            <ol className="mt-1 space-y-1">
              {f.events.map((e, i) => (
                <li key={i} className="break-words">
                  {day(e.decided_on || e.at)} <span className="font-medium">{EVENTS[e.event]}</span>
                  {e.commit && ` in ${e.commit.slice(0, 10)}`}{e.person && ` by ${e.person}`}{e.owner && `, owner ${e.owner}`}
                  {e.until && `, until ${e.until}`}{e.reason && `: ${e.reason}`}
                </li>
              ))}
            </ol>
          </details>
        </div>
        {!deciding && <button type="button" onClick={() => setDeciding(true)} className="btn-secondary text-xs !px-2.5 !py-1.5">Decide</button>}
      </div>
      {deciding && (
        <DecisionForm
          projectId={projectId} finding={f} onCancel={() => setDeciding(false)}
          onDone={async () => { await onDone(); setDeciding(false); }}
        />
      )}
    </li>
  );
}

// One decision of a person about every finding in a list.
function DecideAll({ items, decision, label, projectId, onDone }) {
  const { busy, error, run } = useAction();
  const [form, setForm] = useState(null);
  if (!form) {
    return <button type="button" onClick={() => setForm({ person: '', reason: '' })} className="btn-secondary mt-2 text-xs">{label}...</button>;
  }
  const field = (name) => ({ value: form[name], onChange: (e) => setForm({ ...form, [name]: e.target.value }) });
  const save = (e) => {
    e.preventDefault();
    run(async () => {
      await requestJson(`/projects/${projectId}/decisions`, {
        method: 'POST', body: JSON.stringify({ ...form, decision, finding_ids: items.map((f) => f.id) }),
      });
      await onDone();
      setForm(null);
    });
  };
  return (
    <form onSubmit={save} className="mt-2 grid gap-2 sm:grid-cols-2 text-xs font-medium text-slate-700">
      <p className="sm:col-span-2 font-normal text-slate-600">
        This records your decision on all {items.length.toLocaleString()} findings, {items.length > MAX_LISTED && `also those beyond the first ${MAX_LISTED}, `}
        and they no longer count as open. The AI can be wrong, so look at the critical and high ones first. The CSV report lists them all.
      </p>
      <label>Decided by<input required maxLength={200} {...field('person')} className="input-field mt-1" /></label>
      <label>Reason, shown in the report<input required maxLength={2000} {...field('reason')} className="input-field mt-1" /></label>
      <div className="sm:col-span-2 flex gap-2">
        <button type="submit" disabled={busy} className="btn-primary text-xs">
          {busy && <Loader2 size={14} className="animate-spin" />} {label} ({items.length.toLocaleString()})
        </button>
        <button type="button" onClick={() => setForm(null)} className="btn-secondary text-xs">Cancel</button>
      </div>
      {error && <p role="alert" className="sm:col-span-2 text-red-700">{error}</p>}
    </form>
  );
}

function FindingSection({ title, help, items, open = false, all, ...row }) {
  if (!items.length) return null;
  return (
    <details className="card" open={open}>
      <summary className="cursor-pointer font-medium text-slate-900">{title} ({items.length.toLocaleString()})</summary>
      {help && <p className="mt-1 text-xs text-slate-500">{help}</p>}
      {all && items.length > 1 && <DecideAll items={items} {...all} {...row} />}
      <ul className="mt-2 divide-y divide-slate-100">
        {items.slice(0, MAX_LISTED).map((f) => <FindingRow key={f.id} finding={f} {...row} />)}
        {items.length > MAX_LISTED && (
          <li className="py-2 text-xs text-slate-500">{(items.length - MAX_LISTED).toLocaleString()} more in the CSV report</li>
        )}
      </ul>
    </details>
  );
}

function ChartTooltip({ active, payload }) {
  if (!active || !payload?.length) return null;
  const scan = payload[0].payload;
  return (
    <div className="rounded-lg border border-slate-200 bg-white p-2 text-xs text-slate-700 shadow-sm max-w-xs">
      <p className="font-medium">{scan.name}: {scan.total} open</p>
      {[...SERIES].reverse().map((s) => <p key={s.key}>{s.name}: {scan[s.key]}</p>)}
      {scan.less && <p className="mt-1 text-amber-800">Checked less: {scan.less}</p>}
    </div>
  );
}

function Trend({ scans }) {
  const data = scans.map((s) => ({
    id: s.id,
    name: `${s.at.slice(0, 16).replace('T', ' ')}${s.label ? `, ${s.label}` : ''}`,
    tick: `${s.label || s.at.slice(5, 10)}${s.checked_less.length ? ' *' : ''}`,
    critical: s.open.critical, high: s.open.high, medium: s.open.medium, low: s.open.low + s.open.info,
    total: Object.values(s.open).reduce((a, b) => a + b, 0),
    less: s.checked_less.join('; '),
  }));
  const ticks = Object.fromEntries(data.map((d) => [d.id, d.tick]));
  return (
    <div className="card">
      <h3 className="font-medium text-slate-900">Open findings at each scan</h3>
      {data.some((d) => d.less) && (
        <p className="text-xs text-slate-500">* This scan checked less than others, so a change there may not be a change in the code.</p>
      )}
      <div className="mt-3 h-56">
        <ResponsiveContainer width="100%" height="100%">
          <BarChart data={data} margin={{ left: -16, right: 8 }}>
            <CartesianGrid vertical={false} stroke="rgb(var(--slate-200))" />
            <XAxis dataKey="id" tickFormatter={(id) => ticks[id]} tick={{ fontSize: 11, fill: 'rgb(var(--slate-600))' }} tickLine={false} />
            <YAxis allowDecimals={false} tick={{ fontSize: 11, fill: 'rgb(var(--slate-600))' }} tickLine={false} axisLine={false} />
            <Tooltip content={<ChartTooltip />} cursor={{ fill: 'rgb(var(--slate-100))' }} />
            <Legend iconType="square" iconSize={10} formatter={(text) => <span className="text-xs text-slate-700">{text}</span>} />
            {SERIES.map((s) => (
              <Bar key={s.key} dataKey={s.key} name={s.name} stackId="open" fill={s.color} stroke="rgb(var(--surface))" strokeWidth={1} maxBarSize={24} isAnimationActive={false} />
            ))}
          </BarChart>
        </ResponsiveContainer>
      </div>
    </div>
  );
}

function ScanLabel({ projectId, scan, onDone }) {
  const [text, setText] = useState(null);
  const { busy, error, run } = useAction();
  if (text === null) {
    return (
      <button type="button" onClick={() => setText(scan.label || '')} className="underline text-slate-700">
        {scan.label || <span className="text-slate-500">Add a label</span>}
      </button>
    );
  }
  const save = (e) => {
    e.preventDefault();
    run(async () => {
      await requestJson(`/projects/${projectId}/scans/${scan.id}/label`, { method: 'PUT', body: JSON.stringify({ label: text }) });
      await onDone();
      setText(null);
    });
  };
  return (
    <form onSubmit={save} className="flex items-center gap-1">
      <input autoFocus aria-label="Label" maxLength={100} placeholder="v2.4" value={text} onChange={(e) => setText(e.target.value)} className="input-field !w-28 !py-1" />
      <button type="submit" disabled={busy} className="btn-secondary text-xs !px-2 !py-1">Save</button>
      {error && <span role="alert" className="text-red-700">{error}</span>}
    </form>
  );
}

function ScanTable({ life, projectId, onDone }) {
  return (
    <div className="card overflow-x-auto">
      <h3 className="font-medium text-slate-900">Scans</h3>
      <table className="mt-2 w-full text-xs text-left text-slate-700">
        <thead>
          <tr className="border-b border-slate-200">
            {['Scan', 'Label', 'Commit', 'Open', 'New', 'Fixed', 'Back', 'Checked less than other scans'].map((h) => <th key={h} className="py-2 pr-3 font-medium">{h}</th>)}
          </tr>
        </thead>
        <tbody>
          {[...life.scans].reverse().map((s) => (
            <tr key={s.id} className="border-b border-slate-100 align-top">
              <td className="py-2 pr-3 whitespace-nowrap">
                {s.at.slice(0, 16).replace('T', ' ')}{!s.has_report && <p className="text-slate-500">Report deleted</p>}
              </td>
              <td className="py-2 pr-3"><ScanLabel projectId={projectId} scan={s} onDone={onDone} /></td>
              <td className="py-2 pr-3 font-mono">
                {s.commit?.slice(0, 10) || '–'}{s.branch && <p className="text-slate-500">{s.branch}</p>}
                {s.uncommitted && <p className="font-sans text-amber-800">with uncommitted changes</p>}
              </td>
              <td className="py-2 pr-3">{Object.values(s.open).reduce((a, b) => a + b, 0)}</td>
              <td className="py-2 pr-3">{s.opened}</td>
              <td className="py-2 pr-3">{s.fixed}</td>
              <td className="py-2 pr-3">{s.reopened}</td>
              <td className="py-2">{s.checked_less.join('; ') || '–'}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function ManageProject({ project, projects, onChanged, onGone }) {
  const { busy, error, run } = useAction();
  const [name, setName] = useState(project.name);
  const [other, setOther] = useState(project.same_as || '');
  const [asking, setAsking] = useState(null); // "join" or "delete"
  const others = projects.filter((p) => p.id !== project.id);
  const chosen = others.find((p) => p.id === other);
  const url = `/projects/${project.id}`;

  return (
    <details className="card" open={Boolean(project.same_as)}>
      <summary className="cursor-pointer font-medium text-slate-900">Project settings</summary>
      <div className="mt-3 space-y-4 text-sm text-slate-700">
        {project.addresses.length > 0 && <p className="text-xs break-all">Scanned from: {project.addresses.join(', ')}</p>}
        <form
          onSubmit={(e) => { e.preventDefault(); run(async () => { await requestJson(url, { method: 'PATCH', body: JSON.stringify({ name }) }); await onChanged(); }); }}
          className="flex flex-wrap items-end gap-2"
        >
          <label className="text-xs font-medium">Name<input required pattern=".*\S.*" maxLength={200} value={name} onChange={(e) => setName(e.target.value)} className="input-field mt-1" /></label>
          <button type="submit" disabled={busy} className="btn-secondary text-xs">Rename</button>
        </form>
        {others.length > 0 && (
          <div className="space-y-2">
            {project.same_as && chosen && (
              <p className="text-amber-800">{chosen.name} is the same repository and has a history of its own. You can join the two.</p>
            )}
            <div className="flex flex-wrap items-end gap-2">
              <label className="text-xs font-medium">
                Join another project into this one
                <select value={other} onChange={(e) => { setOther(e.target.value); setAsking(null); }} className="input-field mt-1">
                  <option value="">Choose a project</option>
                  {others.map((p) => <option key={p.id} value={p.id}>{p.name} ({p.scans} scan{p.scans === 1 ? '' : 's'})</option>)}
                </select>
              </label>
              <button type="button" disabled={!chosen || busy} onClick={() => setAsking('join')} className="btn-secondary text-xs disabled:opacity-50">Join</button>
            </div>
            {asking === 'join' && chosen && (
              <div className="rounded-lg border border-amber-300 bg-amber-50 p-3">
                <p>All scans and decisions of {chosen.name} move into {project.name}, and {chosen.name} is gone. This cannot be undone.</p>
                <div className="mt-2 flex gap-2">
                  <button
                    type="button" disabled={busy} className="btn-primary text-xs"
                    onClick={() => run(async () => { await requestJson(`${url}/join`, { method: 'POST', body: JSON.stringify({ other_id: chosen.id }) }); setAsking(null); setOther(''); await onChanged(); })}
                  >Join them</button>
                  <button type="button" onClick={() => setAsking(null)} className="btn-secondary text-xs">Cancel</button>
                </div>
              </div>
            )}
          </div>
        )}
        <div>
          <button type="button" disabled={busy} onClick={() => setAsking('delete')} className="btn-secondary text-xs !text-red-700">Delete this project</button>
          {asking === 'delete' && (
            <div className="mt-2 rounded-lg border border-red-300 bg-red-50 p-3">
              <p>This deletes {project.name} with all its scans, reports, decisions and history. It cannot be undone.</p>
              <div className="mt-2 flex gap-2">
                <button type="button" disabled={busy} onClick={() => run(async () => { await requestJson(url, { method: 'DELETE' }); await onGone(); })} className="btn-secondary text-xs !text-red-700">Delete everything</button>
                <button type="button" onClick={() => setAsking(null)} className="btn-secondary text-xs">Cancel</button>
              </div>
            </div>
          )}
        </div>
        {error && <p role="alert" className="text-red-700">{error}</p>}
      </div>
    </details>
  );
}

// What became of every finding of a project. `onGone` is called after the project was deleted.
export default function History({ projectId, onChanged, onGone }) {
  const [period, setPeriod] = useState({ start: '', end: '' });
  const [draft, setDraft] = useState(period);
  const [life, setLife] = useState(null);
  const [projects, setProjects] = useState([]);
  const [error, setError] = useState(null);

  const query = new URLSearchParams(Object.entries(period).filter(([, v]) => v)).toString();
  const load = useCallback(async () => {
    const [history, list] = await Promise.all([requestJson(`/projects/${projectId}/history?${query}`), requestJson('/projects')]);
    setLife(history);
    setProjects(list);
  }, [projectId, query]);

  useEffect(() => {
    setError(null);
    load().catch((e) => setError(e.message));
  }, [load]);

  const changed = async () => { await load(); await onChanged?.(); };
  const download = async (format) => {
    setError(null);
    try {
      const response = await apiFetch(`/projects/${projectId}/report?format=${format}&${query}`);
      if (!response.ok) throw new Error(await errorMessage(response, `Server error ${response.status}`));
      downloadBlob(await response.blob(), `clarix-lifetime-${life.project.replace(/[^\w.-]+/g, '-')}.${format}`);
    } catch (e) {
      setError(e.message);
    }
  };

  if (!life) return error ? <p role="alert" className="card text-sm text-red-700">{error}</p> : <p className="card text-sm text-slate-600">Loading the history...</p>;

  const s = life.summary;
  const project = projects.find((p) => p.id === projectId);
  const row = { projectId, onDone: changed };
  const tiles = [
    ['Open now', s.open], ['Not confirmed as fixed', s.unconfirmed, 'part of open'], ['Fixed', s.fixed], ['Came back', s.reopened],
    ['Accepted risks', s.accepted_risk], ['False positives', s.false_positive], ['Not applicable', s.not_applicable],
  ];
  return (
    <div className="space-y-4">
      <div className="card space-y-3">
        <h2 className="text-lg font-semibold text-slate-900">History of {life.project}</h2>
        <div className="flex flex-wrap items-end gap-3">
          <form onSubmit={(e) => { e.preventDefault(); setPeriod({ start: draft.start.trim(), end: draft.end.trim() }); }} className="flex flex-wrap items-end gap-2">
            {[['start', 'From'], ['end', 'To']].map(([key, label]) => (
              <label key={key} className="text-xs font-medium text-slate-700">
                {label}
                <input value={draft[key]} onChange={(e) => setDraft({ ...draft, [key]: e.target.value })} placeholder="2026-12-28 or v2.4" className="input-field mt-1 block !w-44" />
              </label>
            ))}
            <button type="submit" className="btn-secondary text-sm">Show</button>
          </form>
          <div className="flex flex-wrap gap-2">
            {FORMATS.map(([format, label]) => (
              <button key={format} type="button" onClick={() => download(format)} className="btn-secondary text-sm" title={`Lifetime report as ${label}`}>
                <Download size={16} /> {label}
              </button>
            ))}
          </div>
        </div>
        <p className="text-xs text-slate-500">
          {life.period}. Every scan of this project is matched with everything that was ever found. Findings in tests and documentation
          ({s.open_elsewhere.toLocaleString()} open) and about speed and structure ({s.open_quality.toLocaleString()} open) are not listed here.
          {s.duplicate > 0 && ` ${s.duplicate.toLocaleString()} turned out to be the same problem as another finding and count only once.`}
        </p>
        {error && <p role="alert" className="text-sm text-red-700">{error}</p>}
        {life.not_included.map((n) => <p key={n} className="text-xs text-amber-800">Not in the history. {n}</p>)}
      </div>

      <div className="grid grid-cols-2 md:grid-cols-4 lg:grid-cols-7 gap-3">
        {tiles.map(([label, value, sub]) => (
          <div key={label} className="card text-center !p-4">
            <p className="text-2xl font-bold text-slate-900">{value.toLocaleString()}</p>
            <p className="text-xs text-slate-600">{label}</p>
            {sub && <p className="text-xs text-slate-500">{sub}</p>}
          </div>
        ))}
      </div>

      {life.scans.length > 0 && <Trend scans={life.scans} />}
      <ScanTable life={life} {...row} />
      {life.days_to_fix.length > 0 && (
        <p className="card text-sm text-slate-700">
          Median days to fix: {life.days_to_fix.map((d) => `${d.severity} ${d.median_days} (${d.fixes} fix${d.fixes === 1 ? '' : 'es'})`).join(', ')}
        </p>
      )}

      <FindingSection
        title="The AI says these are fixed. Confirm them by hand" items={life.findings.filter((f) => f.ai_says_gone)} open {...row}
        all={{ decision: 'fixed', label: 'Confirm all as fixed' }}
        help="The AI looked for these exact problems again and did not find them. Its reason is with each one. They count as open until a person confirms the fix."
      />
      <FindingSection
        title="The AI no longer sees these in code that did not change" items={life.findings.filter((f) => f.ai_takes_back)} {...row}
        all={{ decision: 'not_applicable', label: 'Mark all as not applicable' }}
        help="Nothing was fixed here, so either the first answer of the AI was wrong or the second. They count as open until a person decides."
      />
      <FindingSection
        title="Not confirmed as fixed" items={life.findings.filter((f) => f.state === 'unconfirmed' && !f.ai_says_gone && !f.ai_takes_back)} open {...row}
        help="No longer reported, but no scan could show that they are gone. They count as open until a scan or a person settles them."
      />
      <FindingSection title="Open" items={life.findings.filter((f) => f.state === 'open')} open {...row} />
      <FindingSection title="Came back after a fix" items={life.reopened} {...row} />
      <FindingSection title="Accepted or set aside" items={life.decided.filter((f) => !isOpen(f))} {...row} />
      <FindingSection
        title="Merged into another finding" items={life.findings.filter((f) => f.state === 'duplicate')} {...row}
        help="The AI says that each of these is the same problem as another open finding, which is named with it. Only that one is counted. If one is a problem of its own, press Decide."
      />
      <FindingSection title="Fixed" items={life.findings.filter((f) => f.state === 'fixed')} {...row} />
      {project && <ManageProject key={`${project.id}${project.name}${project.same_as}`} project={project} projects={projects} onChanged={changed} onGone={onGone} />}
    </div>
  );
}
