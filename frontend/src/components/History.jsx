import { useCallback, useEffect, useRef, useState } from 'react';
import { Calendar, ChevronDown, Download } from 'lucide-react';
import { Bar, BarChart, CartesianGrid, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { apiFetch, errorMessage, requestJson } from '../lib/api';
import { downloadBlob } from '../lib/download';
import { useAction } from '../hooks/useAction';
import Findings from './Findings';

const FORMATS = [['html', 'HTML'], ['docx', 'Word'], ['csv', 'CSV'], ['json', 'JSON']];
// One hue in steps, because severity is an order: the worst stands out most from the card. The colors are in index.css.
const SERIES = [
  { key: 'low', name: 'Low and info', color: 'var(--severity-low)' },
  { key: 'medium', name: 'Medium', color: 'var(--severity-medium)' },
  { key: 'high', name: 'High', color: 'var(--severity-high)' },
  { key: 'critical', name: 'Critical', color: 'var(--severity-critical)' },
];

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
    <div className="card">
      <div className="space-y-4 text-sm text-slate-700">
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
    </div>
  );
}

// A button that opens a small panel below it. A click outside or Escape closes it.
function Menu({ icon: Icon, label, children }) {
  const [open, setOpen] = useState(false);
  const box = useRef(null);
  useEffect(() => {
    if (!open) return undefined;
    const close = (e) => { if (e.key === 'Escape' || (e.type === 'mousedown' && !box.current?.contains(e.target))) setOpen(false); };
    document.addEventListener('mousedown', close);
    document.addEventListener('keydown', close);
    return () => {
      document.removeEventListener('mousedown', close);
      document.removeEventListener('keydown', close);
    };
  }, [open]);
  return (
    <div ref={box} className="relative">
      <button type="button" aria-expanded={open} onClick={() => setOpen(!open)} className="btn-secondary text-sm !px-3 !py-1.5">
        <Icon size={16} /> {label} <ChevronDown size={14} />
      </button>
      {open && (
        <div className="absolute left-0 sm:left-auto sm:right-0 z-20 mt-1 min-w-full rounded-lg border border-slate-200 bg-white p-2 shadow-md">
          {children(() => setOpen(false))}
        </div>
      )}
    </div>
  );
}

const TABS = ['Findings', 'Trend and scans', 'Project settings'];

// What became of every finding of a project. `onGone` is called after the project was deleted.
export default function History({ projectId, onChanged, onGone }) {
  const [period, setPeriod] = useState({ start: '', end: '' });
  const [draft, setDraft] = useState(period);
  const [life, setLife] = useState(null);
  const [projects, setProjects] = useState([]);
  const [error, setError] = useState(null);
  const [tab, setTab] = useState(TABS[0]);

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
  const tiles = [
    ['Open now', s.open], ['Not confirmed as fixed', s.unconfirmed, 'part of open'], ['Fixed', s.fixed], ['Came back', s.reopened],
    ['Accepted risks', s.accepted_risk], ['False positives', s.false_positive], ['Not applicable', s.not_applicable],
  ];
  return (
    <div className="space-y-4 text-sm text-slate-700">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="text-xl font-semibold text-slate-900 break-words">{life.project}</h2>
          <p className="mt-1 text-slate-600">{s.open.toLocaleString()} open{s.unconfirmed > 0 && `, of which ${s.unconfirmed.toLocaleString()} need confirming`}</p>
        </div>
        <div className="flex flex-wrap gap-2">
          <Menu icon={Calendar} label={life.period}>
            {(close) => (
              <form
                onSubmit={(e) => { e.preventDefault(); setPeriod({ start: draft.start.trim(), end: draft.end.trim() }); close(); }}
                className="w-56 space-y-3 p-2"
              >
                {[['start', 'From'], ['end', 'To']].map(([key, label]) => (
                  <label key={key} className="block">
                    {label}
                    <input value={draft[key]} onChange={(e) => setDraft({ ...draft, [key]: e.target.value })} placeholder="2026-12-28 or v2.4" className="input-field mt-1" />
                  </label>
                ))}
                <button type="submit" className="btn-secondary text-sm !px-3 !py-1.5">Show</button>
              </form>
            )}
          </Menu>
          <Menu icon={Download} label="Report">
            {(close) => FORMATS.map(([format, label]) => (
              <button
                key={format} type="button" onClick={() => { close(); download(format); }} title={`Lifetime report as ${label}`}
                className="block w-full rounded-md px-3 py-1.5 text-left hover:bg-slate-100"
              >{label}</button>
            ))}
          </Menu>
        </div>
      </div>
      {error && <p role="alert" className="text-red-700">{error}</p>}
      {life.not_included.map((n) => <p key={n} className="text-amber-800">Not in the history. {n}</p>)}
      {project?.same_as && tab !== 'Project settings' && (
        <p className="text-amber-800">
          Another project is the same repository.{' '}
          <button type="button" onClick={() => setTab('Project settings')} className="underline">Join them in the project settings</button>
        </p>
      )}

      <div className="flex gap-6 border-b border-slate-200">
        {TABS.map((name) => (
          <button
            key={name} type="button" aria-pressed={tab === name} onClick={() => setTab(name)}
            className={`-mb-px border-b-2 pb-2.5 ${tab === name ? 'border-blue-600 font-medium text-slate-900' : 'border-transparent text-slate-600 hover:text-slate-900'}`}
          >{name}</button>
        ))}
      </div>

      {tab === 'Findings' && (
        <>
          <Findings life={life} projectId={projectId} onDone={changed} />
          <p className="text-slate-500">
            Not listed here: open findings in tests and documentation ({s.open_elsewhere.toLocaleString()}) and about speed and structure ({s.open_quality.toLocaleString()}).
          </p>
        </>
      )}
      {tab === 'Trend and scans' && (
        <>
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
          <ScanTable life={life} projectId={projectId} onDone={changed} />
          {life.days_to_fix.length > 0 && (
            <p className="card">
              Median days to fix: {life.days_to_fix.map((d) => `${d.severity} ${d.median_days} (${d.fixes} fix${d.fixes === 1 ? '' : 'es'})`).join(', ')}
            </p>
          )}
        </>
      )}
      {tab === 'Project settings' && project && (
        <ManageProject key={`${project.id}${project.name}${project.same_as}`} project={project} projects={projects} onChanged={changed} onGone={onGone} />
      )}
    </div>
  );
}
