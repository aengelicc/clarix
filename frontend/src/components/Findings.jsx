import { useMemo, useState } from 'react';
import { ChevronDown, ChevronRight, Loader2, Search } from 'lucide-react';
import { requestJson } from '../lib/api';
import { useAction } from '../hooks/useAction';
import { placeOf } from './IssueList';

const PAGE = 100;
const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];
const DOTS = { critical: 'bg-red-600', high: 'bg-orange-500', medium: 'bg-yellow-400', low: 'bg-blue-400', info: 'bg-slate-400' };
const EVENTS = {
  opened: 'Found', unconfirmed: 'Not confirmed as fixed', fixed: 'Fixed', reopened: 'Reopened', false_positive: 'False positive',
  accepted_risk: 'Accepted risk', not_applicable: 'Not applicable', duplicate: 'Merged into another finding', note: 'Note', open: 'Open',
};
const DECISIONS = {
  fixed: 'Confirm fixed', false_positive: 'False positive', accepted_risk: 'Accept risk', not_applicable: 'Not applicable',
  reopened: 'Take the decision back', note: 'Add a note',
};
const DECIDED = ['accepted_risk', 'false_positive', 'not_applicable'];
const day = (at) => (at ? at.slice(0, 10) : '');
const button = 'btn-secondary text-sm !px-3 !py-1.5';

// The lists of the page. Each finding is in one of them, except that one that came back is also under "Came back".
function listsOf(life) {
  const inState = (state) => life.findings.filter((f) => f.state === state);
  const unconfirmed = inState('unconfirmed');
  const aside = life.decided.filter((f) => DECIDED.includes(f.state));
  return [
    {
      name: 'To confirm', lists: [
        {
          name: 'Looks fixed', items: unconfirmed.filter((f) => f.ai_says_gone), all: { decision: 'fixed', label: 'Confirm all as fixed' },
          help: 'The AI looked for these exact problems again and did not find them. They count as open until a person confirms the fix.',
        },
        {
          name: 'AI changed its mind', items: unconfirmed.filter((f) => f.ai_takes_back),
          all: { decision: 'not_applicable', label: 'Mark all as not applicable' },
          help: 'The AI no longer sees these, but the code did not change, so one of its two answers was wrong. They count as open until a person decides.',
        },
        {
          name: 'Unclear', items: unconfirmed.filter((f) => !f.ai_says_gone && !f.ai_takes_back),
          help: 'No longer reported, but no scan could show that they are gone. They count as open until a scan or a person settles them.',
        },
      ],
    },
    { name: 'Open', lists: [{ name: 'Open', items: inState('open') }] },
    { name: 'Fixed', lists: [{ name: 'Fixed', items: inState('fixed') }] },
    { name: 'Came back', lists: [{ name: 'Came back', items: life.reopened, help: 'Found again after a fix.' }] },
    {
      name: 'Set aside', lists: [
        ...DECIDED.map((state) => ({ name: EVENTS[state], items: aside.filter((f) => f.state === state) })),
        {
          name: 'Merged', items: inState('duplicate'),
          help: 'The AI says that each of these is the same problem as another open finding, and only that one is counted.',
        },
      ],
    },
  ].map((view) => ({ ...view, count: view.lists.reduce((sum, list) => sum + list.items.length, 0) }));
}

function DecisionForm({ projectId, finding, decision, onDone, onCancel }) {
  const { busy, error, run } = useAction();
  const [form, setForm] = useState({ reason: '', person: '', owner: '', until: '' });
  const field = (name) => ({ value: form[name], onChange: (e) => setForm({ ...form, [name]: e.target.value }), className: 'input-field mt-1' });
  const risk = decision === 'accepted_risk';

  const save = (e) => {
    e.preventDefault();
    run(async () => {
      await requestJson(`/projects/${projectId}/findings/${finding.id}/decisions`, {
        method: 'POST',
        body: JSON.stringify({ decision, reason: form.reason, person: form.person, ...(risk && { owner: form.owner, until: form.until }) }),
      });
      await onDone();
    });
  };

  return (
    <form onSubmit={save} className="grid gap-3 sm:grid-cols-2">
      <label>Decided by<input autoFocus required maxLength={200} {...field('person')} /></label>
      {risk && <label>Owner of the risk<input required maxLength={200} {...field('owner')} /></label>}
      {risk && <label>Accepted until<input required type="date" {...field('until')} /></label>}
      <label>Reason, shown in the report<input required maxLength={2000} {...field('reason')} /></label>
      <div className="sm:col-span-2 flex gap-2">
        <button type="submit" disabled={busy} className="btn-primary text-sm !px-3 !py-1.5">{busy && <Loader2 size={14} className="animate-spin" />} Save</button>
        <button type="button" onClick={onCancel} className={button}>Cancel</button>
      </div>
      {error && <p role="alert" className="sm:col-span-2 text-red-700">{error}</p>}
    </form>
  );
}

function FindingDetails({ finding: f, projectId, onDone }) {
  const [decision, setDecision] = useState(null);
  const decided = [...DECIDED, 'duplicate'].includes(f.state) || f.expired;
  const choices = [
    ...(f.state === 'unconfirmed' ? ['fixed'] : []),
    ...(!['fixed', 'duplicate'].includes(f.state) ? DECIDED : []),
    ...(decided ? ['reopened'] : []),
    'note',
  ];
  const label = (c) => (c === 'reopened' && f.state === 'duplicate' ? 'It is a separate problem' : DECISIONS[c]);
  return (
    <div className="space-y-3 px-5 pb-5 sm:pl-[7.25rem] sm:pr-16">
      {f.expired && <p className="text-amber-800">The risk was accepted until {f.decision?.until}, so it counts as open again.</p>}
      {f.note && <p className="break-words">{f.note}</p>}
      <p className="text-slate-500">
        {EVENTS[f.state]}. First seen {day(f.first_seen)}, {f.fixed_at ? `fixed ${day(f.fixed_at)}` : `open for ${f.days_open} day${f.days_open === 1 ? '' : 's'}`}.
      </p>
      <details>
        <summary className="cursor-pointer text-blue-700">Full history</summary>
        <ol className="mt-2 space-y-1">
          {f.events.map((e, i) => (
            <li key={i} className="break-words">
              {day(e.decided_on || e.at)} <span className="font-medium">{EVENTS[e.event]}</span>
              {e.commit && ` in ${e.commit.slice(0, 10)}`}{e.person && ` by ${e.person}`}{e.owner && `, owner ${e.owner}`}
              {e.until && `, until ${e.until}`}{e.reason && `: ${e.reason}`}
            </li>
          ))}
        </ol>
      </details>
      <div className="flex flex-wrap gap-2">
        {choices.map((c) => (
          <button
            key={c} type="button" aria-pressed={decision === c} onClick={() => setDecision(decision === c ? null : c)}
            className={`${button} ${decision === c ? '!border-blue-600 !text-blue-700' : ''}`}
          >{label(c)}</button>
        ))}
      </div>
      {decision && (
        <DecisionForm
          key={decision} projectId={projectId} finding={f} decision={decision} onCancel={() => setDecision(null)}
          onDone={async () => { await onDone(); setDecision(null); }}
        />
      )}
    </div>
  );
}

function FindingRow({ finding: f, open, onToggle, ...rest }) {
  const Arrow = open ? ChevronDown : ChevronRight;
  return (
    <li className={open ? 'bg-slate-50' : ''}>
      <button type="button" aria-expanded={open} onClick={onToggle} className="flex w-full items-start gap-4 px-5 py-3 text-left hover:bg-slate-50">
        <span className="flex w-20 shrink-0 items-center gap-2 capitalize">
          <span className={`h-2.5 w-2.5 rounded-full ${DOTS[f.severity]}`} />{f.severity}
        </span>
        <span className="min-w-0 flex-1 md:flex md:gap-4">
          <span className={`block min-w-0 flex-1 text-slate-900 ${open ? 'break-words font-medium' : 'truncate'}`}>{f.description}</span>
          {f.expired && <span className="block shrink-0 text-amber-800">Risk date passed</span>}
          <span className={`block text-slate-500 md:w-64 md:shrink-0 ${open ? 'break-all' : 'truncate'}`} title={placeOf(f)}>{placeOf(f)}</span>
        </span>
        <Arrow size={16} className="mt-0.5 shrink-0 text-slate-400" />
      </button>
      {open && <FindingDetails finding={f} {...rest} />}
    </li>
  );
}

// One decision of a person about every finding in a list.
function DecideAll({ items, decision, label, projectId, onDone, onCancel }) {
  const { busy, error, run } = useAction();
  const [form, setForm] = useState({ person: '', reason: '' });
  const field = (name) => ({ value: form[name], onChange: (e) => setForm({ ...form, [name]: e.target.value }), className: 'input-field mt-1' });
  const save = (e) => {
    e.preventDefault();
    run(async () => {
      await requestJson(`/projects/${projectId}/decisions`, {
        method: 'POST', body: JSON.stringify({ ...form, decision, finding_ids: items.map((f) => f.id) }),
      });
      await onDone();
      onCancel();
    });
  };
  return (
    <form onSubmit={save} className="grid gap-3 border-b border-slate-200 bg-slate-50 px-5 py-4 sm:grid-cols-2">
      <p className="sm:col-span-2">
        This records your decision on all {items.length.toLocaleString()} findings that match the list, also those further down, and they no longer
        count as open. The AI can be wrong, so look at the critical and high ones first.
      </p>
      <label>Decided by<input autoFocus required maxLength={200} {...field('person')} /></label>
      <label>Reason, shown in the report<input required maxLength={2000} {...field('reason')} /></label>
      <div className="sm:col-span-2 flex gap-2">
        <button type="submit" disabled={busy} className="btn-primary text-sm !px-3 !py-1.5">
          {busy && <Loader2 size={14} className="animate-spin" />} {label} ({items.length.toLocaleString()})
        </button>
        <button type="button" onClick={onCancel} className={button}>Cancel</button>
      </div>
      {error && <p role="alert" className="sm:col-span-2 text-red-700">{error}</p>}
    </form>
  );
}

function Count({ value }) {
  return <span className="ml-1 font-normal text-slate-500">{value.toLocaleString()}</span>;
}

// Every finding of a project, one line each. A click opens the details and the decisions.
export default function Findings({ life, projectId, onDone }) {
  const [viewName, setViewName] = useState(null);
  const [listName, setListName] = useState(null);
  const [severity, setSeverity] = useState('');
  const [search, setSearch] = useState('');
  const [shown, setShown] = useState(PAGE);
  const [openId, setOpenId] = useState(null);
  const [decidingAll, setDecidingAll] = useState(false);

  const views = useMemo(() => listsOf(life), [life]);
  const view = views.find((v) => v.name === viewName) || views.find((v) => v.count) || views[0];
  const lists = view.lists.filter((l) => l.items.length);
  const list = lists.find((l) => l.name === listName) || lists[0] || view.lists[0];
  const items = useMemo(() => {
    const q = search.trim().toLowerCase();
    return list.items.filter((f) => (!severity || f.severity === severity)
      && (!q || `${f.description} ${placeOf(f)} ${f.rule} ${f.cwe || ''}`.toLowerCase().includes(q)));
  }, [list, severity, search]);

  // Another list starts at its top, and never with a decision that was meant for the list before.
  const change = (set) => (value) => { set(value); setShown(PAGE); setOpenId(null); setDecidingAll(false); };
  const chooseView = change((name) => { setViewName(name); setListName(null); });
  const chooseList = change((name) => { setViewName(view.name); setListName(name); });

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap rounded-lg bg-slate-100 p-1">
          {views.map((v) => (
            <button
              key={v.name} type="button" aria-pressed={v === view} onClick={() => chooseView(v.name)}
              className={`rounded-md px-3 py-1.5 ${v === view ? 'bg-white font-medium text-slate-900 shadow-sm' : 'text-slate-600 hover:text-slate-900'}`}
            >{v.name} <Count value={v.count} /></button>
          ))}
        </div>
        <div className="flex flex-wrap gap-2">
          <select aria-label="Severity" value={severity} onChange={(e) => change(setSeverity)(e.target.value)} className="input-field !w-auto">
            <option value="">All severities</option>
            {SEVERITIES.map((s) => <option key={s} value={s}>{s[0].toUpperCase() + s.slice(1)}</option>)}
          </select>
          <span className="relative">
            <Search size={16} className="absolute left-3 top-1/2 -translate-y-1/2 text-slate-400" />
            <input aria-label="Search" placeholder="Search" value={search} onChange={(e) => change(setSearch)(e.target.value)} className="input-field !w-56 !pl-9" />
          </span>
        </div>
      </div>

      <div className="overflow-hidden rounded-xl border border-slate-200 bg-white shadow-sm">
        {(lists.length > 1 || list.all || list.help) && list.items.length > 0 && (
          <div className="space-y-2 border-b border-slate-200 px-5 py-3">
            <div className="flex flex-wrap items-center justify-between gap-x-5 gap-y-2">
              {view.lists.length > 1 && (
                <div className="flex flex-wrap gap-x-5 gap-y-1">
                  {lists.map((l) => (
                    <button
                      key={l.name} type="button" aria-pressed={l === list} onClick={() => chooseList(l.name)}
                      className={l === list ? 'font-medium text-slate-900' : 'text-slate-600 hover:text-slate-900'}
                    >{l.name} <Count value={l.items.length} /></button>
                  ))}
                </div>
              )}
              {list.all && items.length > 1 && !decidingAll && (
                <button type="button" onClick={() => setDecidingAll(true)} className="font-medium text-blue-700 hover:underline">{list.all.label}...</button>
              )}
            </div>
            {list.help && <p className="text-slate-500">{list.help}</p>}
          </div>
        )}
        {decidingAll && list.all && <DecideAll items={items} {...list.all} projectId={projectId} onDone={onDone} onCancel={() => setDecidingAll(false)} />}
        <ul className="divide-y divide-slate-100">
          {items.slice(0, shown).map((f) => (
            <FindingRow
              key={f.id} finding={f} open={f.id === openId} onToggle={() => setOpenId(f.id === openId ? null : f.id)}
              projectId={projectId} onDone={onDone}
            />
          ))}
        </ul>
        {!items.length && <p className="px-5 py-8 text-center text-slate-500">{list.items.length ? 'No finding matches.' : 'Nothing here.'}</p>}
        {items.length > shown && (
          <div className="flex items-center justify-between border-t border-slate-200 px-5 py-3">
            <span className="text-slate-500">{shown.toLocaleString()} of {items.length.toLocaleString()}</span>
            <button type="button" onClick={() => setShown(shown + PAGE)} className={button}>Show {Math.min(PAGE, items.length - shown)} more</button>
          </div>
        )}
      </div>
    </div>
  );
}
