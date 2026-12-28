import { useState } from 'react';
import { EyeOff, Loader2 } from 'lucide-react';

// Marks from older versions have no scope. They cover the whole file, also for a rule that was merged into another.
export const sameFinding = (mark, issue) => {
  if (mark.file_path !== issue.file) return false;
  if (!mark.rule_id) return mark.description === issue.description;
  if (!mark.scope) return [issue.rule_id, ...(issue.also_found_by || [])].includes(mark.rule_id);
  return mark.rule_id === issue.rule_id && (!mark.line_hash || mark.line_hash === issue.line_hash);
};

// Shown inside an open finding.
export function MarkButton({ issue, marks }) {
  const design = issue.category === 'architecture';
  const [open, setOpen] = useState(false);
  const [reason, setReason] = useState('');
  const [scope, setScope] = useState(issue.line_hash ? 'line' : 'file');
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState(null);

  const run = async (action) => {
    setSaving(true);
    setError(null);
    try {
      await action();
      setOpen(false);
    } catch (e) {
      setError(e.message);
    }
    setSaving(false);
  };

  const mark = marks.list.find((m) => sameFinding(m, issue));
  return (
    <div className="mt-3" onClick={(e) => e.stopPropagation()}>
      {mark ? (
        <p className="text-xs text-slate-700">
          Marked as {design ? 'intended' : 'a false positive'}: {mark.reason}. The next scan leaves it out.{' '}
          <button type="button" disabled={saving} onClick={() => run(() => marks.remove(mark.id))} className="underline">Undo</button>
        </p>
      ) : open ? (
        <form
          onSubmit={(e) => { e.preventDefault(); run(() => marks.add(issue, reason.trim(), scope)); }}
          className="flex flex-wrap items-end gap-2"
        >
          <label className="flex-1 min-w-[14rem] text-xs font-medium text-slate-700">
            {design ? 'Why is it built this way?' : 'Why is this not a problem?'} The audit report shows your answer.
            <input autoFocus required pattern=".*\S.*" value={reason} onChange={(e) => setReason(e.target.value)} className="input-field mt-1 text-sm" />
          </label>
          <button type="submit" disabled={saving} className="btn-primary text-xs">
            {saving && <Loader2 size={14} className="animate-spin" />} Save
          </button>
          <button type="button" onClick={() => setOpen(false)} className="btn-secondary text-xs">Cancel</button>
          {issue.rule_id && (issue.line_hash ? (
            <fieldset className="basis-full text-xs text-slate-700 space-y-1">
              <legend className="font-medium">What does this cover?</legend>
              {[
                ['line', `This line (${issue.line}), until its text changes. Exact copies of it in this file are covered too.`],
                ['file', `Everything that ${issue.rule_id} reports in this file, also in code that is added later.`],
              ].map(([value, label]) => (
                <label key={value} className="flex items-start gap-2">
                  <input type="radio" name="scope" value={value} checked={scope === value} onChange={() => setScope(value)} className="mt-0.5" />
                  {label}
                </label>
              ))}
            </fieldset>
          ) : (
            <p className="basis-full text-xs text-slate-500">
              This covers everything that {issue.rule_id} reports in {issue.file}, also in code that is added later.
            </p>
          ))}
        </form>
      ) : (
        <button type="button" onClick={() => setOpen(true)} className="btn-secondary text-xs">
          <EyeOff size={14} /> {design ? 'This design is intended' : 'Mark as false positive'}
        </button>
      )}
      {error && <p role="alert" className="mt-1 text-xs text-red-700">{error}</p>}
    </div>
  );
}

export function MarkList({ marks }) {
  if (!marks.list.length) return null;
  return (
    <details className="card">
      <summary className="cursor-pointer font-medium text-slate-900">False positives left out of the next scan ({marks.list.length})</summary>
      <ul className="mt-3 divide-y divide-slate-100 text-sm">
        {marks.list.map((m) => (
          <li key={m.id} className="py-2 flex flex-wrap items-start justify-between gap-2">
            <div className="min-w-0">
              <span className="font-mono text-xs break-all">{m.file_path}</span>
              {m.rule_id && <span className="ml-2 text-xs text-slate-500">{m.rule_id}</span>}
              <p className="text-slate-700">{m.reason || 'No reason given'}</p>
              {m.scope === 'line' && <p className="text-xs text-slate-500">Covers one line (line {m.line} when it was marked)</p>}
              {m.scope === 'file' && <p className="text-xs text-slate-500">Covers everything this rule reports in the file</p>}
              {!m.scope && m.rule_id && (
                <p className="text-xs text-amber-800">
                  From an older version. It covers everything this rule reports in the file, also new problems. Remove it and
                  mark the line again to narrow it.
                </p>
              )}
              {!m.project && <p className="text-xs text-amber-800">From an older version. It applies to every project.</p>}
            </div>
            <button type="button" onClick={() => marks.remove(m.id).catch((e) => alert(`Not removed: ${e.message}`))} className="btn-secondary text-xs">Remove</button>
          </li>
        ))}
      </ul>
    </details>
  );
}
