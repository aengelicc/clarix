import { useCallback, useEffect, useState } from 'react';
import { ChevronDown, ChevronUp, Download, Loader2, Sparkles } from 'lucide-react';
import { apiFetch, requestJson } from '../lib/api';
import { downloadBlob } from '../lib/download';
import FrameworkSelect from './FrameworkSelect';
import { SEVERITY_COLORS } from './IssueList';

const EFFORT = { small: 'Under an hour', medium: 'Under a day', large: 'More than a day' };
const MAX_PLACES = 50;

const query = (framework) => (framework ? `?framework=${framework}` : '');

function Task({ task }) {
  const [open, setOpen] = useState(false);
  return (
    <div className="card">
      <button type="button" onClick={() => setOpen(!open)} aria-expanded={open} className="w-full text-left flex items-start justify-between gap-4">
        <div className="min-w-0">
          <div className="flex items-center gap-2 flex-wrap mb-1">
            <span className={`badge ${SEVERITY_COLORS[task.severity]} capitalize`}>{task.severity}</span>
            <span className="text-xs text-slate-500">
              {task.findings} finding{task.findings === 1 ? '' : 's'}
              {task.effort && ` · ${EFFORT[task.effort]}`}
              {task.cwe && ` · ${task.cwe}`}
            </span>
          </div>
          <p className="text-sm font-medium text-slate-900 break-words">{task.id}. {task.title}</p>
        </div>
        {open ? <ChevronUp size={18} className="shrink-0 text-slate-400" /> : <ChevronDown size={18} className="shrink-0 text-slate-400" />}
      </button>
      {open && (
        <div className="mt-4 pt-4 border-t border-slate-100 space-y-4 text-sm text-slate-700">
          {task.doubt && <p className="p-3 rounded-lg bg-amber-50 text-amber-900"><strong>Check first:</strong> {task.doubt}</p>}
          <div>
            <h4 className="font-medium text-slate-900">Steps ({task.planned_by_ai ? 'written by AI' : 'built-in advice'})</h4>
            <ol className="mt-1 list-decimal pl-5 space-y-1.5">
              {task.steps.map((step, i) => <li key={i} className="whitespace-pre-wrap break-words">{step}</li>)}
            </ol>
          </div>
          <p><strong>Check:</strong> {task.verify}</p>
          <div>
            <h4 className="font-medium text-slate-900">Where</h4>
            <ul className="mt-1 space-y-1 text-xs max-h-72 overflow-y-auto">
              {task.locations.slice(0, MAX_PLACES).map((p, i) => (
                <li key={i} className="break-words">
                  <span className="font-mono">{p.file}{p.line ? `:${p.line}` : ''}</span>: {p.description}
                </li>
              ))}
              {task.locations.length > MAX_PLACES && <li>{task.locations.length - MAX_PLACES} more in the download</li>}
            </ul>
          </div>
          {task.compliance_refs.length > 0 && <p className="text-xs text-slate-500">Controls: {task.compliance_refs.join('; ')}</p>}
        </div>
      )}
    </div>
  );
}

export default function FixPlan({ scanId, config, checklists, framework: initial }) {
  const [framework, setFramework] = useState(initial);
  const [plan, setPlan] = useState(null);
  const [working, setWorking] = useState(false);
  const [error, setError] = useState(null);

  useEffect(() => {
    let current = true;
    setPlan(null);
    setError(null);
    requestJson(`/scans/${scanId}/plan${query(framework)}`)
      .then((p) => current && setPlan(p))
      .catch((e) => current && setError(e.message));
    return () => { current = false; };
  }, [scanId, framework]);

  const askAI = useCallback(async () => {
    setWorking(true);
    setError(null);
    try {
      const made = await requestJson(`/scans/${scanId}/plan`, {
        method: 'POST',
        body: JSON.stringify({
          framework: framework || null, llm_provider: config.llm_provider, api_key: config.api_key || null,
        }),
      });
      if (made.ai.status === 'failed') setError(made.ai.error);
      else setPlan(made);
    } catch (e) {
      setError(e.message);
    } finally {
      setWorking(false);
    }
  }, [scanId, framework, config]);

  const download = async () => {
    try {
      const response = await apiFetch(`/scans/${scanId}/plan.md${query(framework)}`);
      if (!response.ok) throw new Error(`Server error ${response.status}`);
      downloadBlob(await response.blob(), 'clarix-fix-plan.md');
    } catch (e) {
      setError(e.message);
    }
  };

  const planned = plan?.tasks.filter((t) => t.planned_by_ai).length || 0;
  const missing = plan ? plan.tasks.length - planned : 0;

  return (
    <div className="space-y-4">
      <div className="card space-y-3">
        <div className="flex flex-wrap items-end justify-between gap-3">
          <FrameworkSelect checklists={checklists} value={framework} onChange={setFramework} disabled={working} />
          <div className="flex gap-2">
            {plan?.tasks.length > 0 && (planned === 0 || plan.ai.error) && (
              <button type="button" onClick={askAI} disabled={working} className="btn-primary text-sm">
                {working ? <Loader2 size={16} className="animate-spin" /> : <Sparkles size={16} />}
                {working ? 'Writing the plan...' : planned ? 'Retry the failed part' : 'Write steps with AI'}
              </button>
            )}
            <button type="button" onClick={download} disabled={!plan} className="btn-secondary text-sm">
              <Download size={16} /> Plan
            </button>
          </div>
        </div>
        {plan && (
          <p className="text-sm text-slate-600">
            {plan.findings} findings in {plan.tasks.length} tasks, worst first.
            {plan.findings_outside_framework > 0 && ` ${plan.findings_outside_framework} other findings are not mapped to this framework.`}
            {plan.findings_elsewhere > 0 && ` ${plan.findings_elsewhere} findings in tests and documentation are left out.`}
          </p>
        )}
        {plan && planned === 0 && plan.tasks.length > 0 && (
          <p className="text-xs text-slate-500">
            These tasks have built-in advice. Writing steps with AI sends the {plan.ai.tasks === plan.tasks.length ? '' : `${plan.ai.tasks} worst `}
            tasks in {plan.ai.requests} request{plan.ai.requests === 1 ? '' : 's'}, about {plan.ai.input_tokens.toLocaleString()} input
            tokens. It sends the findings and the lines of code they point at, not whole files. It uses the AI provider and key from Analysis Settings.
          </p>
        )}
        {planned > 0 && missing > 0 && (
          <p className="text-xs text-amber-800">
            {missing} task{missing === 1 ? ' has' : 's have'} built-in advice only. {plan.ai.error || 'The AI was asked about the worst tasks first.'}
          </p>
        )}
        {plan?.summary && <p className="text-sm text-slate-800 whitespace-pre-wrap">{plan.summary}</p>}
        {error && <p role="alert" className="text-sm text-red-700">{error}</p>}
      </div>
      {!plan && !error && <p className="text-sm text-slate-500">Loading the plan...</p>}
      {plan && plan.tasks.length === 0 && <p className="card text-sm text-slate-600">There is nothing to fix in this list.</p>}
      {plan?.tasks.map((task) => <Task key={task.id} task={task} />)}
    </div>
  );
}
