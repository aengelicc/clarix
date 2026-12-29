import { useEffect, useState } from 'react';
import { Sparkles } from 'lucide-react';
import { requestJson } from '../lib/api';
import { modelKey } from '../lib/models';

const KINDS = { tests: 'test', docs: 'documentation', data: 'JSON and XML' };

export function dollars(value) {
  if (value == null) return 'cost unknown';
  return value < 0.01 ? 'under $0.01' : `about $${value.toFixed(2)}`;
}

export const count = (n, noun) => `${n.toLocaleString()} ${noun}${n === 1 ? '' : 's'}`;

function acrossFiles(ai) {
  const steps = ai.steps || [];
  const topics = steps.filter((s) => s.id.startsWith('topic:') && s.done > 0);
  const look = steps.find((s) => s.id === 'second-look');
  const old = ai.old_findings || [];
  const parts = [
    topics.length > 0 && `compared code across files about ${topics.map((s) => s.name.replace('Related code about ', '')).join(', ')}`,
    look?.done > 0 && `took a second look at ${count(look.done, 'serious finding')}`,
    old.length > 0 && `checked ${count(old.length, 'AI finding')} from earlier scans (gone, according to the AI: ${old.filter((o) => o.answer === 'gone').length})`,
  ].filter(Boolean);
  return parts.length > 0 && `It also ${parts.join('; ')}.`;
}

export function aiReviewSummary(coverage) {
  const ai = coverage?.ai;
  if (!ai?.requested) return '';
  const leftOut = Object.entries(ai.left_out || {}).map(([kind, n]) => `${n.toLocaleString()} ${KINDS[kind]}`);
  return [
    leftOut.length > 0 && `Left out of the AI review on purpose: ${leftOut.join(', ')} files. The rules and scanners did check them.`,
    acrossFiles(ai),
    ai.requests > 0 && `This scan used ${count(ai.requests, 'AI request')}, ${ai.input_tokens.toLocaleString()} input and ${ai.output_tokens.toLocaleString()} output tokens (${dollars(ai.cost_usd)}).`,
    ai.models?.length > 1 && `${ai.models.map((m) => `${m.model}: ${count(m.requests, 'request')}, ${dollars(m.cost_usd)}`).join('. ')}.`,
  ].filter(Boolean).join(' ');
}

// Shows how much of the application the AI has read, and what reading the rest would cost.
export default function AIReview({ scanId, coverage, config, onContinue }) {
  const provider = config.llm_provider;
  const [estimate, setEstimate] = useState(null);
  const [error, setError] = useState(null);
  const [model, setModel] = useState('');
  const [limit, setLimit] = useState('');
  const [starting, setStarting] = useState(false);

  useEffect(() => {
    let current = true;
    setEstimate(null);
    setError(null);
    requestJson(`/scans/${scanId}/ai-review?provider=${provider}`)
      .then((found) => {
        if (!current) return;
        setEstimate(found);
        setModel(modelKey(found.options.find((o) => o.current) || found.options[0]));
      })
      .catch((e) => current && setError(e.message));
    return () => { current = false; };
  }, [scanId, provider]);

  if (error) return <p role="alert" className="card text-sm text-red-700">The AI review estimate did not load: {error}</p>;
  if (!estimate || !estimate.files) return null;

  const choice = estimate.options.find((o) => modelKey(o) === model);
  const used = aiReviewSummary(coverage);
  const filesLeft = estimate.files_reviewed < estimate.files;
  const start = async () => {
    setStarting(true);
    await onContinue({ llm_provider: provider, llm_model: choice.model, llm_deep_model: choice.deep_model, max_cost_usd: Number(limit) || null });
    setStarting(false);
  };

  return (
    <div className="card space-y-3">
      <div className="flex items-center gap-2">
        <Sparkles size={18} className="text-blue-600" />
        <h3 className="font-semibold text-slate-900">
          AI review: {estimate.files_reviewed.toLocaleString()} of {estimate.files.toLocaleString()} application files
        </h3>
      </div>
      {used && <p className="text-sm text-slate-600">{used}</p>}
      {estimate.too_large > 0 && (
        <p className="text-sm text-slate-600">{estimate.too_large} more are over the size limit for AI review.</p>
      )}
      {estimate.across_files_left && !filesLeft && (
        <p className="text-sm text-slate-600">The comparison of code across files, or the second look at serious findings, is not complete.</p>
      )}
      {(filesLeft || estimate.across_files_left) && (
        <>
          <div className="flex flex-wrap items-end gap-3">
            <label className="text-xs font-medium text-slate-700">
              Model
              <select value={model} onChange={(e) => setModel(e.target.value)} className="input-field mt-1 text-sm">
                {estimate.options.map((o) => (
                  <option key={modelKey(o)} value={modelKey(o)}>
                    {o.label}: {count(o.files, 'file')}, {dollars(o.cost_usd)}
                  </option>
                ))}
              </select>
            </label>
            <label className="text-xs font-medium text-slate-700">
              Stop at (US dollars, optional)
              <input
                type="number" min="0.01" step="0.01" value={limit} onChange={(e) => setLimit(e.target.value)}
                disabled={!choice?.price_known} className="input-field mt-1 text-sm"
              />
            </label>
            <button type="button" onClick={start} disabled={!onContinue || starting} className="btn-primary text-sm">
              <Sparkles size={16} /> Review the rest
            </button>
          </div>
          <p className="text-xs text-slate-500">
            About {count(choice?.requests || 0, 'request')}{choice?.old_findings > 0 && `, also to check up to ${count(choice.old_findings, 'open AI finding')} from earlier scans again`}. The cost is an estimate, and the real one can be higher or lower. Files
            that this model has already reviewed are not paid for again. It includes comparing related code across files and a second look at
            the serious findings known so far. It sends the files to {provider === 'anthropic' ? 'Anthropic' : 'OpenAI'} with
            the key from Analysis Settings, or the server&apos;s key, and replaces this report when done.
          </p>
        </>
      )}
    </div>
  );
}
