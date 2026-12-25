import { useEffect, useState } from 'react';
import { Sparkles } from 'lucide-react';
import { requestJson } from '../lib/api';

const KINDS = { tests: 'test', docs: 'documentation', data: 'JSON and XML' };

function dollars(value) {
  if (value == null) return 'cost unknown';
  return value < 0.01 ? 'under $0.01' : `about $${value.toFixed(2)}`;
}

const count = (n, noun) => `${n.toLocaleString()} ${noun}${n === 1 ? '' : 's'}`;

export function aiReviewSummary(coverage) {
  const ai = coverage?.ai;
  if (!ai?.requested) return '';
  const leftOut = Object.entries(ai.left_out || {}).map(([kind, n]) => `${n.toLocaleString()} ${KINDS[kind]}`);
  return [
    leftOut.length > 0 && `Left out of the AI review on purpose: ${leftOut.join(', ')} files. The rules and scanners did check them.`,
    ai.requests > 0 && `This scan used ${count(ai.requests, 'AI request')}, ${ai.input_tokens.toLocaleString()} input and ${ai.output_tokens.toLocaleString()} output tokens (${dollars(ai.cost_usd)}).`,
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
        setModel((found.options.find((o) => o.current) || found.options[0]).model);
      })
      .catch((e) => current && setError(e.message));
    return () => { current = false; };
  }, [scanId, provider]);

  if (error) return <p role="alert" className="card text-sm text-red-700">The AI review estimate did not load: {error}</p>;
  if (!estimate || !estimate.files) return null;

  const choice = estimate.options.find((o) => o.model === model);
  const used = aiReviewSummary(coverage);
  const start = async () => {
    setStarting(true);
    await onContinue({ llm_provider: provider, llm_model: model, max_cost_usd: Number(limit) || null });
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
      {estimate.files_reviewed < estimate.files && (
        <>
          <div className="flex flex-wrap items-end gap-3">
            <label className="text-xs font-medium text-slate-700">
              Model
              <select value={model} onChange={(e) => setModel(e.target.value)} className="input-field mt-1 text-sm">
                {estimate.options.map((o) => (
                  <option key={o.model} value={o.model}>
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
            About {count(choice?.requests || 0, 'request')}. The cost is an estimate, and the real one can be higher or lower. Files
            that this model has already reviewed are not paid for again. It sends the files to {provider === 'anthropic' ? 'Anthropic' : 'OpenAI'} with
            the key from Analysis Settings, or the server&apos;s key, and replaces this report when done.
          </p>
        </>
      )}
    </div>
  );
}
