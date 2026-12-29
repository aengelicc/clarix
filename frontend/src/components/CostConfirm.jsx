import { useState } from 'react';
import { Play, RefreshCw } from 'lucide-react';
import { count, dollars } from './AIReview';

// Starts with the limit of the earlier scan, or else with the estimate in whole dollars, rounded up.
function firstLimit({ max_cost_usd: earlier, cost_usd: cost, price_known: known }) {
  if (!known) return '';
  if (earlier) return String(earlier);
  return cost == null ? '' : String(Math.max(1, Math.ceil(cost)));
}

function headline({ cost_usd: cost, only_left: onlyLeft }, resuming) {
  const what = resuming ? 'Resuming this scan' : 'This rescan';
  if (cost == null) return `${what} uses AI and costs money. Clarix cannot estimate how much.`;
  return `${what} uses AI: ${dollars(cost)} ${onlyLeft ? 'for what is left' : 'if everything is sent again'}`;
}

function reuse({ saved_replies: saved, only_left: onlyLeft }, resuming) {
  if (!saved) return 'There are no recent AI replies to reuse, so expect to pay for all of it.';
  if (onlyLeft) return 'Code that has changed since is sent again too, which adds to the cost.';
  if (resuming) return 'Files that this scan already has an AI reply for are not paid for again unless they changed, so it can cost less.';
  return 'Code that has not changed is mostly not paid for again, so it can cost less.';
}

// Asks before a rescan, or before resuming a scan, that uses the AI, because that costs money.
export default function CostConfirm({ estimate, resuming = false, onStart, onClose }) {
  const [limit, setLimit] = useState(() => firstLimit(estimate));
  const [starting, setStarting] = useState(false);
  const provider = estimate.provider === 'anthropic' ? 'Anthropic' : 'OpenAI';
  const badLimit = limit !== '' && !(Number(limit) > 0);

  const start = async (options) => {
    setStarting(true);
    await onStart(options);
    setStarting(false);
  };

  return (
    <section aria-label={resuming ? 'Confirm resuming the scan' : 'Confirm the rescan'} className="card space-y-3 border-amber-300">
      <h3 className="font-semibold text-slate-900">
        {headline(estimate, resuming)}
      </h3>
      <p className="text-sm text-slate-600">
        It uses the settings of this scan, with {estimate.model}{estimate.deep_model && ` and ${estimate.deep_model}`} from {provider}
        {estimate.files != null && `, for ${count(estimate.files, 'file')}${estimate.requests > estimate.files ? ' and the deeper checks' : ''}, in about ${count(estimate.requests, 'request')}`}.{' '}
        {reuse(estimate, resuming)}
        {estimate.old_findings > 0 && ` Up to ${dollars(estimate.old_findings_cost_usd)} of this is for checking ${count(estimate.old_findings, 'open AI finding')} from earlier scans again.`}
        {estimate.cost_usd != null && ' This is an estimate from the last report, and the real cost can be higher or lower.'}
      </p>
      <form
        className="flex flex-wrap items-end gap-3"
        onSubmit={(e) => { e.preventDefault(); start({ confirm_cost: true, max_cost_usd: Number(limit) || null }); }}
      >
        <label className="text-xs font-medium text-slate-700">
          Stop at (US dollars)
          <input
            type="number" min="0.01" step="0.01" value={limit} onChange={(e) => setLimit(e.target.value)}
            disabled={!estimate.price_known} className="input-field mt-1 text-sm"
          />
        </label>
        <button type="submit" disabled={starting || badLimit} className="btn-primary text-sm">
          {resuming ? <><Play size={16} /> Resume with AI</> : <><RefreshCw size={16} /> Rescan with AI</>}
        </button>
        {!resuming && (
          <button type="button" onClick={() => start({ without_ai: true })} disabled={starting} className="btn-secondary text-sm">
            Rescan without AI (free)
          </button>
        )}
        <button type="button" onClick={onClose} disabled={starting} className="btn-secondary text-sm">Cancel</button>
      </form>
      <p className="text-xs text-slate-500">
        {!estimate.price_known && 'Clarix does not know the price of every model, so it cannot keep to a spending limit. '}
        {estimate.price_known && limit === '' && <strong className="text-amber-700">Without a limit, the scan runs until it is done. </strong>}
        {limit !== '' && 'At the limit, the scan stops asking the AI. Requests that are already running still finish, so it can end slightly above. '}
        {resuming
          ? 'The limit is for this run. What the scan has cost before does not count toward it.'
          : 'Without AI, findings that only the AI reported stay open, because nothing looks for them again.'}
      </p>
    </section>
  );
}
