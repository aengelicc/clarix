import { useState } from 'react';
import { FileText, Loader2, Play, Trash2, X } from 'lucide-react';
import { isActive } from '../hooks/useScans';
import { requestJson } from '../lib/api';
import CostConfirm from './CostConfirm';

const MODES = { static: 'Static only', per_file: 'Per-file AI', bundle: 'Bundle AI' };

function describe(scan) {
  switch (scan.status) {
    case 'queued':
    case 'running':
      return scan.total > 0 ? `${scan.message} (${scan.current}/${scan.total})` : scan.message || 'Starting...';
    case 'completed':
      return scan.ai_unfinished ? 'Done, but some AI reviews failed. Resume to retry only those.' : 'Done';
    case 'cancelled':
      return 'Cancelled';
    case 'interrupted':
      return 'The server stopped during this scan';
    default:
      return scan.error || 'Failed';
  }
}

function ScanRow({ scan, onOpen, onResume, onCancel, onDelete }) {
  const [confirming, setConfirming] = useState(false);
  const [estimate, setEstimate] = useState(null); // shown while waiting for a yes to the cost
  const [checking, setChecking] = useState(false);
  const [resumeError, setResumeError] = useState(null);
  const active = isActive(scan);
  const canResume = !active && (scan.status !== 'completed' || scan.ai_unfinished);
  const percent = scan.total > 0 ? Math.round((100 * scan.current) / scan.total) : 0;
  const name = scan.repo_name || scan.source;

  // A scan without AI is free and resumes right away. One with AI shows its cost and asks first.
  const resume = async () => {
    setChecking(true);
    setResumeError(null);
    try {
      const found = await requestJson(`/scans/${scan.id}/resume`);
      if (found.uses_ai) setEstimate(found);
      else await onResume(scan, {});
    } catch (e) {
      setResumeError(`Nothing was started, because the cost could not be checked: ${e.message}`);
    } finally {
      setChecking(false);
    }
  };

  return (
    <li className="py-3">
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0 flex-1">
          <p className="text-sm font-medium text-slate-900 truncate" title={scan.source_type === 'imported' ? 'Added from a file' : scan.source}>{name}{scan.label && ` · ${scan.label}`}</p>
          <p className="text-xs text-slate-500">
            {new Date(scan.created_at).toLocaleString()} · {MODES[scan.analysis_mode]}
          </p>
          <p className={`mt-1 text-xs break-words ${scan.status === 'failed' ? 'text-red-700' : 'text-slate-700'}`}>
            {active && <Loader2 size={12} className="inline animate-spin mr-1" />}
            {describe(scan)}
          </p>
          {confirming && scan.has_report && (
            <p className="mt-1 text-xs text-slate-700">This deletes the report. The history of the project keeps what the scan found and fixed.</p>
          )}
        </div>
        <div className="flex gap-2 shrink-0">
          {active && (
            <button type="button" onClick={() => onCancel(scan.id)} className="btn-secondary text-xs !px-2.5 !py-1.5 !gap-1">
              <X size={14} /> Cancel
            </button>
          )}
          {canResume && (
            <button type="button" onClick={resume} disabled={checking} className="btn-secondary text-xs !px-2.5 !py-1.5 !gap-1">
              <Play size={14} /> Resume
            </button>
          )}
          {scan.has_report && (
            <button type="button" onClick={() => onOpen(scan.id)} className="btn-secondary text-xs !px-2.5 !py-1.5 !gap-1">
              <FileText size={14} /> Open
            </button>
          )}
          {!active && (
            <button
              type="button"
              onClick={() => (confirming ? onDelete(scan.id) : setConfirming(true))}
              onBlur={() => setConfirming(false)}
              className="btn-secondary text-xs !px-2.5 !py-1.5 !gap-1"
              aria-label={`Delete the scan of ${name}`}
            >
              <Trash2 size={14} /> {confirming && 'Delete?'}
            </button>
          )}
        </div>
      </div>
      {resumeError && <p role="alert" className="mt-2 text-xs text-red-700">{resumeError}</p>}
      {estimate && canResume && (
        <div className="mt-3">
          <CostConfirm
            resuming
            estimate={estimate}
            onStart={async (options) => { await onResume(scan, options); setEstimate(null); }}
            onClose={() => setEstimate(null)}
          />
        </div>
      )}
      {active && scan.total > 0 && (
        <div className="mt-2 h-1.5 rounded bg-slate-200 overflow-hidden">
          <div className="h-full bg-blue-600" style={{ width: `${percent}%` }} />
        </div>
      )}
    </li>
  );
}

export default function ScanList({ scans, ...actions }) {
  if (!scans.length) return null;
  return (
    <div className="card mt-6">
      <h2 className="text-sm font-semibold text-slate-900">Scans</h2>
      <p className="text-xs text-slate-500">
        Scans run on the server, so you can close this page and come back.
      </p>
      <ul className="mt-2 divide-y divide-slate-200">
        {scans.map((scan) => <ScanRow key={scan.id} scan={scan} {...actions} />)}
      </ul>
    </div>
  );
}
