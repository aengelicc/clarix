import { AlertTriangle } from 'lucide-react';

const MAX_LISTED = 200;

function FileList({ title, files }) {
  if (!files?.length) return null;
  return (
    <details className="mt-2">
      <summary className="text-xs font-medium text-amber-900 cursor-pointer">{title} ({files.length})</summary>
      <ul className="mt-1 max-h-48 overflow-y-auto text-xs text-slate-700 space-y-0.5">
        {files.slice(0, MAX_LISTED).map((f) => (
          <li key={f.path} className="break-all">
            <span className="font-mono">{f.path}</span>: {f.reason}
          </li>
        ))}
        {files.length > MAX_LISTED && <li>{files.length - MAX_LISTED} more in the JSON export</li>}
      </ul>
    </details>
  );
}

export const SCANNER_STATUS = {
  completed: 'ran',
  partial: 'ran, some files not read',
  failed: 'failed',
  missing: 'not installed',
  not_applicable: 'nothing to check',
};

export function ScannerList({ scanners }) {
  if (!scanners?.length) return null;
  return (
    <div className="card py-4 flex flex-wrap items-center gap-2 text-sm">
      <span className="font-medium text-slate-900 mr-1">Scanners</span>
      {scanners.map((s) => (
        <span
          key={s.id}
          className={`badge ${{
            completed: 'bg-emerald-100 text-emerald-800',
            not_applicable: 'bg-slate-100 text-slate-600',
          }[s.status] || 'bg-amber-100 text-amber-900'}`}
        >
          {s.name}: {SCANNER_STATUS[s.status]}
        </span>
      ))}
    </div>
  );
}

export default function CoverageNotice({ coverage }) {
  if (!coverage || coverage.complete) return null;
  return (
    <div className="card border-amber-300 bg-amber-50">
      <div className="flex items-start gap-3">
        <AlertTriangle size={20} className="text-amber-600 shrink-0 mt-0.5" />
        <div className="min-w-0 flex-1">
          <h3 className="font-semibold text-amber-900">This scan did not check everything</h3>
          <ul className="mt-1 list-disc pl-5 text-sm text-amber-900">
            {coverage.notes.map((note) => <li key={note}>{note}</li>)}
          </ul>
          <FileList title="Folders and file types that were not scanned" files={coverage.source_left_out} />
          <FileList title="Files not scanned" files={coverage.files_not_scanned} />
          <FileList title="Files partly scanned" files={coverage.files_partly_scanned} />
          <FileList title="Files that a scanner could not parse" files={coverage.files_unread} />
          <FileList title="AI review failed" files={coverage.ai?.files_failed} />
          <FileList title="No AI review" files={coverage.ai?.files_not_reviewed} />
        </div>
      </div>
    </div>
  );
}
