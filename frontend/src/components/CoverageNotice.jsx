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
          <FileList title="Files not scanned" files={coverage.files_not_scanned} />
          <FileList title="Files partly scanned" files={coverage.files_partly_scanned} />
          <FileList title="AI review failed" files={coverage.ai?.files_failed} />
          <FileList title="No AI review" files={coverage.ai?.files_not_reviewed} />
        </div>
      </div>
    </div>
  );
}
