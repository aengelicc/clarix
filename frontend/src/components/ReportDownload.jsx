import { useState } from 'react';
import { Download } from 'lucide-react';
import { apiFetch, errorMessage } from '../lib/api';
import { downloadBlob } from '../lib/download';
import FrameworkSelect from './FrameworkSelect';

// A PDF or Word report: one page for people who decide, then the technical details.
export default function ReportDownload({ scanId, filename, checklists, framework: initial, onClose }) {
  const [format, setFormat] = useState('pdf');
  const [detail, setDetail] = useState('serious');
  const [framework, setFramework] = useState(initial);
  const [working, setWorking] = useState(false);
  const [error, setError] = useState(null);

  const download = async (e) => {
    e.preventDefault();
    setWorking(true);
    setError(null);
    const params = new URLSearchParams({ format, detail });
    if (framework) params.set('framework', framework);
    try {
      const response = await apiFetch(`/scans/${scanId}/audit-report?${params}`);
      if (!response.ok) throw new Error(await errorMessage(response, `Server error ${response.status}`));
      downloadBlob(await response.blob(), `${filename}${framework ? `-${framework}` : ''}.${format}`);
    } catch (err) {
      setError(err.message);
    } finally {
      setWorking(false);
    }
  };

  return (
    <section aria-label="Download a report" className="card space-y-3">
      <form className="flex flex-wrap items-end gap-3" onSubmit={download}>
        <label className="text-xs font-medium text-slate-700">
          File
          <select value={format} onChange={(e) => setFormat(e.target.value)} disabled={working} className="input-field mt-1 text-sm">
            <option value="pdf">PDF</option>
            <option value="docx">Word</option>
          </select>
        </label>
        <label className="text-xs font-medium text-slate-700">
          Described in full
          <select value={detail} onChange={(e) => setDetail(e.target.value)} disabled={working} className="input-field mt-1 text-sm">
            <option value="serious">Critical and high findings</option>
            <option value="all">All findings</option>
          </select>
        </label>
        <FrameworkSelect checklists={checklists} value={framework} onChange={setFramework} disabled={working} />
        <button type="submit" disabled={working} className="btn-primary text-sm">
          <Download size={16} /> {working ? 'Writing the report...' : 'Download'}
        </button>
        <button type="button" onClick={onClose} className="btn-secondary text-sm">Close</button>
      </form>
      <p className="text-xs text-slate-500">
        The first page is a summary for management. Charts, next steps and the technical details follow. It is compared with the scan before this one, if there is one.
        {detail === 'all' && ' For a large project, all findings can take a minute and more than a thousand pages.'}
      </p>
      {error && <p role="alert" className="text-sm text-red-700">{error}</p>}
    </section>
  );
}
