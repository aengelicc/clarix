import { FRAMEWORKS } from './ComplianceOverview';

export default function FrameworkSelect({ value, onChange, disabled }) {
  return (
    <label className="text-xs font-medium text-slate-700">
      Framework
      <select value={value} onChange={(e) => onChange(e.target.value)} disabled={disabled} className="input-field mt-1 text-sm">
        <option value="">All findings</option>
        {FRAMEWORKS.map((f) => <option key={f.key} value={f.key}>{f.label}</option>)}
      </select>
    </label>
  );
}
