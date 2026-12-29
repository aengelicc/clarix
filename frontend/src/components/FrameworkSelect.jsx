export default function FrameworkSelect({ checklists, value, onChange, disabled }) {
  return (
    <label className="text-xs font-medium text-slate-700">
      Framework
      <select value={value} onChange={(e) => onChange(e.target.value)} disabled={disabled} className="input-field mt-1 text-sm">
        <option value="">All findings</option>
        {checklists.map((c) => <option key={c.key} value={c.key}>{c.name}</option>)}
      </select>
    </label>
  );
}
