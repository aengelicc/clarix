import { useState } from 'react';
import { CheckCircle, HelpCircle, XCircle, AlertTriangle, ShieldCheck } from 'lucide-react';
import { checklistsOf } from '../lib/frameworks';

const SEV_COLORS = {
  critical: 'text-red-600',
  high: 'text-orange-500',
  medium: 'text-yellow-500',
  low: 'text-blue-500',
};

const SEV_BORDER = {
  critical: 'border-red-300 bg-red-50',
  high: 'border-orange-300 bg-orange-50',
  medium: 'border-yellow-300 bg-yellow-50',
  low: 'border-blue-300 bg-blue-50',
};

// A scan can show a problem but cannot prove a control is met, so nothing here
// says "pass". Reports from older versions used "pass"; treat it as unknown.
const STATUS = {
  no_findings: { label: 'No findings', card: 'border-green-200 bg-green-50', badge: 'bg-green-100 text-green-700' },
  incomplete: { label: 'Incomplete: not everything was checked', card: 'border-amber-200 bg-amber-50', badge: 'bg-amber-100 text-amber-800' },
  not_checked: { label: 'Not checked', card: 'border-slate-200 bg-slate-50', badge: 'bg-slate-200 text-slate-700' },
};
const statusOf = (item) => STATUS[item.status] || STATUS.not_checked;

function summarize(checklist) {
  if (checklist.some((i) => i.status === 'fail')) return { label: 'At Risk', card: 'border-red-200 bg-red-50', text: 'text-red-600' };
  if (checklist.every((i) => i.status === 'no_findings')) return { label: 'No Findings', card: 'border-green-200 bg-green-50', text: 'text-green-600' };
  return { label: 'Incomplete', card: 'border-amber-200 bg-amber-50', text: 'text-amber-700' };
}

const COLORS = {
  hipaa: 'teal', pci: 'blue', gdpr: 'purple', soc2: 'indigo', owasp: 'rose', cis: 'amber', 'owasp-llm': 'cyan', 'owasp-agentic': 'cyan',
};

const COLOR_MAP = {
  teal:   { tab: 'border-teal-500 text-teal-700',   inactive: 'text-slate-500 hover:text-teal-600',   badge: 'bg-teal-100 text-teal-700',   disc: 'bg-teal-50 border-teal-200 text-teal-700' },
  blue:   { tab: 'border-blue-500 text-blue-700',   inactive: 'text-slate-500 hover:text-blue-600',   badge: 'bg-blue-100 text-blue-700',   disc: 'bg-blue-50 border-blue-200 text-blue-700' },
  purple: { tab: 'border-purple-500 text-purple-700', inactive: 'text-slate-500 hover:text-purple-600', badge: 'bg-purple-100 text-purple-700', disc: 'bg-purple-50 border-purple-200 text-purple-700' },
  indigo: { tab: 'border-indigo-500 text-indigo-700', inactive: 'text-slate-500 hover:text-indigo-600', badge: 'bg-indigo-100 text-indigo-700', disc: 'bg-indigo-50 border-indigo-200 text-indigo-700' },
  rose:   { tab: 'border-rose-500 text-rose-700',   inactive: 'text-slate-500 hover:text-rose-600',   badge: 'bg-rose-100 text-rose-700',   disc: 'bg-rose-50 border-rose-200 text-rose-700' },
  amber:  { tab: 'border-amber-500 text-amber-700', inactive: 'text-slate-500 hover:text-amber-600',  badge: 'bg-amber-100 text-amber-700',  disc: 'bg-amber-50 border-amber-200 text-amber-700' },
  cyan:   { tab: 'border-cyan-500 text-cyan-700',   inactive: 'text-slate-500 hover:text-cyan-600',   badge: 'bg-cyan-100 text-cyan-700',   disc: 'bg-cyan-50 border-cyan-200 text-cyan-700' },
};
const colorsOf = (list) => COLOR_MAP[COLORS[list.family] || 'blue'];

function ChecklistPanel({ checklist, framework }) {
  const failing = checklist.filter(i => i.status === 'fail');
  const summary = summarize(checklist);
  const totalFindings = checklist.reduce((sum, i) => sum + i.findings_count, 0);

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
        <div className={`card text-center ${summary.card}`}>
          <p className="text-sm text-slate-600 mb-1">Compliance Status</p>
          <p className={`text-2xl font-bold ${summary.text}`}>
            {summary.label}
          </p>
        </div>
        <div className="card text-center">
          <p className="text-sm text-slate-600 mb-1">Sections Failing</p>
          <p className="text-2xl font-bold text-slate-900">{failing.length} / {checklist.length}</p>
        </div>
        <div className="card text-center">
          <p className="text-sm text-slate-600 mb-1">Findings</p>
          <p className={`text-2xl font-bold ${totalFindings > 0 ? 'text-orange-600' : 'text-green-600'}`}>
            {totalFindings}
          </p>
        </div>
      </div>

      <div className="card">
        <h3 className="text-lg font-semibold text-slate-900 mb-4">{framework} — Control Sections</h3>
        <div className="space-y-3">
          {checklist.map((item) => (
            <div
              key={item.section}
              className={`rounded-lg border p-4 ${
                item.status === 'fail'
                  ? (SEV_BORDER[item.worst_severity] || 'border-orange-300 bg-orange-50')
                  : statusOf(item).card
              }`}
            >
              <div className="flex items-start gap-3">
                <div className="shrink-0 mt-0.5">
                  {item.status === 'no_findings' ? (
                    <CheckCircle size={20} className="text-green-600" />
                  ) : item.status !== 'fail' ? (
                    <HelpCircle size={20} className={item.status === 'incomplete' ? 'text-amber-600' : 'text-slate-400'} />
                  ) : item.worst_severity === 'critical' ? (
                    <XCircle size={20} className="text-red-600" />
                  ) : (
                    <AlertTriangle size={20} className={SEV_COLORS[item.worst_severity] || 'text-orange-500'} />
                  )}
                </div>
                <div className="flex-1 min-w-0">
                  <div className="flex items-center gap-2 flex-wrap mb-1">
                    <span className="text-xs font-mono font-bold text-slate-600">{item.section}</span>
                    <span className={`text-xs font-semibold px-2 py-0.5 rounded-full ${
                      item.status === 'fail' ? 'bg-red-100 text-red-700' : statusOf(item).badge
                    }`}>
                      {item.status === 'fail'
                        ? `FAIL — ${item.findings_count} finding${item.findings_count !== 1 ? 's' : ''}`
                        : statusOf(item).label}
                    </span>
                    {item.worst_severity && item.status === 'fail' && (
                      <span className={`text-xs font-medium capitalize ${SEV_COLORS[item.worst_severity]}`}>
                        {item.worst_severity} severity
                      </span>
                    )}
                  </div>
                  <p className="text-sm font-medium text-slate-900">{item.title}</p>
                  <p className="text-xs text-slate-600 mt-0.5">{item.description}</p>
                  {item.reason && <p className="text-xs text-slate-600 mt-1"><strong>Not checked:</strong> {item.reason}</p>}
                </div>
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}

export default function ComplianceOverview({ report, framework }) {
  const lists = checklistsOf(report);
  const [active, setActive] = useState(framework);

  if (!lists.length) {
    return (
      <div className="card text-center py-10">
        <ShieldCheck size={40} className="text-slate-300 mx-auto mb-3" />
        <p className="text-slate-500">This scan has no compliance results.</p>
      </div>
    );
  }

  const summaryBadge = (list) => {
    const failing = list.items.filter(i => i.status === 'fail').length;
    if (!failing && list.items.some(i => i.status !== 'no_findings')) {
      return <span className="ml-1.5 text-xs bg-amber-100 text-amber-800 px-1.5 py-0.5 rounded-full font-semibold">?</span>;
    }
    return failing > 0
      ? <span className="ml-1.5 text-xs bg-red-100 text-red-700 px-1.5 py-0.5 rounded-full font-semibold">{failing}</span>
      : <span className="ml-1.5 text-xs bg-green-100 text-green-700 px-1.5 py-0.5 rounded-full">✓</span>;
  };

  const shown = lists.find((l) => l.key === active) || lists[0];

  return (
    <div className="space-y-6">
      {/* Framework selector */}
      <div className="border-b border-slate-200">
        <div className="flex gap-6 overflow-x-auto">
          {lists.map((l) => (
            <button
              key={l.key}
              onClick={() => setActive(l.key)}
              className={`flex items-center pb-3 text-sm font-medium whitespace-nowrap transition-colors border-b-2 ${
                l === shown ? colorsOf(l).tab : `border-transparent ${colorsOf(l).inactive}`
              }`}
            >
              {l.label}
              {summaryBadge(l)}
            </button>
          ))}
        </div>
      </div>

      <ChecklistPanel checklist={shown.items} framework={shown.name} />

      <div className={`card border text-xs leading-relaxed space-y-1 ${colorsOf(shown).disc}`}>
        <p>
          <strong>What this can show:</strong> A scan can find problems, but it cannot prove that a control is met. {shown.disclaimer}
        </p>
        {['owasp-llm', 'owasp-agentic'].includes(shown.family) && report.ai_libraries?.length > 0 && (
          <p><strong>Shown because this application uses AI:</strong> {report.ai_libraries.join(', ')}.</p>
        )}
        {shown.upcoming && <p><strong>Coming:</strong> {shown.upcoming}</p>}
      </div>
    </div>
  );
}
