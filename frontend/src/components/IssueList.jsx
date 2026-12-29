import { useState, useMemo } from 'react';
import { MarkButton } from './FalsePositives';
import { Filter, Search, ChevronDown, ChevronUp, FileWarning } from 'lucide-react';

const SEVERITY_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
export const SEVERITY_COLORS = {
  critical: 'bg-red-100 text-red-700 border-red-200',
  high: 'bg-orange-100 text-orange-700 border-orange-200',
  medium: 'bg-yellow-100 text-yellow-700 border-yellow-200',
  low: 'bg-blue-100 text-blue-700 border-blue-200',
  info: 'bg-slate-100 text-slate-600 border-slate-200',
};

const PAGE = 100;
const AREAS = { app: 'Application', tests: 'Tests', docs: 'Documentation' };

const CATEGORY_COLORS = {
  bug: 'bg-purple-100 text-purple-700',
  security: 'bg-red-100 text-red-700',
  performance: 'bg-cyan-100 text-cyan-700',
  refactoring: 'bg-emerald-100 text-emerald-700',
  deployment: 'bg-indigo-100 text-indigo-700',
  architecture: 'bg-violet-100 text-violet-700',
};

export const VERDICTS = { confirmed: 'AI confirms', disputed: 'AI disputes this', unsure: 'AI is unsure' };
const VERDICT_COLORS = {
  confirmed: 'bg-slate-100 text-slate-700 border-slate-200',
  disputed: 'bg-amber-100 text-amber-800 border-amber-200',
  unsure: 'bg-slate-100 text-slate-600 border-slate-200',
};
export const placeOf = ({ file, line }) => `${file}${line ? `:${line}` : ''}`;

function ComplianceBadge({ complianceRef }) {
  if (!complianceRef) return null;
  const upper = complianceRef.toUpperCase();
  let cls, label;
  if (upper.includes('HIPAA')) {
    cls = 'bg-teal-100 text-teal-700 border-teal-200';
    label = 'HIPAA ' + complianceRef.split('—')[0].replace(/.*§/, '§').trim();
  } else if (upper.includes('PCI')) {
    cls = 'bg-blue-100 text-blue-700 border-blue-200';
    label = complianceRef.split('—')[0].trim();
  } else if (upper.includes('GDPR')) {
    cls = 'bg-purple-100 text-purple-700 border-purple-200';
    label = complianceRef.split('—')[0].trim();
  } else if (/^(LLM|ASI)\d/.test(upper)) {
    cls = 'bg-cyan-100 text-cyan-700 border-cyan-200';
    label = complianceRef.split('—')[0].trim();
  } else if (upper.includes('SOC')) {
    cls = 'bg-indigo-100 text-indigo-700 border-indigo-200';
    label = complianceRef.split('—')[0].trim();
  } else {
    cls = 'bg-slate-100 text-slate-600 border-slate-200';
    label = complianceRef.split('—')[0].trim();
  }
  return <span className={`badge font-mono text-xs ${cls}`}>{label}</span>;
}

function DesignDetails({ issue: { design, other_places: places = [] } }) {
  return (
    <div className="mt-3 space-y-3 text-sm text-slate-700">
      {design.intended && (
        <p>
          <strong>Probably intended.</strong> <span className="font-mono text-xs break-all">{design.intended_in}</span> says: “{design.intended}”
        </p>
      )}
      {design.why && <p><strong>Why it matters:</strong> {design.why}</p>}
      {(design.present || design.proposed) && (
        <dl className="grid grid-cols-[auto,1fr] gap-x-3 gap-y-1">
          {design.present && <><dt className="font-bold">Now</dt><dd className="break-words">{design.present}</dd></>}
          {design.proposed && <><dt className="font-bold">Proposed</dt><dd className="break-words">{design.proposed}</dd></>}
        </dl>
      )}
      {design.steps.length > 0 && (
        <div>
          <strong>Steps{design.effort && ` (${design.effort} effort)`}</strong>
          <ol className="list-decimal pl-5 mt-1 space-y-1">{design.steps.map((step) => <li key={step}>{step}</li>)}</ol>
        </div>
      )}
      {places.length > 0 && (
        <p className="break-words"><strong>Also look at:</strong> <span className="font-mono text-xs">{places.map(placeOf).join(', ')}</span></p>
      )}
    </div>
  );
}

export default function IssueList({ issues, title, marks, notChecked = false }) {
  const [search, setSearch] = useState('');
  const [severityFilter, setSeverityFilter] = useState(['critical', 'high', 'medium', 'low']);
  const [area, setArea] = useState('app');
  const [shown, setShown] = useState(PAGE);
  const [expandedIssue, setExpandedIssue] = useState(null);

  const inArea = useMemo(() => issues.filter(i => (i.area || 'app') === area), [issues, area]);
  const filtered = useMemo(() => {
    let result = inArea.filter(i => severityFilter.includes(i.severity));
    if (search) {
      const q = search.toLowerCase();
      result = result.filter(i => 
        i.description?.toLowerCase().includes(q) ||
        i.file?.toLowerCase().includes(q) ||
        i.category?.toLowerCase().includes(q)
      );
    }
    return result.sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity]);
  }, [inArea, severityFilter, search]);

  if (!issues.length) {
    return (
      <div className="card text-center py-12">
        <FileWarning size={48} className="text-slate-300 mx-auto mb-4" />
        <h3 className="text-lg font-medium text-slate-900">{notChecked ? `${title}: Not Checked` : `No ${title} Found`}</h3>
        <p className="text-slate-500 mt-1">
          {notChecked
            ? 'Nothing in this scan looked for these. An AI review does.'
            : 'No issues in this category among the files that were checked.'}
        </p>
      </div>
    );
  }

  return (
    <div className="space-y-4">
      {/* Filters */}
      <div className="card py-4">
        <div className="flex flex-col sm:flex-row gap-4">
          <div className="relative flex-1">
            <Search size={16} className="absolute left-3 top-1/2 -translate-y-1/2 text-slate-400" />
            <input
              type="text"
              placeholder={`Search ${title.toLowerCase()}...`}
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              className="input-field pl-9"
            />
          </div>
          <div className="flex items-center gap-2">
            <Filter size={16} className="text-slate-500" />
            {Object.keys(SEVERITY_ORDER).map(sev => (
              <button
                key={sev}
                onClick={() => {
                  setSeverityFilter(prev => 
                    prev.includes(sev) ? prev.filter(s => s !== sev) : [...prev, sev]
                  );
                }}
                className={`px-2.5 py-1 rounded-md text-xs font-medium capitalize transition-colors ${
                  severityFilter.includes(sev)
                    ? SEVERITY_COLORS[sev]
                    : 'bg-slate-100 text-slate-400 border border-slate-200'
                }`}
              >
                {sev}
              </button>
            ))}
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-2 mt-3">
          {Object.entries(AREAS).map(([id, label]) => (
            <button
              key={id}
              type="button"
              aria-pressed={area === id}
              onClick={() => { setArea(id); setShown(PAGE); setExpandedIssue(null); }}
              className={`px-2.5 py-1 rounded-md text-xs font-medium border ${
                area === id ? 'bg-blue-50 text-blue-700 border-blue-200' : 'bg-white text-slate-600 border-slate-200'
              }`}
            >
              {label} ({issues.filter(i => (i.area || 'app') === id).length.toLocaleString()})
            </button>
          ))}
          <span className="text-xs text-slate-500">
            {filtered.length.toLocaleString()} match the filters.
            {area !== 'app' && ' These do not count toward the risk score, compliance or the fix plan.'}
          </span>
        </div>
      </div>

      {/* Issues */}
      <div className="space-y-3">
        {filtered.slice(0, shown).map((issue, idx) => (
          <div 
            key={idx} 
            className="card card-hover cursor-pointer"
            onClick={() => setExpandedIssue(expandedIssue === idx ? null : idx)}
          >
            <div className="flex items-start justify-between gap-4">
              <div className="flex-1 min-w-0">
                <div className="flex items-center gap-2 mb-2 flex-wrap">
                  <span className={`badge ${SEVERITY_COLORS[issue.severity]} capitalize`}>
                    {issue.severity}
                  </span>
                  <span className={`badge ${CATEGORY_COLORS[issue.category]} capitalize`}>
                    {issue.category}
                  </span>
                  {(issue.compliance_ref || issue.hipaa_reference) && (
                    <ComplianceBadge complianceRef={issue.compliance_ref || issue.hipaa_reference} />
                  )}
                  {issue.second_look && (
                    <span className={`badge ${VERDICT_COLORS[issue.second_look.verdict]}`}>{VERDICTS[issue.second_look.verdict]}</span>
                  )}
                  {issue.design?.intended && (
                    <span className="badge bg-slate-100 text-slate-700 border-slate-200">Probably intended</span>
                  )}
                  <span className="text-xs text-slate-500 font-mono break-all">
                    {[issue, ...(issue.design ? [] : issue.other_places || [])].map(placeOf).join(' and ')}
                  </span>
                </div>
                {issue.design && <p className="font-medium text-slate-900 mb-1 break-words">{issue.design.title}</p>}
                <p className="text-sm text-slate-900 leading-relaxed break-words">
                  {issue.description}
                </p>
              </div>
              <div className="shrink-0 text-slate-400">
                {expandedIssue === idx ? <ChevronUp size={18} /> : <ChevronDown size={18} />}
              </div>
            </div>

            {expandedIssue === idx && (
              <div className="mt-4 pt-4 border-t border-slate-100">
                <div className="bg-slate-50 rounded-lg p-4">
                  <h4 className="text-sm font-medium text-slate-900 mb-1">Recommendation</h4>
                  <p className="text-sm text-slate-700">{issue.recommendation}</p>
                </div>
                {issue.design && <DesignDetails issue={issue} />}
                {issue.second_look && (
                  <div className="mt-3 text-sm text-slate-700">
                    <h4 className="text-xs font-medium text-slate-500 mb-1 uppercase tracking-wider">
                      Second look: {VERDICTS[issue.second_look.verdict]}
                    </h4>
                    <p>
                      {issue.second_look.reason}
                      {issue.second_look.proof && <> See <span className="font-mono text-xs">{placeOf(issue.second_look.proof)}</span>.</>}
                    </p>
                    <p className="text-xs text-slate-500 mt-1">The finding still counts. Only a person can mark it as a false positive.</p>
                  </div>
                )}
                {issue.compliance_refs?.length > 0 && (
                  <div className="mt-3">
                    <h4 className="text-xs font-medium text-slate-500 mb-1.5 uppercase tracking-wider">Compliance</h4>
                    <div className="flex flex-wrap gap-1.5">
                      {issue.compliance_refs.map((ref) => <ComplianceBadge key={ref} complianceRef={ref} />)}
                    </div>
                  </div>
                )}
                {issue.rule_id && (
                  <p className="mt-3 text-xs text-slate-500 break-words">
                    Found by {[issue.rule_id, ...(issue.also_found_by || [])].join(', ')}
                    {issue.cwe && ` · ${issue.cwe}`}
                  </p>
                )}
                {issue.code_snippet && (
                  <div className="mt-3">
                    <h4 className="text-xs font-medium text-slate-500 mb-1.5 uppercase tracking-wider">Code Snippet</h4>
                    <pre className="bg-slate-900 text-slate-100 p-3 rounded-lg text-xs overflow-x-auto">
                      <code>{issue.code_snippet}</code>
                    </pre>
                  </div>
                )}
                {marks && <MarkButton issue={issue} marks={marks} />}
              </div>
            )}
          </div>
        ))}
        {filtered.length > shown && (
          <button type="button" onClick={() => setShown(shown + PAGE)} className="btn-secondary w-full justify-center text-sm">
            Show more ({(filtered.length - shown).toLocaleString()} left)
          </button>
        )}
      </div>
    </div>
  );
}
