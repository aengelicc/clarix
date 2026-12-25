import { useState, Component } from 'react';
import { ArrowLeft, Download, FileText, Code2, Shield, Bug, Zap, Hammer, HeartPulse, AlertOctagon, Settings2, ListChecks, GitCompare, Network, RefreshCw } from 'lucide-react';

class TabErrorBoundary extends Component {
  constructor(props) {
    super(props);
    this.state = { error: null };
  }
  static getDerivedStateFromError(error) { return { error }; }
  render() {
    if (this.state.error) {
      return (
        <div className="card p-8 border-red-200 bg-red-50">
          <div className="flex items-center gap-3 mb-3 text-red-700">
            <AlertOctagon size={24} />
            <h3 className="font-semibold text-lg">Render error in this tab</h3>
          </div>
          <p className="text-red-600 text-sm mb-3">{this.state.error.message}</p>
          <pre className="text-xs bg-slate-900 text-slate-200 p-4 rounded-lg overflow-auto max-h-48 whitespace-pre-wrap">
            {this.state.error.stack}
          </pre>
        </div>
      );
    }
    return this.props.children;
  }
}
import CoverageNotice, { SCANNER_STATUS, ScannerList } from './CoverageNotice';
import { apiFetch, errorMessage } from '../lib/api';
import { downloadBlob } from '../lib/download';
import { useMarks } from '../hooks/useMarks';
import ArchitectureMap from './ArchitectureMap';
import Changes from './Changes';
import { MarkList } from './FalsePositives';
import FixPlan from './FixPlan';
import LoadTests from './LoadTests';
import RiskScore from './RiskScore';
import IssueList from './IssueList';
import FileExplorer from './FileExplorer';
import ProjectOverview from './ProjectOverview';
import ComplianceOverview from './ComplianceOverview';
import RulesManager from './RulesManager';

const TABS = [
  { id: 'overview', label: 'Overview', icon: FileText },
  { id: 'plan', label: 'Fix plan', icon: ListChecks },
  { id: 'changes', label: 'Changes and audit', icon: GitCompare },
  { id: 'security', label: 'Security', icon: Shield },
  { id: 'bugs', label: 'Bugs', icon: Bug },
  { id: 'performance', label: 'Performance', icon: Zap },
  { id: 'architecture', label: 'Architecture', icon: Network },
  { id: 'refactoring', label: 'Refactoring', icon: Hammer },
  { id: 'compliance', label: 'Compliance', icon: HeartPulse },
  { id: 'files', label: 'Files', icon: Code2 },
  { id: 'rules', label: 'Rules', icon: Settings2 },
];

export default function Dashboard({ report, scanId, scans, config, error, onRescan, onReset }) {
  const [activeTab, setActiveTab] = useState('overview');
  const marks = useMarks(scanId);
  const aiReviewed = report.coverage?.ai.files_reviewed > 0;
  const speedChecked = aiReviewed || report.coverage?.scanners?.some(
    (s) => ['ruff', 'oxlint', 'codemap'].includes(s.id) && ['completed', 'partial'].includes(s.status),
  );
  // The framework picked for the scan is the first one shown. With several, plans and audits start with all of them.
  const chosen = report.metadata?.frameworks || [];
  const framework = chosen.length === 1 ? chosen[0] : '';

  const filename = `clarix_${report.repo_name.replace(/[^\w.-]+/g, '_')}`;

  const exportMarkdown = () => {
    const md = generateMarkdown(report);
    downloadBlob(new Blob([md], { type: 'text/markdown' }), `${filename}.md`);
  };

  // The saved file itself, so that it matches the fingerprint in the audit report.
  const exportJSON = async () => {
    try {
      const resp = await apiFetch(`/scans/${scanId}/report`);
      if (!resp.ok) throw new Error(await errorMessage(resp, resp.statusText));
      downloadBlob(await resp.blob(), `${filename}.json`);
    } catch (e) {
      alert(`JSON export failed: ${e.message}`);
    }
  };

  const exportSARIF = async () => {
    try {
      const resp = await apiFetch('/report/sarif', {
        method: 'POST',
        body: JSON.stringify(report),
      });
      if (!resp.ok) {
        alert(`SARIF export failed: ${await errorMessage(resp, resp.statusText)}`);
        return;
      }
      downloadBlob(await resp.blob(), `${filename}.sarif`);
    } catch (e) {
      alert(`SARIF export failed: ${e.message}`);
    }
  };

  return (
    <div className="space-y-6">
      {/* Top Bar */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <button onClick={onReset} className="btn-secondary">
          <ArrowLeft size={18} />
          New Analysis
        </button>
        <div className="flex flex-wrap gap-2">
          {onRescan && (
            <button onClick={onRescan} className="btn-primary text-sm" title="Scan the same code again and compare">
              <RefreshCw size={16} />
              Rescan
            </button>
          )}
          <button onClick={exportMarkdown} className="btn-secondary text-sm">
            <Download size={16} />
            Markdown
          </button>
          <button onClick={exportJSON} className="btn-secondary text-sm">
            <Download size={16} />
            JSON
          </button>
          <button onClick={exportSARIF} className="btn-secondary text-sm" title="SARIF 2.1.0 — for GitHub Code Scanning and other security tools">
            <Download size={16} />
            SARIF
          </button>
        </div>
      </div>

      {error && <p role="alert" className="card border-red-200 bg-red-50 text-sm text-red-700">{error}</p>}

      {/* Metrics */}
      <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
        <RiskScore score={report.overall_risk_score} />
        <MetricCard 
          label="Files Scanned" 
          value={report.metadata?.total_files_analyzed || 0} 
          sub={report.coverage?.files_not_scanned.length ? `${report.coverage.files_not_scanned.length} not scanned` : ''}
        />
        <MetricCard 
          label="Total Issues" 
          value={report.metadata?.total_issues_found || 0} 
        />
        <MetricCard 
          label="Security Findings" 
          value={report.security_findings?.length || 0}
          highlight={report.security_findings?.length > 0}
        />
      </div>

      <CoverageNotice coverage={report.coverage} />
      <ScannerList scanners={report.coverage?.scanners} />

      {/* Tabs */}
      <div className="border-b border-slate-200">
        <div className="flex gap-6 overflow-x-auto">
          {TABS.map((tab) => {
            const Icon = tab.icon;
            return (
              <button
                key={tab.id}
                onClick={() => setActiveTab(tab.id)}
                className={`flex items-center gap-2 pb-3 text-sm whitespace-nowrap transition-colors ${
                  activeTab === tab.id ? 'tab-active' : 'tab-inactive'
                }`}
              >
                <Icon size={16} />
                {tab.label}
              </button>
            );
          })}
        </div>
      </div>

      {/* Tab Content */}
      <div className="min-h-[400px]">
        <TabErrorBoundary key={activeTab}>
          {activeTab === 'overview' && <ProjectOverview report={report} />}
          {activeTab === 'plan' && <FixPlan scanId={scanId} config={config} framework={framework} />}
          {activeTab === 'changes' && (
            <div className="space-y-4">
              <Changes scanId={scanId} scans={scans} framework={framework} />
              <MarkList marks={marks} />
            </div>
          )}
          {activeTab === 'security' && <IssueList issues={getIssuesByCategory(report, 'security')} title="Security Findings" marks={marks} />}
          {activeTab === 'bugs' && <IssueList issues={getIssuesByCategory(report, 'bug')} title="Bugs" marks={marks} notChecked={!aiReviewed} />}
          {activeTab === 'performance' && (
            <div className="space-y-4">
              <LoadTests scanId={scanId} />
              <IssueList issues={getIssuesByCategory(report, 'performance')} title="Performance Issues" marks={marks} notChecked={!speedChecked} />
            </div>
          )}
          {activeTab === 'architecture' && <ArchitectureMap map={report.code_map} />}
          {activeTab === 'refactoring' && <IssueList issues={getIssuesByCategory(report, 'refactoring')} title="Refactoring Opportunities" marks={marks} notChecked={!speedChecked} />}
          {activeTab === 'compliance' && <ComplianceOverview report={report} framework={chosen[0]} />}
          {activeTab === 'files' && <FileExplorer fileAnalyses={report.file_analyses} />}
          {activeTab === 'rules' && <RulesManager />}
        </TabErrorBoundary>
      </div>
    </div>
  );
}

function MetricCard({ label, value, sub, highlight }) {
  return (
    <div className={`card ${highlight ? 'border-red-300 bg-red-50' : ''}`}>
      <p className="text-sm text-slate-600 mb-1">{label}</p>
      <p className="text-3xl font-bold text-slate-900">{value}</p>
      {sub && <p className="text-xs text-slate-500 mt-1">{sub}</p>}
    </div>
  );
}

function getIssuesByCategory(report, category) {
  const issues = [];
  report.file_analyses?.forEach(fa => {
    fa.issues?.forEach(issue => {
      if (issue.category === category) issues.push(issue);
    });
  });
  report.project_level_issues?.forEach(issue => {
    if (issue.category === category) issues.push(issue);
  });
  return issues;
}

function coverageMarkdown(coverage) {
  if (!coverage) return '';
  let md = `## Coverage\n\n`;
  md += `${coverage.files_scanned} of ${coverage.files_found} source files were scanned with ${coverage.rules_enabled} of ${coverage.rules_total} rules.\n\n`;
  if (coverage.scanners?.length) {
    md += `| Scanner | Result | Findings before merging duplicates |\n|---|---|---|\n`;
    md += `${coverage.scanners.map((s) => `| ${s.name} | ${SCANNER_STATUS[s.status]} | ${s.findings} |`).join('\n')}\n\n`;
  }
  if (coverage.notes.length) md += `**Not checked**\n\n${coverage.notes.map((n) => `- ${n}`).join('\n')}\n\n`;
  const lists = [
    ['Files not scanned', coverage.files_not_scanned],
    ['Files partly scanned', coverage.files_partly_scanned],
    ['AI review failed', coverage.ai.files_failed],
    ['No AI review', coverage.ai.files_not_reviewed],
  ];
  lists.forEach(([title, files]) => {
    if (files.length) md += `**${title}**\n\n${files.map((f) => `- \`${f.path}\`: ${f.reason}`).join('\n')}\n\n`;
  });
  const excluded = [
    coverage.excluded_directories.length && `folders: ${coverage.excluded_directories.join(', ')}`,
    coverage.hidden_files && `${coverage.hidden_files} hidden files`,
    coverage.gitignored_files && `${coverage.gitignored_files} files in .gitignore`,
    coverage.unsupported_files && `${coverage.unsupported_files} files of unsupported types`,
  ].filter(Boolean);
  if (excluded.length) md += `Left out by default: ${excluded.join('; ')}.\n\n`;
  return md;
}

function generateMarkdown(report) {
  let md = `# Clarix Assessment Report\n\n`;
  md += `**Repository:** \`${report.repo_name}\`  \n`;
  md += `**Risk Score:** ${report.overall_risk_score}/100  \n`;
  md += `**Generated:** ${report.generated_at}\n\n`;
  md += `## Executive Summary\n\n${report.overall_assessment}\n\n`;
  md += coverageMarkdown(report.coverage);
  md += `## Language Breakdown\n\n| Language | Files | Lines |\n|----------|-------|-------|\n`;
  report.languages?.forEach(l => {
    md += `| ${l.language} | ${l.file_count} | ${l.line_count} |\n`;
  });
  if (report.code_map) {
    const map = report.code_map;
    md += `\n## Architecture\n\n${map.files} files with ${map.links} imports between them and ${map.circles} import circle${map.circles === 1 ? '' : 's'}.\n\n`;
    md += `| Folder | Files | Lines | Uses |\n|---|---|---|---|\n`;
    map.folders.forEach((f) => {
      md += `| ${f.name} | ${f.files} | ${f.lines} | ${Object.keys(f.uses).join(', ')} |\n`;
    });
  }
  md += `\n## Issues\n\n`;
  const allIssues = [];
  report.file_analyses?.forEach(fa => allIssues.push(...(fa.issues || [])));
  allIssues.push(...(report.project_level_issues || []));
  allIssues.sort((a, b) => {
    const sevOrder = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
    return sevOrder[a.severity] - sevOrder[b.severity];
  });
  allIssues.forEach(issue => {
    const line = issue.line ? `:${issue.line}` : '';
    md += `### [${issue.severity.toUpperCase()}] ${issue.file}${line}\n\n`;
    md += `- **Category:** ${issue.category}\n`;
    md += `- **Description:** ${issue.description}\n`;
    if (issue.rule_id) md += `- **Found by:** ${[issue.rule_id, ...(issue.also_found_by || [])].join(', ')}\n`;
    if (issue.cwe) md += `- **Weakness:** ${issue.cwe}\n`;
    if (issue.compliance_refs?.length) md += `- **Compliance:** ${issue.compliance_refs.join('; ')}\n`;
    md += `- **Recommendation:** ${issue.recommendation}\n\n`;
  });
  return md;
}
