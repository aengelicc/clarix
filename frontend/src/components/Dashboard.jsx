import { useState, Component } from 'react';
import { ArrowLeft, Download, FileText, Code2, Shield, Bug, Zap, Hammer, HeartPulse, AlertOctagon, Settings2, ListChecks, GitCompare, History as HistoryIcon, Network, RefreshCw } from 'lucide-react';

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
import AIReview from './AIReview';
import CoverageNotice, { ScannerList } from './CoverageNotice';
import { apiFetch, errorMessage, requestJson } from '../lib/api';
import { downloadBlob } from '../lib/download';
import { checklistsOf } from '../lib/frameworks';
import { allIssues, generateMarkdown } from '../lib/markdown';
import { useMarks } from '../hooks/useMarks';
import Architecture from './Architecture';
import Changes from './Changes';
import { MarkList } from './FalsePositives';
import FixPlan from './FixPlan';
import History from './History';
import LoadTests from './LoadTests';
import ReportDownload from './ReportDownload';
import CostConfirm from './CostConfirm';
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
  { id: 'history', label: 'History', icon: HistoryIcon },
  { id: 'security', label: 'Security', icon: Shield },
  { id: 'bugs', label: 'Bugs', icon: Bug },
  { id: 'performance', label: 'Performance', icon: Zap },
  { id: 'architecture', label: 'Architecture', icon: Network },
  { id: 'refactoring', label: 'Refactoring', icon: Hammer },
  { id: 'compliance', label: 'Compliance', icon: HeartPulse },
  { id: 'files', label: 'Files', icon: Code2 },
  { id: 'rules', label: 'Rules', icon: Settings2 },
];

export default function Dashboard({ report, scanId, scans, config, error, onContinueAI, onRescan, onChanged, onProjectGone, onReset }) {
  const [activeTab, setActiveTab] = useState('overview');
  const [rescanEstimate, setRescanEstimate] = useState(null); // shown while waiting for a yes
  const [rescanError, setRescanError] = useState(null);
  const [checkingRescan, setCheckingRescan] = useState(false);
  const [choosingReport, setChoosingReport] = useState(false);
  const marks = useMarks(scanId);
  const projectId = scans.find((s) => s.id === scanId)?.project_id;
  const aiReviewed = report.coverage?.ai.files_reviewed > 0;
  const speedChecked = aiReviewed || report.coverage?.scanners?.some(
    (s) => ['ruff', 'oxlint', 'codemap'].includes(s.id) && ['completed', 'partial'].includes(s.status),
  );
  // The framework picked for the scan is the first one shown. With several, plans and audits start with all of them.
  const chosen = report.metadata?.frameworks || [];
  const checklists = checklistsOf(report);
  const framework = chosen.length === 1 ? chosen[0] : '';

  const inApp = allIssues(report).filter((i) => (i.area || 'app') === 'app');
  const security = inApp.filter((i) => i.category === 'security');
  const elsewhere = allIssues(report).length - inApp.length;
  const elsewhereNote = elsewhere ? `${elsewhere.toLocaleString()} more in tests and docs` : '';

  const filename = `clarix_${report.repo_name.replace(/[^\w.-]+/g, '_')}`;

  // A scan without AI is free and starts right away. One with AI shows its cost and asks first.
  const rescan = async () => {
    setCheckingRescan(true);
    setRescanError(null);
    try {
      const found = await requestJson(`/scans/${scanId}/rescan`);
      if (found.uses_ai) setRescanEstimate(found);
      else await onRescan({});
    } catch (e) {
      setRescanError(`Nothing was started, because the cost could not be checked: ${e.message}`);
    } finally {
      setCheckingRescan(false);
    }
  };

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
            <button onClick={rescan} disabled={checkingRescan} className="btn-primary text-sm" title="Scan the same code again and compare">
              <RefreshCw size={16} />
              Rescan
            </button>
          )}
          {scanId && (
            <button onClick={() => setChoosingReport(!choosingReport)} aria-expanded={choosingReport} className="btn-secondary text-sm" title="PDF or Word, with a summary for management first">
              <FileText size={16} />
              Report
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

      {choosingReport && (
        <ReportDownload scanId={scanId} filename={filename} checklists={checklists} framework={framework} onClose={() => setChoosingReport(false)} />
      )}
      {rescanError && <p role="alert" className="card border-red-200 bg-red-50 text-sm text-red-700">{rescanError}</p>}
      {rescanEstimate && onRescan && (
        <CostConfirm estimate={rescanEstimate} onStart={onRescan} onClose={() => setRescanEstimate(null)} />
      )}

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
          label="Issues in the Application" 
          value={inApp.length} 
          sub={elsewhereNote}
        />
        <MetricCard 
          label="Security Findings" 
          value={security.length}
          sub={elsewhere ? 'In the application' : ''}
          highlight={security.length > 0}
        />
      </div>

      <CoverageNotice coverage={report.coverage} />
      <AIReview scanId={scanId} coverage={report.coverage} config={config} onContinue={onContinueAI} />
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
          {activeTab === 'plan' && <FixPlan scanId={scanId} config={config} checklists={checklists} framework={framework} />}
          {activeTab === 'changes' && (
            <div className="space-y-4">
              <Changes scanId={scanId} scans={scans} checklists={checklists} framework={framework} />
              <MarkList marks={marks} />
            </div>
          )}
          {activeTab === 'history' && projectId && <History projectId={projectId} onChanged={onChanged} onGone={onProjectGone} />}
          {activeTab === 'security' && <IssueList issues={getIssuesByCategory(report, 'security')} title="Security Findings" marks={marks} />}
          {activeTab === 'bugs' && <IssueList issues={getIssuesByCategory(report, 'bug')} title="Bugs" marks={marks} notChecked={!aiReviewed} />}
          {activeTab === 'performance' && (
            <div className="space-y-4">
              <LoadTests scanId={scanId} />
              <IssueList issues={getIssuesByCategory(report, 'performance')} title="Performance Issues" marks={marks} notChecked={!speedChecked} />
            </div>
          )}
          {activeTab === 'architecture' && (
            <Architecture report={report} issues={getIssuesByCategory(report, 'architecture')} marks={marks} />
          )}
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
  return allIssues(report).filter((issue) => issue.category === category);
}
