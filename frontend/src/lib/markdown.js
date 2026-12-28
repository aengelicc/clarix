import { SCANNER_STATUS } from '../components/CoverageNotice';
import { aiReviewSummary } from '../components/AIReview';
import { VERDICTS } from '../components/IssueList';

// A report has to stay small enough for a person or an AI to read. The JSON export has everything.
const MAX_FILES = 50;
const MAX_PLACES = 25;
const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];

export function allIssues(report) {
  return [...(report.file_analyses || []).flatMap((fa) => fa.issues || []), ...(report.project_level_issues || [])];
}

function fileList(title, files) {
  if (!files?.length) return '';
  const byReason = new Map();
  files.forEach((f) => byReason.set(f.reason, [...(byReason.get(f.reason) || []), f.path]));
  let left = MAX_FILES;
  let md = `**${title}**\n\n`;
  byReason.forEach((paths, reason) => {
    const shown = paths.slice(0, left);
    left -= shown.length;
    md += `- ${paths.length.toLocaleString()} file${paths.length === 1 ? '' : 's'}: ${reason}\n`;
    md += shown.map((path) => `  - \`${path}\`\n`).join('');
    if (shown.length < paths.length) md += `  - ${(paths.length - shown.length).toLocaleString()} more in the JSON export\n`;
  });
  return `${md}\n`;
}

function coverageMarkdown(coverage) {
  if (!coverage) return '';
  let md = `## Coverage\n\n`;
  md += `${coverage.files_scanned} of ${coverage.files_found} source files were scanned with ${coverage.rules_enabled} of ${coverage.rules_total} rules.\n\n`;
  if (coverage.scanners?.length) {
    md += `| Scanner | Result | Findings before merging duplicates |\n|---|---|---|\n`;
    md += `${coverage.scanners.map((s) => `| ${s.name} | ${SCANNER_STATUS[s.status]} | ${s.findings} |`).join('\n')}\n\n`;
  }
  const review = aiReviewSummary(coverage);
  if (review) md += `The AI reviewed ${coverage.ai.files_reviewed.toLocaleString()} files. ${review}\n\n`;
  if (coverage.notes.length) md += `**Not checked**\n\n${coverage.notes.map((n) => `- ${n}`).join('\n')}\n\n`;
  md += fileList('Files not scanned', coverage.files_not_scanned);
  md += fileList('Files partly scanned', coverage.files_partly_scanned);
  md += fileList('Files that a scanner could not parse', coverage.files_unread);
  md += fileList('AI review failed', coverage.ai.files_failed);
  md += fileList('No AI review', coverage.ai.files_not_reviewed);
  const excluded = [
    coverage.excluded_directories.length && `folders: ${coverage.excluded_directories.join(', ')}`,
    coverage.hidden_files && `${coverage.hidden_files} hidden files`,
    coverage.gitignored_files && `${coverage.gitignored_files} files in .gitignore`,
    coverage.unsupported_files && `${coverage.unsupported_files} files of unsupported types`,
  ].filter(Boolean);
  if (excluded.length) md += `Left out by default: ${excluded.join('; ')}.\n\n`;
  return md;
}

const ROUTE_STATUS = { guarded: 'has a check', open: 'no check found', unknown: 'unknown' };

function routesMarkdown(routes) {
  if (!routes?.length) return '';
  const count = (status) => routes.filter((r) => r.status === status).length;
  const bare = routes.filter((r) => r.status !== 'guarded' && !r.public);
  let md = `\n## Web routes\n\n${routes.length} routes: ${count('guarded')} with an access check, ${count('open')} without one, ${count('unknown')} unknown.\n\n`;
  if (bare.length) {
    md += `| Route | Place | Access check |\n|---|---|---|\n`;
    md += `${bare.slice(0, MAX_FILES).map((r) => `| ${r.method} \`${r.path}\` | \`${r.file}:${r.line}\` | ${ROUTE_STATUS[r.status]} |`).join('\n')}\n`;
    if (bare.length > MAX_FILES) md += `\n${bare.length - MAX_FILES} more in the JSON export.\n`;
  }
  return md;
}

function designMarkdown(design) {
  let md = `- **Problem:** ${design.title}\n`;
  if (design.why) md += `- **Why it matters:** ${design.why}\n`;
  if (design.present) md += `- **Now:** ${design.present}\n`;
  if (design.proposed) md += `- **Proposed:** ${design.proposed}\n`;
  if (design.intended) md += `- **Probably intended:** \`${design.intended_in}\` says: ${design.intended}\n`;
  if (design.steps.length) md += `- **Steps:** ${design.steps.map((step, i) => `(${i + 1}) ${step}`).join(' ')}\n`;
  return md;
}

const place = (issue) => `\`${issue.file}${issue.line ? `:${issue.line}` : ''}\``;

// One entry for each problem, with the places where it occurs.
function issuesMarkdown(issues) {
  const groups = new Map();
  issues.forEach((issue) => {
    const key = [issue.severity, issue.category, issue.rule_id || issue.description, issue.rule_id ? issue.recommendation : '', issue.design?.title].join('\n');
    groups.set(key, [...(groups.get(key) || []), issue]);
  });
  const sorted = [...groups.values()].sort((a, b) => (
    SEVERITIES.indexOf(a[0].severity) - SEVERITIES.indexOf(b[0].severity) || b.length - a.length
  ));
  return sorted.map((group) => {
    const [first] = group;
    const refs = [...new Set(group.flatMap((i) => i.compliance_refs || []))];
    let md = `### [${first.severity.toUpperCase()}] ${group.length === 1 ? place(first) : `${first.rule_id || first.category} in ${group.length} places`}\n\n`;
    md += `- **Category:** ${first.category}\n- **Description:** ${first.description}\n`;
    if (first.design) md += designMarkdown(first.design);
    if (first.other_places?.length) md += `- **Also:** ${first.other_places.map(place).join(', ')}\n`;
    if (group.length === 1 && first.second_look) {
      const { verdict, reason, proof } = first.second_look;
      md += `- **${VERDICTS[verdict]}:** ${reason}${proof ? ` See ${place(proof)}.` : ''}\n`;
    }
    if (first.rule_id) md += `- **Found by:** ${[first.rule_id, ...(first.also_found_by || [])].join(', ')}\n`;
    if (first.cwe) md += `- **Weakness:** ${first.cwe}\n`;
    if (refs.length) md += `- **Compliance:** ${refs.join('; ')}\n`;
    md += `- **Recommendation:** ${first.recommendation}\n`;
    if (group.length > 1) {
      md += `- **Where:** ${group.slice(0, MAX_PLACES).map(place).join(', ')}`;
      md += `${group.length > MAX_PLACES ? `, and ${group.length - MAX_PLACES} more in the JSON export` : ''}\n`;
    }
    return md;
  }).join('\n');
}

function elsewhereMarkdown(issues) {
  if (!issues.length) return '';
  let md = `\n## Tests and documentation\n\n`;
  md += `These ${issues.length.toLocaleString()} findings do not count toward the risk score, the compliance results or the fix plan. `;
  md += `Check possible secrets anyway, because a real one is exposed wherever it is.\n\n`;
  const count = (area, severity) => issues.filter((i) => i.area === area && i.severity === severity).length;
  md += `| | ${SEVERITIES.join(' | ')} |\n|---|${SEVERITIES.map(() => '---').join('|')}|\n`;
  md += `| Tests | ${SEVERITIES.map((s) => count('tests', s)).join(' | ')} |\n`;
  md += `| Documentation | ${SEVERITIES.map((s) => count('docs', s)).join(' | ')} |\n`;
  const secrets = issues.filter((i) => i.weakness === 'secret');
  if (secrets.length) {
    md += `\n**Possible secrets**\n\n${secrets.slice(0, MAX_FILES).map((i) => `- ${place(i)}: ${i.description}`).join('\n')}\n`;
    if (secrets.length > MAX_FILES) md += `- ${secrets.length - MAX_FILES} more in the JSON export\n`;
  }
  return md;
}

export function generateMarkdown(report) {
  let md = `# Clarix Assessment Report\n\n`;
  md += `**Repository:** \`${report.repo_name}\`  \n`;
  md += `**Risk Score:** ${report.overall_risk_score}/100  \n`;
  md += `**Generated:** ${report.generated_at}\n\n`;
  md += `## Executive Summary\n\n${report.overall_assessment}\n\n`;
  md += coverageMarkdown(report.coverage);
  md += `## Language Breakdown\n\n| Language | Files | Lines |\n|----------|-------|-------|\n`;
  report.languages?.forEach((l) => {
    md += `| ${l.language} | ${l.file_count} | ${l.line_count} |\n`;
  });
  const review = report.design_review;
  if (review?.verdict) md += `\n## Verdict on the design\n\n${review.verdict}\n`;
  if (review?.incomplete) md += `\n**The code map is incomplete.** ${review.missed} imports of the project's own code could not be followed, so design problems can be missing.\n`;
  if (report.code_map) {
    const map = report.code_map;
    md += `\n## Architecture\n\n${map.files} files with ${map.links} imports between them and ${map.circles} import circle${map.circles === 1 ? '' : 's'}.\n\n`;
    md += `| Folder | Files | Lines | Uses |\n|---|---|---|---|\n`;
    map.folders.forEach((f) => {
      md += `| ${f.name} | ${f.files} | ${f.lines} | ${Object.keys(f.uses).join(', ')} |\n`;
    });
  }
  md += routesMarkdown(report.routes);
  const issues = allIssues(report);
  const inApp = issues.filter((i) => (i.area || 'app') === 'app');
  md += `\n## Issues in the application\n\n${inApp.length ? issuesMarkdown(inApp) : 'None found.\n'}`;
  md += elsewhereMarkdown(issues.filter((i) => i.area && i.area !== 'app'));
  return md;
}
