import ArchitectureMap from './ArchitectureMap';
import IssueList from './IssueList';

const RAN = ['completed', 'partial'];

const FITS = { yes: 'Yes', partly: 'Partly', no: 'No' };

function Verdict({ review, issues }) {
  const open = issues.filter((i) => (i.area || 'app') === 'app');
  const intended = open.filter((i) => i.design?.intended).length;
  const medium = open.filter((i) => !['low', 'info'].includes(i.severity)).length;
  return (
    <div className="card">
      <h3 className="font-semibold text-slate-900">Does the structure make sense?{review.fits && ` ${FITS[review.fits]}`}</h3>
      {review.verdict && <p className="text-sm text-slate-900 mt-1 whitespace-pre-line">{review.verdict}</p>}
      <p className="text-sm text-slate-700 mt-1">
        {open.length === 0 && review.judged && !review.incomplete && !review.verdict && 'The checks found nothing that breaks the pattern the rest of the code follows.'}
        {open.length > 0 && `${open.length} place${open.length === 1 ? '' : 's'} to look at${medium ? `, ${medium} of them more important` : ''}.`}
        {intended > 0 && ` ${intended} ${intended === 1 ? 'is' : 'are'} probably intended, going by a comment in the code.`}
        {review.left_out > 0 && ` ${review.left_out} less important ones were left out.`}
      </p>
      {!review.judged && (
        <p className="text-sm text-slate-700 mt-1">
          With {review.files} source files, this application is too small for advice about parts and layers.
        </p>
      )}
      {review.incomplete && (
        <p role="alert" className="text-sm text-amber-800 mt-1">
          The map is incomplete. {review.missed.toLocaleString()} imports of the project&apos;s own code could not be followed, so problems can be missing here.
        </p>
      )}
      <p className="text-xs text-slate-500 mt-2">
        Checked without AI, for Python, JavaScript and TypeScript: directions between folders, circles, files that everything goes
        through, queries in web routes, and where settings are read.{' '}
        {review.verdict
          ? 'The AI gave its opinion on these, compared related code, and judged the design from the folders and what each file does. Check its advice before you follow it.'
          : 'An AI review also judges whether the design fits the application.'}{' '}
        This does not change the risk score or any compliance result.
      </p>
    </div>
  );
}

export default function Architecture({ report, issues, marks }) {
  const review = report.design_review;
  const checked = review || report.coverage?.scanners?.some((s) => s.id === 'codemap' && RAN.includes(s.status));
  return (
    <div className="space-y-4">
      {review && <Verdict review={review} issues={issues} />}
      {(issues.length > 0 || !checked) && <IssueList issues={issues} title="Design Findings" marks={marks} notChecked={!checked} />}
      <ArchitectureMap map={report.code_map} routes={report.routes} />
    </div>
  );
}
