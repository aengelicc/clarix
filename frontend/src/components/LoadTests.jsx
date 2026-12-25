import { useCallback, useEffect, useState } from 'react';
import { Gauge, Loader2, Trash2 } from 'lucide-react';
import { requestJson } from '../lib/api';

const POLL_MS = 1000;
const STATUS = { failed: 'Failed', cancelled: 'Stopped', interrupted: 'Stopped with the server' };

const lines = (text) => text.split('\n').map((l) => l.trim()).filter(Boolean);
const ms = (value) => `${Math.round(value).toLocaleString()} ms`;

function parseHeaders(text) {
  return Object.fromEntries(lines(text).map((line) => {
    const at = line.indexOf(':');
    if (at < 1) throw new Error('Write each header as Name: value.');
    return [line.slice(0, at).trim(), line.slice(at + 1).trim()];
  }));
}

function parseUsers(text) {
  const users = text.split(/[\s,]+/).filter(Boolean).map(Number);
  if (!users.length || users.some((n) => !Number.isInteger(n) || n < 1)) {
    throw new Error('Write the numbers of users as whole numbers, such as 1, 5, 10.');
  }
  return users;
}

function Field({ label, children, className = '' }) {
  return <label className={`block text-xs font-medium text-slate-700 ${className}`}>{label}{children}</label>;
}

function Verdict({ result }) {
  const limits = `95% of replies within ${ms(result.max_p95_ms)}, and at most ${result.max_error_percent}% errors`;
  if (result.passed) return <p className="text-sm text-green-700">Every step stayed within the limits ({limits}).</p>;
  const users = result.users_within_limits;
  return (
    <p className="text-sm text-red-700">
      {users ? `Within the limits up to ${users} user${users === 1 ? '' : 's'}` : 'Not within the limits at any number of users'} ({limits}).
    </p>
  );
}

function Result({ result }) {
  return (
    <div className="space-y-3">
      <Verdict result={result} />
      <div className="overflow-x-auto">
        <table className="w-full text-sm">
          <thead>
            <tr className="text-right text-xs text-slate-500 border-b border-slate-200">
              {['Users', 'Requests per second', 'Typical reply', '95% within', 'Slowest', 'Errors', 'Within limits'].map((h) => (
                <th key={h} className="py-2 px-2 font-medium">{h}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {result.steps.map((s) => (
              <tr key={s.users} className="text-right border-b border-slate-100">
                <td className="py-2 px-2">{s.users}</td>
                <td className="py-2 px-2">{s.per_second.toLocaleString()}</td>
                <td className="py-2 px-2">{ms(s.p50_ms)}</td>
                <td className="py-2 px-2">{ms(s.p95_ms)}</td>
                <td className="py-2 px-2">{ms(s.max_ms)}</td>
                <td className="py-2 px-2">{s.error_percent}%</td>
                <td className={`py-2 px-2 font-medium ${s.within_limits ? 'text-green-700' : 'text-red-700'}`}>{s.within_limits ? 'Yes' : 'No'}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {result.urls.length > 1 && result.steps.length > 0 && (
        <div>
          <h4 className="text-xs font-medium text-slate-500 uppercase tracking-wider">Pages with the most users</h4>
          <ul className="mt-1 text-xs text-slate-700 space-y-1">
            {[...result.steps.at(-1).pages].sort((a, b) => b.p95_ms - a.p95_ms).map((p) => (
              <li key={p.url} className="break-all">
                <span className="font-mono">{p.url}</span>: 95% within {ms(p.p95_ms)}, {p.error_percent}% errors
              </li>
            ))}
          </ul>
        </div>
      )}
      {result.notes.length > 0 && (
        <ul className="list-disc pl-5 text-xs text-slate-600">{result.notes.map((n) => <li key={n}>{n}</li>)}</ul>
      )}
    </div>
  );
}

export default function LoadTests({ scanId }) {
  const [tests, setTests] = useState([]);
  const [form, setForm] = useState({ urls: '', users: '1, 5, 10, 25, 50', seconds: 10, max_p95_ms: 500, max_error_percent: 1, headers: '' });
  const [starting, setStarting] = useState(false);
  const [error, setError] = useState(null);

  const load = useCallback(() => requestJson(`/scans/${scanId}/load-tests`).then(setTests), [scanId]);
  useEffect(() => { load().catch((e) => setError(e.message)); }, [load]);

  const running = tests.find((t) => t.status === 'running');
  const isRunning = Boolean(running);
  useEffect(() => {
    if (!isRunning) return undefined;
    const timer = setInterval(() => load().catch(() => {}), POLL_MS);
    return () => clearInterval(timer);
  }, [isRunning, load]);

  const attempt = async (action) => {
    setError(null);
    try {
      await action();
      await load();
    } catch (e) {
      setError(e.message);
    }
  };

  const start = async (event) => {
    event.preventDefault();
    setStarting(true);
    await attempt(() => requestJson(`/scans/${scanId}/load-tests`, {
      method: 'POST',
      body: JSON.stringify({
        urls: lines(form.urls),
        users: parseUsers(form.users),
        seconds: Number(form.seconds),
        max_p95_ms: Number(form.max_p95_ms),
        max_error_percent: Number(form.max_error_percent),
        headers: parseHeaders(form.headers),
      }),
    }));
    setStarting(false);
  };

  const set = (key) => (event) => setForm({ ...form, [key]: event.target.value });
  const input = 'input-field mt-1 text-sm';

  return (
    <div className="card space-y-4">
      <div>
        <h3 className="font-semibold text-slate-900 flex items-center gap-2"><Gauge size={18} /> Load test</h3>
        <p className="mt-1 text-sm text-slate-600">
          Start your app, then see how fast it replies as more people use it. Only test systems you own, and use a test
          copy if you can, because the test can slow a server down or stop it. It only reads pages (GET).
        </p>
      </div>

      <form onSubmit={start} className="space-y-3">
        <Field label="Pages to test, one address per line">
          <textarea required rows={2} value={form.urls} onChange={set('urls')} placeholder="http://localhost:3000/" className={`${input} font-mono`} />
        </Field>
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
          <Field label="Users at the same time">
            <input required value={form.users} onChange={set('users')} className={input} />
          </Field>
          <Field label="Seconds for each step">
            <input required type="number" min="1" max="60" value={form.seconds} onChange={set('seconds')} className={input} />
          </Field>
          <Field label="95% of replies within (ms)">
            <input required type="number" min="1" value={form.max_p95_ms} onChange={set('max_p95_ms')} className={input} />
          </Field>
          <Field label="Most errors (%)">
            <input required type="number" min="0" max="100" step="any" value={form.max_error_percent} onChange={set('max_error_percent')} className={input} />
          </Field>
        </div>
        <details>
          <summary className="cursor-pointer text-xs font-medium text-slate-700">Pages behind a login</summary>
          <Field label="Headers to send, one per line. They are never saved." className="mt-2">
            <textarea rows={2} value={form.headers} onChange={set('headers')} placeholder="Cookie: session=..." autoComplete="off" className={`${input} font-mono`} />
          </Field>
        </details>
        <div className="flex flex-wrap items-center gap-3">
          <button type="submit" disabled={starting || isRunning} className="btn-primary text-sm">
            {starting || isRunning ? <Loader2 size={16} className="animate-spin" /> : <Gauge size={16} />}
            {isRunning ? 'Testing...' : 'Start load test'}
          </button>
          {running && (
            <>
              <button type="button" onClick={() => attempt(() => requestJson(`/load-tests/${running.id}/cancel`, { method: 'POST' }))} className="btn-secondary text-sm">
                Stop
              </button>
              <span role="status" className="text-sm text-slate-600">{running.message}</span>
            </>
          )}
        </div>
        {error && <p role="alert" className="text-sm text-red-700">{error}</p>}
      </form>

      {tests.filter((t) => t.status !== 'running').map((test, i) => (
        <details key={test.id} open={i === 0} className="border-t border-slate-200 pt-3">
          <summary className="cursor-pointer text-sm font-medium text-slate-900">
            {new Date(test.created_at).toLocaleString()}
            <span className="ml-2 font-normal text-slate-600 break-all">
              {test.urls[0]}{test.urls.length > 1 && ` and ${test.urls.length - 1} more`}
            </span>
          </summary>
          <div className="mt-3 space-y-3">
            {test.result ? <Result result={test.result} /> : (
              <p className="text-sm text-slate-700">{STATUS[test.status]}{test.error && `: ${test.error}`}</p>
            )}
            <button type="button" onClick={() => attempt(() => requestJson(`/load-tests/${test.id}`, { method: 'DELETE' }))} className="btn-secondary text-xs">
              <Trash2 size={14} /> Delete this result
            </button>
          </div>
        </details>
      ))}
    </div>
  );
}
