import { useState, useCallback, useEffect, useRef } from 'react';
import { requestJson as request } from '../lib/api';

const POLL_MS = 1000;

export const isActive = (scan) => scan.status === 'queued' || scan.status === 'running';

// Scans run on the server. This hook starts them, follows them and opens their reports.
export function useScans() {
  const [scans, setScans] = useState([]);
  const [watchedId, setWatchedId] = useState(null); // opens by itself when done
  const [starting, setStarting] = useState(false);
  const [report, setReport] = useState(null);
  const [error, setError] = useState(null);
  const latestRefresh = useRef(0);

  const refresh = useCallback(async () => {
    const id = ++latestRefresh.current;
    const list = await request('/scans');
    if (id === latestRefresh.current) setScans(list); // ignore replies that arrive late
  }, []);

  const run = useCallback(async (action) => {
    setError(null);
    try {
      await action();
    } catch (e) {
      setError(e.message);
    }
  }, []);

  // A server that needs an access token refuses this until the token is entered.
  useEffect(() => { refresh().catch(() => {}); }, [refresh]);

  const anyActive = scans.some(isActive);
  useEffect(() => {
    if (!anyActive) return undefined;
    const timer = setInterval(() => refresh().catch(() => {}), POLL_MS);
    return () => clearInterval(timer);
  }, [anyActive, refresh]);

  const open = useCallback((id) => run(async () => {
    setWatchedId(null);
    setReport({ scanId: id, data: await request(`/scans/${id}/report`) });
  }), [run]);

  const watched = scans.find((s) => s.id === watchedId);
  useEffect(() => {
    if (!watched || isActive(watched)) return;
    if (watched.status === 'completed') open(watched.id);
    else setWatchedId(null);
  }, [watched, open]);

  const start = useCallback((source, sourceType, config = {}) => run(async () => {
    setStarting(true);
    try {
      const scan = await request('/scans', {
        method: 'POST',
        body: JSON.stringify({ source, source_type: sourceType, ...config }),
      });
      setWatchedId(scan.id);
      await refresh();
    } finally {
      setStarting(false);
    }
  }), [run, refresh]);

  // The server refuses a scan with AI unless the options say that the cost is confirmed.
  const resume = useCallback((id, options) => run(async () => {
    await request(`/scans/${id}/resume`, { method: 'POST', body: JSON.stringify(options) });
    await refresh();
    setWatchedId(id);
  }), [run, refresh]);

  // Scans the same code again. The new report opens by itself, and the old one is kept.
  const rescan = useCallback((id, options) => run(async () => {
    const scan = await request(`/scans/${id}/rescan`, { method: 'POST', body: JSON.stringify(options) });
    await refresh();
    setWatchedId(scan.id);
    setReport(null);
  }), [run, refresh]);

  // Has the AI read the files it has not read yet, in the same scan. Its new report opens by itself.
  const continueAI = useCallback((id, options) => run(async () => {
    await request(`/scans/${id}/ai-review`, { method: 'POST', body: JSON.stringify(options) });
    await refresh();
    setWatchedId(id);
    setReport(null);
  }), [run, refresh]);

  const cancel = useCallback((id) => run(async () => {
    await request(`/scans/${id}/cancel`, { method: 'POST' });
    await refresh();
  }), [run, refresh]);

  const remove = useCallback((id) => run(async () => {
    await request(`/scans/${id}`, { method: 'DELETE' });
    await refresh();
  }), [run, refresh]);

  const closeReport = useCallback(() => setReport(null), []);

  return { scans, starting, report, error, refresh, start, resume, rescan, continueAI, cancel, remove, open, closeReport };
}
