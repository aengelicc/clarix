import { useCallback, useEffect, useState } from 'react';
import { requestJson } from '../lib/api';

// Whether there are newer frameworks, rules and scanners. The server looks once a day.
export function useUpdates() {
  const [report, setReport] = useState(null);
  const [checking, setChecking] = useState(false);
  const [error, setError] = useState(null);

  useEffect(() => {
    // Without an answer the rest of the app works the same, so there is nothing to show here.
    requestJson('/updates').then((r) => setReport((now) => now || r)).catch(() => {});
  }, []);

  const check = useCallback(async () => {
    setChecking(true);
    setError(null);
    try {
      setReport(await requestJson('/updates/check', { method: 'POST' }));
    } catch (e) {
      setError(e.message);
    } finally {
      setChecking(false);
    }
  }, []);

  const newer = report ? [report.rules, ...report.frameworks, ...report.scanners].filter((c) => c.state === 'newer') : [];
  return { report, newer, checking, error, check };
}
