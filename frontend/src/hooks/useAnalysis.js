import { useState, useCallback, useRef } from 'react';
import { apiFetch, errorMessage } from '../lib/api';

const TIMEOUT_MESSAGE =
  'Analysis timed out (15 min limit). Try Static only, or lower the number of files for AI review in Analysis Settings.';

export function useAnalysis() {
  const [report, setReport] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);
  const [progress, setProgress] = useState('');
  const abortControllerRef = useRef(null);
  const userCancelledRef = useRef(false);
  const timeoutRef = useRef(null);
  const timedOutRef = useRef(false);
  const jobIdRef = useRef(null);

  // Tell the server to stop, so that it makes no more AI calls, then hang up.
  const stop = useCallback(async () => {
    clearTimeout(timeoutRef.current);
    try {
      if (jobIdRef.current) {
        await apiFetch('/analyze/cancel', {
          method: 'POST',
          body: JSON.stringify({ job_id: jobIdRef.current }),
        });
      }
    } catch {}
    abortControllerRef.current?.abort();
  }, []);

  const cancel = useCallback(() => {
    userCancelledRef.current = true;
    return stop();
  }, [stop]);

  const analyze = useCallback(async (source, sourceType, config = {}) => {
    userCancelledRef.current = false;
    timedOutRef.current = false;
    jobIdRef.current = null;
    abortControllerRef.current = new AbortController();
    timeoutRef.current = setTimeout(() => { timedOutRef.current = true; stop(); }, 900000);
    setLoading(true);
    setError(null);
    setProgress('Initializing analysis...');

    try {
      const response = await apiFetch('/analyze/stream', {
        method: 'POST',
        body: JSON.stringify({ source, source_type: sourceType, ...config }),
        signal: abortControllerRef.current.signal,
      });

      if (!response.ok) {
        throw new Error(await errorMessage(response, `Server error ${response.status}`));
      }

      const reader = response.body.getReader();
      const decoder = new TextDecoder();
      let buffer = '';
      let completed = false;

      while (true) {
        const { value, done } = await reader.read();
        if (done) break;

        buffer += decoder.decode(value, { stream: true });
        const lines = buffer.split('\n');
        buffer = lines.pop();

        for (const line of lines) {
          if (!line.startsWith('data: ')) continue;
          const raw = line.slice(6).trim();
          if (!raw) continue;
          try {
            const event = JSON.parse(raw);
            if (event.type === 'started') {
              jobIdRef.current = event.job_id;
            } else if (event.type === 'progress') {
              const msg = event.total > 0
                ? `${event.message} (${event.current}/${event.total})`
                : event.message;
              setProgress(msg);
            } else if (event.type === 'complete') {
              if (event.report) {
                setReport(event.report);
                setProgress('Complete');
              } else {
                setError('Analysis completed but the report was empty. Please try again.');
              }
              completed = true;
            } else if (event.type === 'cancelled') {
              if (timedOutRef.current) setError(TIMEOUT_MESSAGE);
              completed = true;
            } else if (event.type === 'error') {
              setError(event.message || 'An unknown error occurred.');
              completed = true;
            }
          } catch (e) {
            console.error('SSE parse error:', e, 'raw:', raw.slice(0, 200));
            setError(`Failed to parse analysis result: ${e.message}`);
            completed = true;
          }
        }
        if (completed) break;
      }

      if (!completed) {
        setError('Analysis stream ended without a result. Check the browser console for details.');
      }
    } catch (err) {
      if (err.name === 'AbortError' && !userCancelledRef.current) {
        setError(TIMEOUT_MESSAGE);
      } else if (err.name !== 'AbortError') {
        setError(err.message || 'Unknown error');
      }
    } finally {
      clearTimeout(timeoutRef.current);
      setLoading(false);
    }
  }, [stop]);

  const clear = useCallback(() => {
    setReport(null);
    setError(null);
    setProgress('');
  }, []);

  return { report, loading, error, progress, analyze, cancel, clear };
}
