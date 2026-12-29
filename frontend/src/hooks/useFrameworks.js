import { useEffect, useState } from 'react';
import { requestJson } from '../lib/api';

// The compliance frameworks that a scan can focus on.
export function useFrameworks(enabled) {
  const [frameworks, setFrameworks] = useState([]);
  const [error, setError] = useState(null);

  useEffect(() => {
    if (!enabled) return undefined;
    let current = true;
    requestJson('/frameworks')
      .then((list) => { if (current) { setFrameworks(list); setError(null); } })
      .catch((e) => { if (current) setError(e.message); });
    return () => { current = false; };
  }, [enabled]);

  return { frameworks, error };
}
