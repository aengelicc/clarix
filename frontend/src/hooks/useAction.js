import { useState } from 'react';

// Runs a request, and says whether it is still running or what went wrong.
export function useAction() {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const run = async (action) => {
    setBusy(true);
    setError(null);
    try {
      await action();
    } catch (e) {
      setError(e.message);
    }
    setBusy(false);
  };
  return { busy, error, run };
}
