import { useCallback, useEffect, useMemo, useState } from 'react';
import { requestJson } from '../lib/api';

// False positives in the code of one scan. `list` holds what the next scan will leave out.
export function useMarks(scanId) {
  const [list, setList] = useState([]);

  const load = useCallback(async () => setList(await requestJson(`/scans/${scanId}/false-positives`)), [scanId]);
  useEffect(() => { load().catch(() => setList([])); }, [load]);

  return useMemo(() => ({
    list,
    add: async (issue, reason, scope) => {
      await requestJson(`/scans/${scanId}/false-positives`, {
        method: 'POST',
        body: JSON.stringify({
          file: issue.file, rule_id: issue.rule_id || null, description: issue.description, reason,
          ...(issue.rule_id && { scope, line_hash: issue.line_hash }),
        }),
      });
      await load();
    },
    remove: async (id) => {
      await requestJson(`/fp-marks/${id}`, { method: 'DELETE' });
      await load();
    },
  }), [list, load, scanId]);
}
