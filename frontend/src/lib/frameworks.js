// Reports from before checklists had an edition have one field for each of these.
const FIRST_EDITIONS = {
  hipaa: ['hipaa-2013', 'HIPAA Security Rule'],
  pci: ['pci-4.0', 'PCI-DSS v4.0'],
  gdpr: ['gdpr-2016', 'GDPR'],
  soc2: ['soc2-2017', 'SOC 2'],
  owasp: ['owasp-2021', 'OWASP Top 10 (2021)'],
  cis: ['cis-8', 'CIS Controls v8'],
};

const familyOf = (id) => id.replace(/-[^-]+$/, '');

// The checklists of a report. `key` is what plans, audits and scans call the framework.
export function checklistsOf(report) {
  const lists = report?.checklists || Object.entries(FIRST_EDITIONS)
    .map(([key, [framework, name]]) => ({ framework, name, items: report?.[`${key}_checklist`] || [] }))
    .filter((c) => c.items.length);
  const seen = new Set();
  return lists.map((c) => {
    const family = familyOf(c.framework);
    const key = seen.has(family) ? c.framework : family;
    seen.add(family);
    return { ...c, family, key, label: c.label || c.name };
  });
}
