import { Fragment } from 'react';
import { Network } from 'lucide-react';

const MAX_USES = 6;

function Count({ label, value }) {
  return (
    <div className="card text-center !p-4">
      <p className="text-2xl font-bold text-slate-900">{value.toLocaleString()}</p>
      <p className="text-xs text-slate-600">{label}</p>
    </div>
  );
}

export default function ArchitectureMap({ map }) {
  if (!map) {
    return (
      <div className="card text-center py-12">
        <Network size={48} className="text-slate-300 mx-auto mb-4" />
        <h3 className="text-lg font-medium text-slate-900">No Code Map</h3>
        <p className="text-slate-500 mt-1">
          The map covers Python, JavaScript and TypeScript. There is none if the scan found no such files, if its scanner was
          turned off, or if the report comes from an older version.
        </p>
      </div>
    );
  }

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
        <Count label="Files on the map" value={map.files} />
        <Count label="Lines" value={map.lines} />
        <Count label="Imports between files" value={map.links} />
        <Count label="Import circles" value={map.circles} />
      </div>

      <div className="card">
        <h3 className="font-semibold text-slate-900">Folders and what they use</h3>
        <p className="text-xs text-slate-500 mb-3">The number is how many imports lead there.</p>
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead>
              <tr className="text-left text-xs text-slate-500 border-b border-slate-200">
                <th className="py-2 pr-4 font-medium">Folder</th>
                <th className="py-2 pr-4 font-medium text-right">Files</th>
                <th className="py-2 pr-4 font-medium text-right">Lines</th>
                <th className="py-2 font-medium">Uses</th>
              </tr>
            </thead>
            <tbody>
              {map.folders.map((folder) => {
                const uses = Object.entries(folder.uses).sort((a, b) => b[1] - a[1]);
                return (
                  <tr key={folder.name} className="border-b border-slate-100 align-top">
                    <td className="py-2 pr-4 font-mono text-xs break-all">{folder.name}</td>
                    <td className="py-2 pr-4 text-right">{folder.files.toLocaleString()}</td>
                    <td className="py-2 pr-4 text-right">{folder.lines.toLocaleString()}</td>
                    <td className="py-2 text-xs text-slate-600">
                      {uses.slice(0, MAX_USES).map(([name, count], i) => (
                        <Fragment key={name}>
                          {i > 0 && ', '}
                          <span className="font-mono">{name}</span> ({count})
                        </Fragment>
                      ))}
                      {uses.length > MAX_USES && ` and ${uses.length - MAX_USES} more`}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>

      {map.most_used.length > 0 && (
        <div className="card">
          <h3 className="font-semibold text-slate-900">Files that most others depend on</h3>
          <p className="text-xs text-slate-500 mb-3">A change here reaches the furthest, so test these best.</p>
          <ul className="divide-y divide-slate-100 text-sm">
            {map.most_used.map((f) => (
              <li key={f.file} className="py-2 flex flex-wrap justify-between gap-2">
                <span className="font-mono text-xs break-all">{f.file}</span>
                <span className="text-xs text-slate-600">used by {f.used_by}, uses {f.uses}</span>
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}
