import { useEffect, useState } from 'react';
import { Search, Folder, Loader2, Settings2, KeyRound, FolderOpen } from 'lucide-react';
import { apiFetch, getAccessToken, requestJson, setAccessToken } from '../lib/api';
import { modelKey } from '../lib/models';

export default function InputForm({ config, setConfig, onAnalyze, onTokenChange, loading }) {
  const [sourceType, setSourceType] = useState('github');
  const [source, setSource] = useState('');
  const [showSettings, setShowSettings] = useState(false);
  const [browsing, setBrowsing] = useState(false);
  const [accessToken, setToken] = useState(getAccessToken);

  const [models, setModels] = useState([]);

  useEffect(() => {
    if (!showSettings) return undefined;
    let current = true;
    requestJson(`/ai-models?provider=${config.llm_provider}`).then((m) => current && setModels(m)).catch(() => {});
    return () => { current = false; };
  }, [showSettings, config.llm_provider]);
  const model = models.find((m) => config.llm_model && modelKey(m) === modelKey({ model: config.llm_model, deep_model: config.llm_deep_model })) || models[0];

  const handleBrowse = async () => {
    setBrowsing(true);
    try {
      const res = await apiFetch('/browse-folder', { method: 'POST' });
      if (res.status === 204 || res.status === 400) return;
      if (!res.ok) return;
      const { path } = await res.json();
      if (path) setSource(path);
    } finally {
      setBrowsing(false);
    }
  };

  const handleSubmit = (e) => {
    e.preventDefault();
    if (!source.trim()) return;
    setShowSettings(false); // brings the scan list into view
    onAnalyze(source, sourceType, {
      ...config,
      max_files: config.max_files || null,
      max_file_size_kb: config.max_file_size_kb || null,
      llm_model: config.llm_model || null,
      llm_deep_model: config.llm_deep_model || null,
      max_cost_usd: Number(config.max_cost_usd) || null,
    });
  };

  return (
    <div className="card">
      <form onSubmit={handleSubmit}>
        {/* Source Type Toggle */}
        <div className="flex p-1 bg-slate-100 rounded-lg mb-6 w-fit">
          <button
            type="button"
            onClick={() => setSourceType('github')}
            className={`px-4 py-2 rounded-md text-sm font-medium transition-all ${
              sourceType === 'github'
                ? 'bg-white text-blue-600 shadow-sm'
                : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            GitHub Repository
          </button>
          <button
            type="button"
            onClick={() => setSourceType('local')}
            className={`px-4 py-2 rounded-md text-sm font-medium transition-all ${
              sourceType === 'local'
                ? 'bg-white text-blue-600 shadow-sm'
                : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            Local Folder
          </button>
        </div>

        {/* Input Field */}
        <div className="mb-4">
          <label className="block text-sm font-medium text-slate-700 mb-1.5">
            {sourceType === 'github' ? 'Repository URL' : 'Absolute Path'}
          </label>
          <div className="flex gap-2">
            <div className="relative flex-1">
              <div className="absolute inset-y-0 left-0 pl-3 flex items-center pointer-events-none text-slate-400">
                {sourceType === 'github' ? <Search size={18} /> : <Folder size={18} />}
              </div>
              <input
                type="text"
                value={source}
                onChange={(e) => setSource(e.target.value)}
                placeholder={
                  sourceType === 'github'
                    ? 'https://github.com/owner/repo'
                    : '/path/to/your/project'
                }
                className="input-field pl-10"
                disabled={loading}
              />
            </div>
            {sourceType === 'local' && (
              <button
                type="button"
                onClick={handleBrowse}
                disabled={loading || browsing}
                className="btn-secondary flex items-center gap-1.5 shrink-0"
                title="Browse for folder"
              >
                <FolderOpen size={16} />
                {browsing ? 'Opening…' : 'Browse'}
              </button>
            )}
          </div>
          <p className="mt-1.5 text-xs text-slate-500">
            {sourceType === 'github'
              ? 'Public repos work immediately. For private repos, add a GitHub PAT in Analysis Settings.'
              : 'Must be an absolute path to a directory on this machine.'}
          </p>
        </div>

        {/* Settings Toggle */}
        <div className="mb-4">
          <button
            type="button"
            onClick={() => setShowSettings(!showSettings)}
            className="text-sm text-slate-600 hover:text-blue-600 flex items-center gap-1.5 transition-colors"
          >
            <Settings2 size={16} />
            {showSettings ? 'Hide Settings' : 'Analysis Settings'}
          </button>
        </div>

        {/* Settings Panel */}
        {showSettings && (
          <div className="mb-6 p-4 bg-slate-50 rounded-lg border border-slate-200 space-y-4">
            {/* Analysis mode selector */}
            <div>
              <span className="block text-xs font-semibold text-slate-700 mb-2">Analysis Mode</span>
              <div className="space-y-2">
                {[
                  {
                    value: 'static',
                    label: 'Static only',
                    desc: 'Regex and pattern-matching scanners only. No API key required. Fastest.',
                  },
                  {
                    value: 'per_file',
                    label: 'Per-file AI (default)',
                    desc: 'AI reviews each file individually. Best for pinpointing specific line-level issues.',
                  },
                  {
                    value: 'bundle',
                    label: 'Bundle AI',
                    desc: 'Sends the whole codebase in one AI call. Fewer round-trips, catches cross-file issues. Best for smaller repos.',
                  },
                ].map(({ value, label, desc }) => (
                  <label key={value} className="flex items-start gap-2.5 cursor-pointer">
                    <input
                      type="radio"
                      name="analysis_mode"
                      value={value}
                      checked={config.analysis_mode === value}
                      onChange={() => setConfig({ ...config, analysis_mode: value })}
                      className="mt-0.5 w-3.5 h-3.5 border-slate-300 text-blue-600 focus:ring-blue-500"
                    />
                    <div>
                      <span className="text-xs font-semibold text-slate-700">{label}</span>
                      <p className="text-xs text-slate-500">{desc}</p>
                    </div>
                  </label>
                ))}
              </div>
            </div>

            {/* API Configuration. Also for static scans: a private repo needs its token, and a fix plan can use the AI. */}
            <div>
              <div className="flex items-center gap-1.5 mb-3">
                <KeyRound size={14} className="text-slate-500" />
                <span className="text-xs font-semibold text-slate-700 uppercase tracking-wider">API Configuration</span>
              </div>
              <div className="space-y-3">
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">LLM Provider</label>
                  <div className="flex p-0.5 bg-slate-200 rounded-md w-fit">
                    {['anthropic', 'openai'].map((p) => (
                      <button
                        key={p}
                        type="button"
                        onClick={() => setConfig({ ...config, llm_provider: p, api_key: '', llm_model: '', llm_deep_model: '', max_cost_usd: '' })}
                        className={`px-3 py-1 rounded text-xs font-medium transition-all ${
                          config.llm_provider === p
                            ? 'bg-white text-blue-600 shadow-sm'
                            : 'text-slate-600 hover:text-slate-900'
                        }`}
                      >
                        {p === 'anthropic' ? 'Anthropic' : 'OpenAI'}
                      </button>
                    ))}
                  </div>
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">
                    {config.llm_provider === 'anthropic' ? 'Anthropic API Key' : 'OpenAI API Key'}
                    <span className="ml-1 text-slate-400 font-normal">(session only, not stored)</span>
                  </label>
                  <input
                    type="password"
                    value={config.api_key}
                    onChange={(e) => setConfig({ ...config, api_key: e.target.value })}
                    placeholder={config.llm_provider === 'anthropic' ? 'sk-ant-...' : 'sk-...'}
                    className="input-field font-mono text-sm"
                    autoComplete="off"
                  />
                </div>
                {sourceType === 'github' && (
                  <div>
                    <label className="block text-xs font-medium text-slate-700 mb-1">
                      GitHub PAT
                      <span className="ml-1 text-slate-400 font-normal">(required for private repos)</span>
                    </label>
                    <input
                      type="password"
                      value={config.github_pat}
                      onChange={(e) => setConfig({ ...config, github_pat: e.target.value })}
                      placeholder="ghp_..."
                      className="input-field font-mono text-sm"
                      autoComplete="off"
                    />
                  </div>
                )}
              </div>
            </div>

            {/* AI review limits */}
            <div className={config.analysis_mode === 'static' ? 'opacity-40 pointer-events-none select-none' : ''}>
              <span className="block text-xs font-semibold text-slate-700 uppercase tracking-wider mb-1">AI Review Limits</span>
              <p className="text-xs text-slate-500 mb-3">
                Static rules always run on every source file. These limits only control what is sent to the AI.
                The report then shows what reviewing the rest would cost.
              </p>
              <div className="grid grid-cols-2 gap-4">
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">Max Files for AI</label>
                  <input
                    type="number"
                    value={config.max_files}
                    onChange={(e) => setConfig({ ...config, max_files: parseInt(e.target.value) })}
                    className="input-field"
                    min={1}
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">Max File Size for AI (KB)</label>
                  <input
                    type="number"
                    value={config.max_file_size_kb}
                    onChange={(e) => setConfig({ ...config, max_file_size_kb: parseInt(e.target.value) })}
                    className="input-field"
                    min={1}
                  />
                </div>
                <div className="col-span-2">
                  <label htmlFor="ai-model" className="block text-xs font-medium text-slate-700 mb-1">Model</label>
                  <select
                    id="ai-model"
                    value={model ? modelKey(model) : ''}
                    onChange={(e) => {
                      const chosen = models.find((m) => modelKey(m) === e.target.value);
                      setConfig({ ...config, llm_model: chosen.model, llm_deep_model: chosen.deep_model || '', max_cost_usd: '' });
                    }}
                    className="input-field"
                  >
                    {models.map((m) => <option key={modelKey(m)} value={modelKey(m)}>{m.label}</option>)}
                  </select>
                </div>
                <div>
                  <label htmlFor="max-cost" className="block text-xs font-medium text-slate-700 mb-1">Stop at (US dollars, optional)</label>
                  <input
                    id="max-cost"
                    type="number"
                    value={config.max_cost_usd}
                    onChange={(e) => setConfig({ ...config, max_cost_usd: e.target.value })}
                    disabled={!model?.price_known}
                    className="input-field"
                    min={0.01}
                    step={0.01}
                  />
                </div>
              </div>
              <p className="mt-3 text-xs text-slate-500">
                The deeper checks compare code across files, judge the design and take a second look at serious findings. A second,
                stronger model does those when you pick a pair. In Bundle AI mode, the first model does everything.
              </p>
              <label className="flex items-start gap-2 mt-3 cursor-pointer">
                <input
                  type="checkbox"
                  checked={config.ai_scope === 'all'}
                  onChange={(e) => setConfig({ ...config, ai_scope: e.target.checked ? 'all' : 'app' })}
                  className="mt-0.5 w-3.5 h-3.5 rounded border-slate-300 text-blue-600 focus:ring-blue-500"
                />
                <span className="text-xs text-slate-700">Also send tests, documentation and JSON or XML files to the AI</span>
              </label>
            </div>

            {/* Server access token */}
            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">
                Server Access Token
                <span className="ml-1 text-slate-400 font-normal">(only if this server requires one; kept until you close the tab)</span>
              </label>
              <input
                type="password"
                value={accessToken}
                onChange={(e) => {
                  const token = e.target.value.trim();
                  setToken(token);
                  setAccessToken(token);
                }}
                onBlur={onTokenChange}
                className="input-field font-mono text-sm"
                autoComplete="off"
              />
            </div>

            {/* Frameworks multi-select */}
            <div>
              <div className="flex items-baseline justify-between mb-2">
                <span className="text-xs font-semibold text-slate-700 uppercase tracking-wider">
                  Compliance Frameworks
                </span>
                <span className="text-xs text-slate-400">
                  {config.frameworks.length === 0
                    ? 'None'
                    : `${config.frameworks.length} selected`}
                </span>
              </div>
              <p className="text-xs text-slate-500 mb-2">
                The report opens with the one you pick, and an AI review focuses on it.
                Findings are always mapped to all six.
              </p>
              <div className="grid grid-cols-2 gap-x-4 gap-y-1.5">
                {[
                  { id: 'hipaa', label: 'HIPAA', desc: 'PHI safeguards (§164.308–§164.514)' },
                  { id: 'pci', label: 'PCI DSS v4.0', desc: 'Cardholder data (Req 1–12)' },
                  { id: 'soc2', label: 'SOC 2', desc: 'Trust Services Criteria' },
                  { id: 'gdpr', label: 'GDPR', desc: 'EU data protection' },
                  { id: 'owasp', label: 'OWASP Top 10', desc: 'A01–A10 web app risks' },
                  { id: 'cis', label: 'CIS Controls v8', desc: 'System hardening' },
                ].map(({ id, label, desc }) => {
                  const checked = config.frameworks.includes(id);
                  return (
                    <label key={id} className="flex items-start gap-2 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={() => {
                          const next = checked
                            ? config.frameworks.filter((f) => f !== id)
                            : [...config.frameworks, id];
                          setConfig({ ...config, frameworks: next });
                        }}
                        className="mt-0.5 w-3.5 h-3.5 rounded border-slate-300 text-blue-600 focus:ring-blue-500"
                      />
                      <div>
                        <span className="text-xs font-semibold text-slate-700">{label}</span>
                        <p className="text-xs text-slate-500 leading-tight">{desc}</p>
                      </div>
                    </label>
                  );
                })}
              </div>
            </div>
          </div>
        )}

        <button
          type="submit"
          disabled={loading || !source.trim()}
          className="btn-primary w-full justify-center"
        >
          {loading ? <Loader2 className="animate-spin" size={20} /> : <Search size={20} />}
          Start Analysis
        </button>
      </form>
    </div>
  );
}
