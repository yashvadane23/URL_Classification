import React, { useCallback, useEffect, useState } from 'react';
import { Check, Download, Plus, ShieldCheck, Trash2, X } from 'lucide-react';
import { apiRequest, downloadAuthenticatedFile } from '../lib/api';
import { GlassCard, PageHeader, SilverButton } from '../components/GlassUI';

export const BlockingPage: React.FC = () => {
  const [rules, setRules] = useState<any[]>([]);
  const [allowlist, setAllowlist] = useState<any[]>([]);
  const [blocklist, setBlocklist] = useState<any[]>([]);
  const [fps, setFps] = useState<any[]>([]);
  const [logs, setLogs] = useState<any[]>([]);
  const [evalUrl, setEvalUrl] = useState('');
  const [evalResult, setEvalResult] = useState<any>(null);
  const [newRuleName, setNewRuleName] = useState('');
  const [newRuleType, setNewRuleType] = useState('custom_pattern');
  const [newRulePattern, setNewRulePattern] = useState('');
  const [newRulePriority, setNewRulePriority] = useState(50);
  const [allowPattern, setAllowPattern] = useState('');
  const [blockPattern, setBlockPattern] = useState('');
  const [notice, setNotice] = useState('');
  const [error, setError] = useState('');

  const loadAll = useCallback(async () => {
    try {
      const [r, a, b, f, l] = await Promise.all([
        apiRequest('/blocking/rules'),
        apiRequest('/blocking/allowlist'),
        apiRequest('/blocking/blocklist'),
        apiRequest('/blocking/false-positives'),
        apiRequest('/blocking/audit-logs'),
      ]);
      setRules(r);
      setAllowlist(a);
      setBlocklist(b);
      setFps(f);
      setLogs(l);
    } catch (err: any) {
      setError(err.message);
    }
  }, []);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  const handleToggleRule = async (id: number) => {
    setError('');
    try {
      await apiRequest(`/blocking/rules/${id}/toggle`, { method: 'PATCH' });
      loadAll();
    } catch (err: any) {
      setError(err.message);
    }
  };

  const handleCreateRule = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newRuleName.trim()) return;
    setError('');
    setNotice('');
    try {
      await apiRequest('/blocking/rules', {
        method: 'POST',
        body: JSON.stringify({
          name: newRuleName.trim(),
          rule_type: newRuleType,
          match_pattern: newRulePattern.trim() || '*',
          action: 'block',
          priority: Number(newRulePriority),
          is_enabled: true,
        }),
      });
      setNewRuleName('');
      setNewRulePattern('');
      setNotice('Blocking rule created.');
      loadAll();
    } catch (err: any) {
      setError(err.message);
    }
  };

  const handleAddAllow = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!allowPattern.trim()) return;
    setError('');
    setNotice('');
    try {
      await apiRequest('/blocking/allowlist', {
        method: 'POST',
        body: JSON.stringify({ pattern: allowPattern.trim(), entry_type: 'domain', reason: 'Manual allowlist entry' }),
      });
      setAllowPattern('');
      setNotice('Added domain to allowlist.');
      loadAll();
    } catch (err: any) {
      setError(err.message);
    }
  };

  const handleAddBlock = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!blockPattern.trim()) return;
    setError('');
    setNotice('');
    try {
      await apiRequest('/blocking/blocklist', {
        method: 'POST',
        body: JSON.stringify({ pattern: blockPattern.trim(), entry_type: 'domain', category_tag: 'custom_block', reason: 'Manual SOC blocklist entry' }),
      });
      setBlockPattern('');
      setNotice('Added domain to blocklist.');
      loadAll();
    } catch (err: any) {
      setError(err.message);
    }
  };

  const handleEvaluate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!evalUrl.trim()) return;
    setError('');
    try {
      const res = await apiRequest('/blocking/evaluate', {
        method: 'POST',
        body: JSON.stringify({ url: evalUrl.trim() }),
      });
      setEvalResult(res);
    } catch (err: any) {
      setError(err.message);
    }
  };

  const handleResolveFP = async (id: number, status: 'approved_override' | 'rejected') => {
    setError('');
    setNotice('');
    try {
      await apiRequest(`/blocking/false-positives/${id}/resolve`, {
        method: 'POST',
        body: JSON.stringify({ status, resolution_notes: status === 'approved_override' ? 'Approved allowlist override' : 'Confirmed malicious/blocked' }),
      });
      setNotice(`False positive #${id} resolved (${status}).`);
      loadAll();
    } catch (err: any) {
      setError(err.message);
    }
  };

  return (
    <div className="space-y-6">
      <PageHeader
        title="URL Blocking Engine & Policy Enforcement"
        subtitle="Priority-ordered blocking rules (Malicious, Phishing, Suspicious, Optional 18+), custom allowlists/blocklists, browser extension API, DNS exports, and false-positive overrides."
        actions={
          <div className="flex flex-wrap gap-2">
            {(['hosts', 'rpz', 'csv'] as const).map((fmt) => (
              <SilverButton
                key={fmt}
                variant="ghost"
                onClick={() => downloadAuthenticatedFile(`/blocking/export/dns-blocklist?format=${fmt}`, `aegis_blocklist.${fmt === 'hosts' ? 'txt' : fmt}`)}
              >
                <Download className="w-3.5 h-3.5" /> DNS {fmt.toUpperCase()}
              </SilverButton>
            ))}
            <SilverButton
              variant="ghost"
              onClick={() => downloadAuthenticatedFile('/blocking/export/rules-json', 'aegis_blocking_policy.json')}
            >
              <Download className="w-3.5 h-3.5" /> Policy JSON
            </SilverButton>
          </div>
        }
      />

      {error && <div className="p-3 rounded-xl bg-[#C75B65]/15 border border-[#C75B65]/40 text-sm">{error}</div>}
      {notice && <div className="p-3 rounded-xl bg-[#91B9A0]/15 border border-[#91B9A0]/35 text-sm">{notice}</div>}

      {/* Policy Evaluator & Browser Extension Endpoint */}
      <GlassCard ornate className="p-5">
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 items-center">
          <form onSubmit={handleEvaluate} className="flex gap-2">
            <input
              type="text"
              value={evalUrl}
              onChange={(e) => setEvalUrl(e.target.value)}
              placeholder="Test URL against active policy & extension check..."
              className="glass-input flex-1 rounded-xl px-3.5 py-2.5 text-sm"
            />
            <SilverButton type="submit">
              <ShieldCheck className="w-4 h-4" /> Evaluate
            </SilverButton>
          </form>
          <div className="text-xs text-[#9F96B8]">
            Browser Extension Check API: <code className="text-[#F1EDFF]">GET /api/v1/blocking/extension/check?url=...</code>
            {evalResult && (
              <div className="mt-1.5 text-[#F1EDFF]">
                Decision: <strong className={evalResult.is_blocked ? 'text-[#C75B65]' : 'text-[#91B9A0]'}>{evalResult.action.toUpperCase()}</strong> — {evalResult.reason} (Confirmed: {String(evalResult.enforcement_confirmed)})
              </div>
            )}
          </div>
        </div>
      </GlassCard>

      {/* Priority Blocking Rules */}
      <GlassCard className="p-5">
        <h2 className="font-editorial text-base font-semibold text-[#F1EDFF] mb-3">Priority Blocking Rules</h2>
        <form onSubmit={handleCreateRule} className="grid grid-cols-1 md:grid-cols-5 gap-3 mb-4">
          <input value={newRuleName} onChange={(e) => setNewRuleName(e.target.value)} placeholder="Rule name" className="glass-input rounded-xl px-3 py-2 text-sm" />
          <select value={newRuleType} onChange={(e) => setNewRuleType(e.target.value)} className="glass-input rounded-xl px-3 py-2 text-sm">
            <option value="custom_pattern">Custom Pattern</option>
            <option value="malicious">Malicious Verdict</option>
            <option value="phishing">Phishing</option>
            <option value="suspicious_domain">Suspicious Domain</option>
            <option value="adult_18_plus">Optional 18+ Content</option>
          </select>
          <input value={newRulePattern} onChange={(e) => setNewRulePattern(e.target.value)} placeholder="Pattern (* for global)" className="glass-input rounded-xl px-3 py-2 text-sm" />
          <input type="number" value={newRulePriority} onChange={(e) => setNewRulePriority(Number(e.target.value))} placeholder="Priority" className="glass-input rounded-xl px-3 py-2 text-sm" />
          <SilverButton type="submit"><Plus className="w-4 h-4" /> Add Rule</SilverButton>
        </form>

        <div className="space-y-2">
          {rules.map((r) => (
            <div key={r.id} className="p-3 rounded-xl bg-white/[0.03] border border-[#8B5CF6]/20 flex flex-wrap items-center justify-between gap-3 text-xs">
              <div>
                <span className="font-semibold text-[#F1EDFF]">[P{r.priority}] {r.name}</span>{' '}
                <span className="text-[#9F96B8]">({r.rule_type} • pattern: {r.match_pattern} • action: {r.action})</span>
                <div className="text-[11px] text-[#9F96B8]">{r.notes}</div>
              </div>
              <div className="flex items-center gap-2">
                <button
                  onClick={() => handleToggleRule(r.id)}
                  className={`px-3 py-1 rounded-lg border ${r.is_enabled ? 'border-[#91B9A0]/40 text-[#91B9A0]' : 'border-[#8B5CF6]/30 text-[#9F96B8]'}`}
                >
                  {r.is_enabled ? 'Enabled' : 'Disabled'}
                </button>
                <button
                  onClick={async () => { await apiRequest(`/blocking/rules/${r.id}`, { method: 'DELETE' }); loadAll(); }}
                  className="p-1.5 text-[#9F96B8] hover:text-[#C75B65]"
                >
                  <Trash2 className="w-4 h-4" />
                </button>
              </div>
            </div>
          ))}
        </div>
      </GlassCard>

      {/* Allowlist & Blocklist */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <GlassCard className="p-5">
          <h3 className="font-editorial text-base font-semibold text-[#F1EDFF] mb-3">Custom Allowlist & Overrides</h3>
          <form onSubmit={handleAddAllow} className="flex gap-2 mb-3">
            <input value={allowPattern} onChange={(e) => setAllowPattern(e.target.value)} placeholder="Add trusted domain (e.g. partner.org)" className="glass-input flex-1 rounded-xl px-3 py-2 text-sm" />
            <SilverButton type="submit">Allow</SilverButton>
          </form>
          <div className="space-y-1.5 max-h-56 overflow-y-auto text-xs">
            {allowlist.map((a) => (
              <div key={a.id} className="p-2 rounded-lg bg-white/[0.03] border border-[#8B5CF6]/20 flex justify-between items-center">
                <div>
                  <span className="text-[#91B9A0] font-medium">{a.pattern}</span>
                  <div className="text-[11px] text-[#9F96B8]">{a.reason}</div>
                </div>
                <button onClick={async () => { await apiRequest(`/blocking/allowlist/${a.id}`, { method: 'DELETE' }); loadAll(); }} className="text-[#9F96B8] hover:text-[#C75B65]">
                  <Trash2 className="w-3.5 h-3.5" />
                </button>
              </div>
            ))}
          </div>
        </GlassCard>

        <GlassCard className="p-5">
          <h3 className="font-editorial text-base font-semibold text-[#F1EDFF] mb-3">Custom Blocklist</h3>
          <form onSubmit={handleAddBlock} className="flex gap-2 mb-3">
            <input value={blockPattern} onChange={(e) => setBlockPattern(e.target.value)} placeholder="Add blocked domain (e.g. evil-phish.xyz)" className="glass-input flex-1 rounded-xl px-3 py-2 text-sm" />
            <SilverButton type="submit" variant="danger">Block</SilverButton>
          </form>
          <div className="space-y-1.5 max-h-56 overflow-y-auto text-xs">
            {blocklist.map((b) => (
              <div key={b.id} className="p-2 rounded-lg bg-white/[0.03] border border-[#8B5CF6]/20 flex justify-between items-center">
                <div>
                  <span className="text-[#C75B65] font-medium">{b.pattern}</span>
                  <div className="text-[11px] text-[#9F96B8]">{b.reason} ({b.enforcement_status})</div>
                </div>
                <button onClick={async () => { await apiRequest(`/blocking/blocklist/${b.id}`, { method: 'DELETE' }); loadAll(); }} className="text-[#9F96B8] hover:text-[#C75B65]">
                  <Trash2 className="w-3.5 h-3.5" />
                </button>
              </div>
            ))}
          </div>
        </GlassCard>
      </div>

      {/* False Positive Queue & Blocking Audit Logs */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <GlassCard className="p-5">
          <h3 className="font-editorial text-base font-semibold text-[#F1EDFF] mb-3">False-Positive & Override Queue</h3>
          <div className="space-y-2 max-h-56 overflow-y-auto text-xs">
            {fps.map((fp) => (
              <div key={fp.id} className="p-2.5 rounded-xl bg-white/[0.03] border border-[#8B5CF6]/20 flex items-center justify-between gap-2">
                <div className="min-w-0">
                  <div className="text-[#F1EDFF] truncate">{fp.url}</div>
                  <div className="text-[#9F96B8]">{fp.reason} • Status: {fp.status}</div>
                </div>
                {fp.status === 'pending' && (
                  <div className="flex gap-1.5">
                    <button onClick={() => handleResolveFP(fp.id, 'approved_override')} className="p-1.5 rounded bg-[#91B9A0]/20 text-[#91B9A0]" title="Approve Override">
                      <Check className="w-3.5 h-3.5" />
                    </button>
                    <button onClick={() => handleResolveFP(fp.id, 'rejected')} className="p-1.5 rounded bg-[#C75B65]/20 text-[#C75B65]" title="Reject">
                      <X className="w-3.5 h-3.5" />
                    </button>
                  </div>
                )}
              </div>
            ))}
            {!fps.length && <div className="text-[#9F96B8]">No false-positive reports pending.</div>}
          </div>
        </GlassCard>

        <GlassCard className="p-5">
          <h3 className="font-editorial text-base font-semibold text-[#F1EDFF] mb-3">Blocking Audit Trail</h3>
          <div className="space-y-1.5 max-h-56 overflow-y-auto text-xs">
            {logs.map((l) => (
              <div key={l.id} className="p-2 rounded-lg bg-white/[0.02] border border-white/[0.06] flex justify-between">
                <span className="truncate max-w-xs text-[#C4B5FD]">[{l.action}] {l.target}</span>
                <span className="text-[#9F96B8]">{l.decision}</span>
              </div>
            ))}
          </div>
        </GlassCard>
      </div>
    </div>
  );
};
