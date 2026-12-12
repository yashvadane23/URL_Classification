import React, { useCallback, useEffect, useState } from 'react';
import { CheckCircle2, Globe2, KeyRound, PlayCircle, Search, Settings2 } from 'lucide-react';
import { apiRequest } from '../lib/api';
import { GlassCard, PageHeader, SilverButton, StatTile, VerdictBadge } from '../components/GlassUI';

const VENDOR_GROUPS = [
  ['', 'All 11 Vendor Categories'],
  ['A', 'A. Global Threat Intelligence & URL Reputation'],
  ['B', 'B. Endpoint Security'],
  ['C', 'C. Network Security'],
  ['D', 'D. Cloud Security'],
  ['E', 'E. Email & Phishing Security'],
  ['F', 'F. Identity & Access Security'],
  ['G', 'G. Digital Risk & Attack Surface'],
  ['H', 'H. DNS, IP & Domain Intelligence'],
  ['I', 'I. Browser & Mobile Security'],
  ['J', 'J. Industrial & OT Security'],
  ['K', 'K. Physical Security & Access Control'],
];

export const VendorsPage: React.FC = () => {
  const [summary, setSummary] = useState<any>(null);
  const [vendors, setVendors] = useState<any[]>([]);
  const [q, setQ] = useState('');
  const [group, setGroup] = useState('');
  const [urlCapableOnly, setUrlCapableOnly] = useState(false);
  const [selected, setSelected] = useState<any>(null);
  const [apiKeyInput, setApiKeyInput] = useState('');
  const [apiSecretInput, setApiSecretInput] = useState('');
  const [testResult, setTestResult] = useState<any>(null);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

  const loadAll = useCallback(async () => {
    try {
      const params = new URLSearchParams();
      if (q.trim()) params.set('q', q.trim());
      if (group) params.set('vendor_group', group);
      if (urlCapableOnly) params.set('url_capable_only', 'true');
      const [sumRes, listRes] = await Promise.all([
        apiRequest('/vendors/summary'),
        apiRequest(`/vendors?${params.toString()}`),
      ]);
      setSummary(sumRes);
      setVendors(listRes.vendors || []);
    } catch (err: any) {
      setError(err.message);
    }
  }, [q, group, urlCapableOnly]);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  const openVendorDetail = async (id: number) => {
    setError('');
    setTestResult(null);
    setApiKeyInput('');
    setApiSecretInput('');
    try {
      const detail = await apiRequest(`/vendors/${id}`);
      setSelected(detail);
    } catch (err: any) {
      setError(err.message);
    }
  };

  const handleSaveConfig = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selected) return;
    setError('');
    setNotice('');
    try {
      const body: any = { is_enabled: true };
      if (apiKeyInput.trim()) body.api_key = apiKeyInput.trim();
      if (apiSecretInput.trim()) body.api_secret = apiSecretInput.trim();
      const updated = await apiRequest(`/vendors/${selected.id}/configure`, {
        method: 'PUT',
        body: JSON.stringify(body),
      });
      setSelected({ ...selected, ...updated });
      setApiKeyInput('');
      setApiSecretInput('');
      setNotice(`Saved encrypted configuration for ${selected.name}.`);
      loadAll();
    } catch (err: any) {
      setError(err.message);
    }
  };

  const handleToggle = async (v: any) => {
    setError('');
    try {
      await apiRequest(`/vendors/${v.id}/configure`, {
        method: 'PUT',
        body: JSON.stringify({ is_enabled: !v.integration.is_enabled }),
      });
      loadAll();
      if (selected?.id === v.id) openVendorDetail(v.id);
    } catch (err: any) {
      setError(err.message);
    }
  };

  const handleTest = async (id: number) => {
    setTestResult(null);
    try {
      const res = await apiRequest(`/vendors/${id}/test`, { method: 'POST' });
      setTestResult(res.test_result);
      loadAll();
      openVendorDetail(id);
    } catch (err: any) {
      setError(err.message);
    }
  };

  return (
    <div className="space-y-6">
      <PageHeader
        title="Worldwide Security Vendor Center"
        subtitle="Modular multi-vendor threat intelligence registry separating URL reputation APIs from endpoint, network, cloud, identity, OT, and physical security platforms."
      />

      {error && <div className="p-3 rounded-xl bg-[#C75B65]/15 border border-[#C75B65]/40 text-sm">{error}</div>}
      {notice && <div className="p-3 rounded-xl bg-[#91B9A0]/15 border border-[#91B9A0]/35 text-sm">{notice}</div>}

      {summary && (
        <div className="grid grid-cols-2 md:grid-cols-4 xl:grid-cols-8 gap-3">
          <StatTile label="Registered" value={summary.total_registered_vendors} />
          <StatTile label="Configured" value={summary.configured_vendors} />
          <StatTile label="Active" value={summary.active_integrations} tone="sage" />
          <StatTile label="Non-URL / Telemetry" value={summary.unavailable_url_integrations} />
          <StatTile label="Successful Checks" value={summary.successful_checks} tone="sage" />
          <StatTile label="Failed Checks" value={summary.failed_checks} tone="crimson" />
          <StatTile label="Malicious Hits" value={summary.malicious_findings} tone="crimson" />
          <StatTile label="Clean Hits" value={summary.clean_findings} tone="sage" />
        </div>
      )}

      <GlassCard className="p-4">
        <div className="flex flex-col md:flex-row gap-3 items-stretch md:items-center">
          <div className="relative flex-1">
            <Search className="w-4 h-4 text-[#9F96B8] absolute left-3.5 top-3" />
            <input
              type="text"
              value={q}
              onChange={(e) => setQ(e.target.value)}
              placeholder="Search worldwide vendors (e.g., VirusTotal, CrowdStrike, Quad9, Spamhaus)..."
              className="glass-input w-full rounded-xl pl-10 pr-3 py-2.5 text-sm"
            />
          </div>
          <select value={group} onChange={(e) => setGroup(e.target.value)} className="glass-input rounded-xl px-3 py-2.5 text-sm">
            {VENDOR_GROUPS.map(([val, label]) => (
              <option key={val} value={val}>
                {label}
              </option>
            ))}
          </select>
          <label className="inline-flex items-center gap-2 text-xs text-[#C4B5FD] px-2">
            <input type="checkbox" checked={urlCapableOnly} onChange={(e) => setUrlCapableOnly(e.target.checked)} />
            URL Reputation Capable Only
          </label>
        </div>
      </GlassCard>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        <GlassCard className="p-4 lg:col-span-2">
          <div className="overflow-x-auto max-h-[600px]">
            <table className="w-full text-xs text-left">
              <thead className="uppercase text-[#9F96B8] border-b border-[#8B5CF6]/20 sticky top-0 bg-[#211A35]">
                <tr>
                  <th className="py-2.5 pr-3">Vendor</th>
                  <th className="py-2.5 pr-3">Group</th>
                  <th className="py-2.5 pr-3">URL API</th>
                  <th className="py-2.5 pr-3">Availability</th>
                  <th className="py-2.5 pr-3">Health</th>
                  <th className="py-2.5">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/[0.06]">
                {vendors.map((v) => (
                  <tr
                    key={v.id}
                    onClick={() => openVendorDetail(v.id)}
                    className={`hover:bg-white/[0.04] cursor-pointer ${selected?.id === v.id ? 'bg-white/[0.07]' : ''}`}
                  >
                    <td className="py-2.5 pr-3 font-medium text-[#F1EDFF]">
                      <div>{v.name}</div>
                      <div className="text-[10px] text-[#9F96B8]">{v.auth_requirements}</div>
                    </td>
                    <td className="py-2.5 pr-3 text-[#C4B5FD]">{v.vendor_group}</td>
                    <td className="py-2.5 pr-3">
                      {v.supports_url_reputation ? (
                        <span className="text-[#91B9A0]">Supported</span>
                      ) : (
                        <span className="text-[#9F96B8]">Telemetry / No URL API</span>
                      )}
                    </td>
                    <td className="py-2.5 pr-3 text-[#C4B5FD]">
                      {v.integration_availability}
                      {v.requires_subscription ? ' (Sub)' : ' (Free)'}
                    </td>
                    <td className="py-2.5 pr-3">
                      <VerdictBadge
                        verdict={
                          v.integration.connection_health === 'healthy'
                            ? 'Clean'
                            : v.integration.connection_health === 'error'
                              ? 'API Error'
                              : v.integration.connection_health
                        }
                      />
                    </td>
                    <td className="py-2.5 flex items-center gap-2" onClick={(e) => e.stopPropagation()}>
                      <button
                        onClick={() => handleToggle(v)}
                        className={`px-2 py-1 rounded-lg border text-[11px] ${
                          v.integration.is_enabled
                            ? 'border-[#91B9A0]/40 text-[#91B9A0]'
                            : 'border-[#8B5CF6]/30 text-[#9F96B8]'
                        }`}
                      >
                        {v.integration.is_enabled ? 'Enabled' : 'Disabled'}
                      </button>
                      <button
                        onClick={() => handleTest(v.id)}
                        className="px-2 py-1 rounded-lg border border-[#8B5CF6]/30 text-[#C4B5FD] hover:text-[#F1EDFF]"
                      >
                        Test
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </GlassCard>

        <GlassCard className="p-5">
          {selected ? (
            <div className="space-y-4">
              <div>
                <div className="text-xs uppercase text-[#9F96B8]">{selected.vendor_category}</div>
                <h3 className="font-editorial text-lg font-semibold text-[#F1EDFF]">{selected.name}</h3>
                <div className="mt-1 text-xs text-[#C4B5FD]">
                  Official API: {selected.official_api_available ? 'Yes' : 'No'} • Subscription:{' '}
                  {selected.requires_subscription ? 'Required' : 'Not Required'}
                </div>
              </div>

              <div className="p-3 rounded-xl bg-white/[0.03] border border-[#8B5CF6]/20 text-xs space-y-1">
                <div>Auth: {selected.auth_requirements}</div>
                <div>Capabilities: {(selected.supported_capabilities || []).join(', ')}</div>
                <div>
                  Requests: {selected.integration.total_requests} ({selected.integration.successful_requests} ok /{' '}
                  {selected.integration.failed_requests} err) • Avg: {selected.integration.avg_response_time_ms} ms
                </div>
                {selected.integration.masked_api_key && (
                  <div className="text-[#91B9A0]">Stored Key: {selected.integration.masked_api_key}</div>
                )}
                {selected.integration.last_error && (
                  <div className="text-[#C75B65]">Last Error: {selected.integration.last_error}</div>
                )}
              </div>

              {selected.supports_url_reputation && (
                <form onSubmit={handleSaveConfig} className="space-y-3">
                  <div>
                    <label className="block text-xs text-[#9F96B8] mb-1">API Key (Encrypted at Rest)</label>
                    <input
                      type="password"
                      value={apiKeyInput}
                      onChange={(e) => setApiKeyInput(e.target.value)}
                      placeholder="Enter new API key"
                      className="glass-input w-full rounded-xl px-3 py-2 text-xs"
                    />
                  </div>
                  <div>
                    <label className="block text-xs text-[#9F96B8] mb-1">API Secret / Password (if required)</label>
                    <input
                      type="password"
                      value={apiSecretInput}
                      onChange={(e) => setApiSecretInput(e.target.value)}
                      placeholder="Optional API secret"
                      className="glass-input w-full rounded-xl px-3 py-2 text-xs"
                    />
                  </div>
                  <div className="flex gap-2">
                    <SilverButton type="submit" className="flex-1 text-xs">
                      <KeyRound className="w-3.5 h-3.5" /> Save Credentials
                    </SilverButton>
                    <SilverButton type="button" variant="ghost" className="text-xs" onClick={() => handleTest(selected.id)}>
                      <PlayCircle className="w-3.5 h-3.5" /> Test Live
                    </SilverButton>
                  </div>
                </form>
              )}

              {testResult && (
                <div className="p-3 rounded-xl bg-white/[0.04] border border-[#8B5CF6]/30 text-xs space-y-1">
                  <div className="font-semibold text-[#F1EDFF]">
                    Live Test Verdict: <VerdictBadge verdict={testResult.verdict} /> ({testResult.response_time_ms} ms)
                  </div>
                  <div className="text-[#C4B5FD]">{testResult.detection_details}</div>
                </div>
              )}

              <div>
                <div className="text-xs uppercase text-[#9F96B8] mb-1.5">Recent Request Logs</div>
                <div className="space-y-1 max-h-40 overflow-y-auto text-[11px]">
                  {(selected.request_logs || []).map((l: any) => (
                    <div key={l.id} className="p-1.5 rounded bg-white/[0.02] border border-white/[0.06] flex justify-between">
                      <span className="truncate max-w-[150px] text-[#C4B5FD]">{l.target}</span>
                      <span>{l.verdict} ({l.response_time_ms}ms)</span>
                    </div>
                  ))}
                  {!selected.request_logs?.length && <div className="text-[#9F96B8]">No request logs yet.</div>}
                </div>
              </div>
            </div>
          ) : (
            <div className="h-64 flex items-center justify-center text-sm text-[#9F96B8] text-center">
              Select any vendor from the registry to inspect capabilities, configure encrypted credentials, or run a live connection test.
            </div>
          )}
        </GlassCard>
      </div>
    </div>
  );
};
