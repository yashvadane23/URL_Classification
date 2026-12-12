import React, { useCallback, useEffect, useState } from 'react';
import { Plus, ShieldAlert, Trash2 } from 'lucide-react';
import { apiRequest } from '../lib/api';
import { GlassCard, PageHeader, SilverButton, StatTile } from '../components/GlassUI';

export const ThreatsPage: React.FC = () => {
  const [summary, setSummary] = useState<any>(null);
  const [iocs, setIocs] = useState<any[]>([]);
  const [q, setQ] = useState('');
  const [threatTypeFilter, setThreatTypeFilter] = useState('');
  const [indicator, setIndicator] = useState('');
  const [indType, setIndType] = useState('domain');
  const [threatType, setThreatType] = useState('phishing');
  const [severity, setSeverity] = useState('high');
  const [description, setDescription] = useState('');
  const [error, setError] = useState('');

  const loadData = useCallback(async () => {
    try {
      const params = new URLSearchParams();
      if (q.trim()) params.set('q', q.trim());
      if (threatTypeFilter) params.set('threat_type', threatTypeFilter);
      const [sumRes, iocRes] = await Promise.all([
        apiRequest('/threats/summary'),
        apiRequest(`/threats/iocs?${params.toString()}`),
      ]);
      setSummary(sumRes);
      setIocs(iocRes);
    } catch (err: any) {
      setError(err.message);
    }
  }, [q, threatTypeFilter]);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const handleAddIOC = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!indicator.trim()) return;
    try {
      await apiRequest('/threats/iocs', {
        method: 'POST',
        body: JSON.stringify({
          indicator: indicator.trim(),
          indicator_type: indType,
          threat_type: threatType,
          severity,
          description,
        }),
      });
      setIndicator('');
      setDescription('');
      loadData();
    } catch (err: any) {
      setError(err.message);
    }
  };

  const handleDeleteIOC = async (id: number) => {
    await apiRequest(`/threats/iocs/${id}`, { method: 'DELETE' });
    loadData();
  };

  return (
    <div className="space-y-6">
      <PageHeader
        title="Threat Intelligence & Detection Center"
        subtitle="Centralized IOC repository powering Phishing Detection, Malware Detection, and Adult/Restricted Content Detection."
      />

      {error && <div className="p-3 rounded-xl bg-[#C75B65]/15 border border-[#C75B65]/40 text-sm">{error}</div>}

      <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
        <StatTile label="Active Threat IOCs" value={summary?.total_active_iocs ?? 0} icon={<ShieldAlert className="w-4 h-4" />} />
        <StatTile label="Phishing Detections" value={summary?.detected_phishing_scans ?? 0} tone="crimson" />
        <StatTile label="Malware Detections" value={summary?.detected_malware_scans ?? 0} tone="crimson" />
        <StatTile label="Adult / Restricted Detections" value={summary?.detected_adult_restricted_scans ?? 0} />
      </div>

      <GlassCard className="p-5">
        <h2 className="font-editorial text-base font-semibold text-[#F1EDFF] mb-3">Register Threat Indicator (IOC)</h2>
        <form onSubmit={handleAddIOC} className="grid grid-cols-1 md:grid-cols-6 gap-3">
          <input
            type="text"
            value={indicator}
            onChange={(e) => setIndicator(e.target.value)}
            placeholder="domain, URL, or IP"
            className="glass-input rounded-xl px-3 py-2 text-sm md:col-span-2"
          />
          <select value={indType} onChange={(e) => setIndType(e.target.value)} className="glass-input rounded-xl px-3 py-2 text-sm">
            <option value="domain">Domain</option>
            <option value="url">URL</option>
            <option value="ip">IP</option>
          </select>
          <select value={threatType} onChange={(e) => setThreatType(e.target.value)} className="glass-input rounded-xl px-3 py-2 text-sm">
            <option value="phishing">Phishing</option>
            <option value="malware">Malware</option>
            <option value="ransomware">Ransomware</option>
            <option value="c2">Command & Control</option>
            <option value="scam">Scam / Fraud</option>
            <option value="adult">Adult Content</option>
          </select>
          <select value={severity} onChange={(e) => setSeverity(e.target.value)} className="glass-input rounded-xl px-3 py-2 text-sm">
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>
          <SilverButton type="submit">
            <Plus className="w-4 h-4" /> Add IOC
          </SilverButton>
        </form>
      </GlassCard>

      <GlassCard className="p-5">
        <div className="flex flex-col md:flex-row gap-3 mb-4">
          <input
            type="text"
            value={q}
            onChange={(e) => setQ(e.target.value)}
            placeholder="Search IOCs..."
            className="glass-input rounded-xl px-3.5 py-2 text-sm flex-1"
          />
          <select value={threatTypeFilter} onChange={(e) => setThreatTypeFilter(e.target.value)} className="glass-input rounded-xl px-3 py-2 text-sm">
            <option value="">All Threat Types</option>
            <option value="phishing">Phishing</option>
            <option value="malware">Malware</option>
            <option value="ransomware">Ransomware</option>
            <option value="adult">Adult</option>
          </select>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-sm text-left">
            <thead className="text-xs uppercase text-[#9F96B8] border-b border-[#8B5CF6]/20">
              <tr>
                <th className="py-2 pr-3">Indicator</th>
                <th className="py-2 pr-3">Type</th>
                <th className="py-2 pr-3">Threat</th>
                <th className="py-2 pr-3">Severity</th>
                <th className="py-2 pr-3">Source</th>
                <th className="py-2">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/[0.06]">
              {iocs.map((ioc) => (
                <tr key={ioc.id}>
                  <td className="py-2.5 pr-3 font-mono text-xs text-[#F1EDFF]">{ioc.indicator}</td>
                  <td className="py-2.5 pr-3 text-xs text-[#C4B5FD] uppercase">{ioc.indicator_type}</td>
                  <td className="py-2.5 pr-3 text-xs text-[#C75B65] uppercase">{ioc.threat_type}</td>
                  <td className="py-2.5 pr-3 text-xs text-[#C4B5FD]">{ioc.severity}</td>
                  <td className="py-2.5 pr-3 text-xs text-[#9F96B8]">{ioc.source}</td>
                  <td className="py-2.5">
                    <button onClick={() => handleDeleteIOC(ioc.id)} className="text-[#9F96B8] hover:text-[#C75B65]">
                      <Trash2 className="w-4 h-4" />
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </GlassCard>
    </div>
  );
};
