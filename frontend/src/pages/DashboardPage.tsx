import React, { useCallback, useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Activity,
  Ban,
  CheckCircle2,
  Database,
  Globe2,
  HelpCircle,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import {
  Bar,
  BarChart,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { apiRequest } from '../lib/api';
import { GlassCard, PageHeader, SilverButton, StatTile, VerdictBadge } from '../components/GlassUI';

export const DashboardPage: React.FC = () => {
  const [data, setData] = useState<any>(null);
  const [quickUrl, setQuickUrl] = useState('');
  const [scanning, setScanning] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const navigate = useNavigate();

  const loadSummary = useCallback(async () => {
    try {
      const res = await apiRequest('/dashboard/summary');
      setData(res);
      setError('');
    } catch (err: any) {
      setError(err.message || 'Failed to load dashboard metrics');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadSummary();
    const timer = setInterval(loadSummary, 15000);
    return () => clearInterval(timer);
  }, [loadSummary]);

  const handleQuickScan = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!quickUrl.trim()) return;
    setScanning(true);
    try {
      const res = await apiRequest('/scans', {
        method: 'POST',
        body: JSON.stringify({ url: quickUrl.trim(), use_cache: true, run_live_network: true }),
      });
      navigate(`/analyze?scanId=${res.id}`);
    } catch (err: any) {
      setError(err.message);
    } finally {
      setScanning(false);
    }
  };

  if (loading && !data) {
    return (
      <div className="glass-panel rounded-2xl p-10 text-center text-[#9F96B8]">
        Loading live SOC telemetry...
      </div>
    );
  }

  const m = data?.metrics || {};
  const vo = data?.vendor_overview || {};
  const health = data?.system_health || {};

  return (
    <div className="space-y-6">
      <PageHeader
        title="Security Operations Command"
        subtitle="Real-time URL threat intelligence, 150-category classification telemetry, worldwide vendor consensus, and infrastructure health."
        actions={
          <SilverButton variant="ghost" onClick={loadSummary}>
            <RefreshCw className="w-4 h-4" /> Refresh Telemetry
          </SilverButton>
        }
      />

      {error && (
        <div className="p-3 rounded-xl bg-[#C75B65]/15 border border-[#C75B65]/40 text-sm text-[#F1EDFF]">
          {error}
        </div>
      )}

      {/* Quick Scan Launcher */}
      <GlassCard ornate className="p-5">
        <form onSubmit={handleQuickScan} className="flex flex-col md:flex-row gap-3 items-stretch md:items-center">
          <div className="relative flex-1">
            <Search className="w-4 h-4 text-[#9F96B8] absolute left-4 top-3.5" />
            <input
              type="text"
              value={quickUrl}
              onChange={(e) => setQuickUrl(e.target.value)}
              placeholder="Enter any URL or domain to inspect (e.g., https://github.com or http://paypa1-verify.xyz)..."
              className="glass-input w-full rounded-xl pl-11 pr-4 py-3 text-sm"
            />
          </div>
          <SilverButton type="submit" disabled={scanning} className="py-3 px-6">
            {scanning ? 'Analyzing...' : 'Run Intelligence Scan'}
          </SilverButton>
        </form>
      </GlassCard>

      {/* Primary KPI Grid */}
      <div className="grid grid-cols-2 md:grid-cols-4 xl:grid-cols-7 gap-3.5">
        <StatTile label="Total Analyzed" value={m.total_urls_analyzed ?? 0} icon={<Activity className="w-4 h-4" />} />
        <StatTile label="Safe URLs" value={m.safe_urls ?? 0} tone="sage" icon={<ShieldCheck className="w-4 h-4" />} />
        <StatTile label="Suspicious" value={m.suspicious_urls ?? 0} icon={<ShieldAlert className="w-4 h-4" />} />
        <StatTile label="Malicious" value={m.malicious_urls ?? 0} tone="crimson" icon={<ShieldAlert className="w-4 h-4" />} />
        <StatTile label="Unknown" value={m.unknown_urls ?? 0} icon={<HelpCircle className="w-4 h-4" />} />
        <StatTile label="Blocked URLs" value={m.blocked_urls ?? 0} tone="crimson" icon={<Ban className="w-4 h-4" />} />
        <StatTile label="Detection Rate" value={`${m.detection_rate_pct ?? 0}%`} tone="silver" icon={<Globe2 className="w-4 h-4" />} />
      </div>

      {/* Charts Row */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <GlassCard className="p-5">
          <h2 className="font-editorial text-lg font-semibold text-[#F1EDFF] mb-1">Verdict Distribution</h2>
          <p className="text-xs text-[#9F96B8] mb-4">Verified safe vs unknown, suspicious, and malicious verdicts</p>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={data?.verdict_distribution || []}
                  dataKey="value"
                  nameKey="name"
                  cx="50%"
                  cy="50%"
                  innerRadius={56}
                  outerRadius={88}
                  paddingAngle={4}
                >
                  {(data?.verdict_distribution || []).map((entry: any, idx: number) => (
                    <Cell key={idx} fill={entry.color} stroke="rgba(255,255,255,0.12)" />
                  ))}
                </Pie>
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#211A35',
                    border: '1px solid rgba(255,255,255,0.12)',
                    borderRadius: '12px',
                    color: '#F1EDFF',
                  }}
                />
              </PieChart>
            </ResponsiveContainer>
          </div>
          <div className="grid grid-cols-4 gap-2 text-center mt-2">
            {(data?.verdict_distribution || []).map((v: any) => (
              <div key={v.name} className="rounded-xl bg-white/[0.03] border border-[#8B5CF6]/20 py-2">
                <div className="text-xs text-[#9F96B8]">{v.name}</div>
                <div className="text-sm font-semibold text-[#F1EDFF]">{v.value}</div>
              </div>
            ))}
          </div>
        </GlassCard>

        <GlassCard className="p-5">
          <h2 className="font-editorial text-lg font-semibold text-[#F1EDFF] mb-1">Top Classification Categories</h2>
          <p className="text-xs text-[#9F96B8] mb-4">Distribution across the 150-category URL taxonomy</p>
          <div className="h-72">
            {data?.classification_distribution?.length ? (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={data.classification_distribution} layout="vertical" margin={{ left: 20, right: 20 }}>
                  <XAxis type="number" stroke="#9F96B8" fontSize={11} />
                  <YAxis type="category" dataKey="category_name" stroke="#C4B5FD" fontSize={11} width={140} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#211A35',
                      border: '1px solid rgba(255,255,255,0.12)',
                      borderRadius: '12px',
                      color: '#F1EDFF',
                    }}
                  />
                  <Bar dataKey="count" fill="#8B5CF6" radius={[0, 6, 6, 0]} />
                </BarChart>
              </ResponsiveContainer>
            ) : (
              <div className="h-full flex items-center justify-center text-sm text-[#9F96B8]">
                Run URL scans to populate category telemetry.
              </div>
            )}
          </div>
        </GlassCard>
      </div>

      {/* Worldwide Vendor & Infrastructure Health */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        <GlassCard className="p-5">
          <h3 className="font-editorial text-base font-semibold text-[#F1EDFF] mb-3">Worldwide Vendor Status</h3>
          <div className="space-y-2.5 text-sm">
            <div className="flex justify-between py-1.5 border-b border-[#8B5CF6]/20">
              <span className="text-[#9F96B8]">Registered Vendors</span>
              <span className="font-semibold text-[#F1EDFF]">{vo.total_registered ?? 0}</span>
            </div>
            <div className="flex justify-between py-1.5 border-b border-[#8B5CF6]/20">
              <span className="text-[#9F96B8]">Configured Integrations</span>
              <span className="font-semibold text-[#F1EDFF]">{vo.configured ?? 0}</span>
            </div>
            <div className="flex justify-between py-1.5 border-b border-[#8B5CF6]/20">
              <span className="text-[#9F96B8]">Active URL Providers</span>
              <span className="font-semibold text-[#91B9A0]">{vo.active_integrations ?? 0}</span>
            </div>
            <div className="flex justify-between py-1.5 border-b border-[#8B5CF6]/20">
              <span className="text-[#9F96B8]">Malicious Vendor Findings</span>
              <span className="font-semibold text-[#C75B65]">{vo.malicious_findings ?? 0}</span>
            </div>
            <div className="flex justify-between py-1.5">
              <span className="text-[#9F96B8]">Clean Vendor Findings</span>
              <span className="font-semibold text-[#91B9A0]">{vo.clean_findings ?? 0}</span>
            </div>
          </div>
        </GlassCard>

        <GlassCard className="p-5">
          <h3 className="font-editorial text-base font-semibold text-[#F1EDFF] mb-3">Infrastructure Health</h3>
          <div className="space-y-2.5 text-sm">
            <div className="flex items-center justify-between py-1.5 border-b border-[#8B5CF6]/20">
              <span className="text-[#9F96B8] flex items-center gap-2"><Database className="w-4 h-4" /> Database ({health.database?.dialect})</span>
              <VerdictBadge verdict={health.database?.connected ? 'Clean' : 'API Error'} />
            </div>
            <div className="flex items-center justify-between py-1.5 border-b border-[#8B5CF6]/20">
              <span className="text-[#9F96B8]">Redis Cache ({health.redis?.mode})</span>
              <VerdictBadge verdict={health.redis?.connected ? 'Clean' : 'Suspicious'} />
            </div>
            <div className="flex items-center justify-between py-1.5 border-b border-[#8B5CF6]/20">
              <span className="text-[#9F96B8]">Worker Queue</span>
              <span className="text-xs text-[#C4B5FD]">{health.worker_queue?.status} ({health.worker_queue?.active_jobs ?? 0} active)</span>
            </div>
            <div className="flex items-center justify-between py-1.5 border-b border-[#8B5CF6]/20">
              <span className="text-[#9F96B8]">Memory / CPU</span>
              <span className="text-xs text-[#F1EDFF]">{health.storage?.memory_used_pct}% RAM / {health.storage?.cpu_percent}% CPU</span>
            </div>
            <div className="flex items-center justify-between py-1.5">
              <span className="text-[#9F96B8]">Data Storage Used</span>
              <span className="text-xs text-[#F1EDFF]">{((health.storage?.data_dir_bytes || 0) / 1024).toFixed(1)} KB</span>
            </div>
          </div>
        </GlassCard>

        <GlassCard className="p-5">
          <h3 className="font-editorial text-base font-semibold text-[#F1EDFF] mb-3">Active & Recent Bulk Tasks</h3>
          {data?.active_jobs?.length ? (
            <div className="space-y-2.5">
              {data.active_jobs.map((j: any) => (
                <div
                  key={j.id}
                  onClick={() => navigate('/bulk')}
                  className="p-2.5 rounded-xl bg-white/[0.03] border border-[#8B5CF6]/20 hover:border-[#C4B5FD]/30 cursor-pointer transition"
                >
                  <div className="flex justify-between text-xs font-medium text-[#F1EDFF]">
                    <span className="truncate">{j.title}</span>
                    <span className="uppercase text-[#C4B5FD]">{j.status}</span>
                  </div>
                  <div className="mt-1 text-[11px] text-[#9F96B8]">
                    {j.processed_items}/{j.total_items} processed • {j.success_count} ok • {j.failure_count} failed
                  </div>
                </div>
              ))}
            </div>
          ) : (
            <div className="text-sm text-[#9F96B8]">No bulk processing jobs queued yet.</div>
          )}
        </GlassCard>
      </div>

      {/* Recent Scans Table */}
      <GlassCard className="p-5">
        <div className="flex items-center justify-between mb-4">
          <h2 className="font-editorial text-lg font-semibold text-[#F1EDFF]">Recent URL Investigations</h2>
          <SilverButton variant="ghost" onClick={() => navigate('/history')}>
            View Full History
          </SilverButton>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-sm text-left">
            <thead className="text-xs uppercase text-[#9F96B8] border-b border-[#8B5CF6]/20">
              <tr>
                <th className="py-2.5 pr-4">URL</th>
                <th className="py-2.5 pr-4">Verdict</th>
                <th className="py-2.5 pr-4">Risk Score</th>
                <th className="py-2.5 pr-4">Primary Category</th>
                <th className="py-2.5 pr-4">Policy</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/[0.06]">
              {(data?.recent_scans || []).map((s: any) => (
                <tr
                  key={s.id}
                  onClick={() => navigate(`/analyze?scanId=${s.id}`)}
                  className="hover:bg-white/[0.04] cursor-pointer transition"
                >
                  <td className="py-3 pr-4 max-w-md truncate text-[#F1EDFF] font-medium">{s.normalized_url}</td>
                  <td className="py-3 pr-4"><VerdictBadge verdict={s.verdict_status} /></td>
                  <td className="py-3 pr-4 text-[#C4B5FD]">{s.risk_score} / 100</td>
                  <td className="py-3 pr-4 text-[#C4B5FD]">{s.primary_category}</td>
                  <td className="py-3 pr-4">
                    {s.is_blocked ? (
                      <span className="text-xs text-[#C75B65] font-medium">Blocked</span>
                    ) : (
                      <span className="text-xs text-[#91B9A0]">Permitted</span>
                    )}
                  </td>
                </tr>
              ))}
              {!data?.recent_scans?.length && (
                <tr>
                  <td colSpan={5} className="py-6 text-center text-[#9F96B8]">
                    No scans recorded yet. Submit a URL above to begin.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </GlassCard>
    </div>
  );
};
