import React, { useCallback, useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Download, Search, Trash2 } from 'lucide-react';
import { apiRequest, downloadAuthenticatedFile } from '../lib/api';
import { GlassCard, PageHeader, SilverButton, VerdictBadge } from '../components/GlassUI';

export const HistoryPage: React.FC = () => {
  const navigate = useNavigate();
  const [items, setItems] = useState<any[]>([]);
  const [total, setTotal] = useState(0);
  const [q, setQ] = useState('');
  const [verdict, setVerdict] = useState('');
  const [blocked, setBlocked] = useState('');
  const [error, setError] = useState('');

  const loadHistory = useCallback(async () => {
    try {
      const params = new URLSearchParams();
      if (q.trim()) params.set('q', q.trim());
      if (verdict) params.set('verdict', verdict);
      if (blocked === 'true' || blocked === 'false') params.set('blocked', blocked);
      params.set('limit', '100');
      const res = await apiRequest(`/scans?${params.toString()}`);
      setItems(res.items || []);
      setTotal(res.total || 0);
    } catch (err: any) {
      setError(err.message);
    }
  }, [q, verdict, blocked]);

  useEffect(() => {
    loadHistory();
  }, [loadHistory]);

  const handleDelete = async (e: React.MouseEvent, id: number) => {
    e.stopPropagation();
    await apiRequest(`/scans/${id}`, { method: 'DELETE' });
    loadHistory();
  };

  const handleConsolidatedExport = async (fmt: 'csv' | 'xlsx' | 'pdf' | 'json') => {
    try {
      const rep = await apiRequest('/reports/generate', {
        method: 'POST',
        body: JSON.stringify({
          title: 'Consolidated Scan History Report',
          scope: 'consolidated',
          format: fmt,
        }),
      });
      await downloadAuthenticatedFile(`/reports/${rep.id}/download`, `aegis_history.${fmt}`);
    } catch (err: any) {
      setError(err.message);
    }
  };

  return (
    <div className="space-y-6">
      <PageHeader
        title="Scan History"
        subtitle={`Persistent database archive of analyzed URLs (${total} total records).`}
        actions={
          <div className="flex gap-2">
            {(['csv', 'xlsx', 'pdf'] as const).map((fmt) => (
              <SilverButton key={fmt} variant="ghost" onClick={() => handleConsolidatedExport(fmt)}>
                <Download className="w-3.5 h-3.5" /> Export {fmt.toUpperCase()}
              </SilverButton>
            ))}
          </div>
        }
      />

      {error && <div className="p-3 rounded-xl bg-[#C75B65]/15 border border-[#C75B65]/40 text-sm">{error}</div>}

      <GlassCard className="p-4">
        <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
          <div className="relative md:col-span-2">
            <Search className="w-4 h-4 text-[#9F96B8] absolute left-3.5 top-3" />
            <input
              type="text"
              value={q}
              onChange={(e) => setQ(e.target.value)}
              placeholder="Filter by URL or domain..."
              className="glass-input w-full rounded-xl pl-10 pr-3 py-2.5 text-sm"
            />
          </div>
          <select value={verdict} onChange={(e) => setVerdict(e.target.value)} className="glass-input rounded-xl px-3 py-2.5 text-sm">
            <option value="">All Verdicts</option>
            <option value="safe">Safe</option>
            <option value="suspicious">Suspicious</option>
            <option value="malicious">Malicious</option>
            <option value="unknown">Unknown</option>
          </select>
          <select value={blocked} onChange={(e) => setBlocked(e.target.value)} className="glass-input rounded-xl px-3 py-2.5 text-sm">
            <option value="">All Policy States</option>
            <option value="true">Blocked Only</option>
            <option value="false">Permitted Only</option>
          </select>
        </div>
      </GlassCard>

      <GlassCard className="p-5">
        <div className="overflow-x-auto">
          <table className="w-full text-sm text-left">
            <thead className="text-xs uppercase text-[#9F96B8] border-b border-[#8B5CF6]/20">
              <tr>
                <th className="py-2.5 pr-3">ID</th>
                <th className="py-2.5 pr-3">URL</th>
                <th className="py-2.5 pr-3">Verdict</th>
                <th className="py-2.5 pr-3">Risk</th>
                <th className="py-2.5 pr-3">Category</th>
                <th className="py-2.5 pr-3">Policy</th>
                <th className="py-2.5 pr-3">Duration</th>
                <th className="py-2.5">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/[0.06]">
              {items.map((s) => (
                <tr
                  key={s.id}
                  onClick={() => navigate(`/analyze?scanId=${s.id}`)}
                  className="hover:bg-white/[0.04] cursor-pointer transition"
                >
                  <td className="py-2.5 pr-3 text-[#9F96B8]">#{s.id}</td>
                  <td className="py-2.5 pr-3 max-w-sm truncate text-[#F1EDFF] font-medium">{s.normalized_url}</td>
                  <td className="py-2.5 pr-3"><VerdictBadge verdict={s.verdict_status} /></td>
                  <td className="py-2.5 pr-3 text-[#C4B5FD]">{s.risk_score}</td>
                  <td className="py-2.5 pr-3 text-[#C4B5FD]">{s.primary_category_name}</td>
                  <td className="py-2.5 pr-3">
                    {s.is_blocked ? (
                      <span className="text-xs text-[#C75B65]">Blocked</span>
                    ) : (
                      <span className="text-xs text-[#91B9A0]">Permitted</span>
                    )}
                  </td>
                  <td className="py-2.5 pr-3 text-xs text-[#9F96B8]">{s.scan_duration_ms} ms</td>
                  <td className="py-2.5">
                    <button
                      onClick={(e) => handleDelete(e, s.id)}
                      className="p-1.5 rounded-lg text-[#9F96B8] hover:text-[#C75B65] hover:bg-white/[0.06]"
                      title="Delete scan"
                    >
                      <Trash2 className="w-4 h-4" />
                    </button>
                  </td>
                </tr>
              ))}
              {!items.length && (
                <tr>
                  <td colSpan={8} className="py-8 text-center text-[#9F96B8]">
                    No scan history matches your filter.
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
