import React, { useCallback, useEffect, useState } from 'react';
import { Download, FileBarChart2 } from 'lucide-react';
import { apiRequest, downloadAuthenticatedFile } from '../lib/api';
import { GlassCard, PageHeader, SilverButton } from '../components/GlassUI';

export const ReportsPage: React.FC = () => {
  const [reports, setReports] = useState<any[]>([]);
  const [title, setTitle] = useState('Executive Threat Intelligence Report');
  const [scope, setScope] = useState<'consolidated' | 'individual' | 'bulk'>('consolidated');
  const [format, setFormat] = useState<'pdf' | 'xlsx' | 'csv' | 'json'>('pdf');
  const [targetId, setTargetId] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  const loadReports = useCallback(async () => {
    try {
      const res = await apiRequest('/reports');
      setReports(res);
    } catch (err: any) {
      setError(err.message);
    }
  }, []);

  useEffect(() => {
    loadReports();
  }, [loadReports]);

  const handleGenerate = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError('');
    try {
      const payload: any = { title, scope, format };
      if (scope === 'individual') payload.scan_id = Number(targetId);
      if (scope === 'bulk') payload.bulk_job_id = Number(targetId);
      const rep = await apiRequest('/reports/generate', {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      await downloadAuthenticatedFile(`/reports/${rep.id}/download`, `aegis_report_${rep.id}.${format}`);
      loadReports();
    } catch (err: any) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      <PageHeader
        title="Automated Report Center"
        subtitle="Generate executive and technical investigation reports in PDF, Excel XLSX, CSV, and JSON containing all 150 category statistics, domain/vendor telemetry, and completeness scores."
      />

      {error && <div className="p-3 rounded-xl bg-[#C75B65]/15 border border-[#C75B65]/40 text-sm">{error}</div>}

      <GlassCard ornate className="p-5">
        <h2 className="font-editorial text-base font-semibold text-[#F1EDFF] mb-3">Generate New Investigation Report</h2>
        <form onSubmit={handleGenerate} className="grid grid-cols-1 md:grid-cols-5 gap-3">
          <input
            value={title}
            onChange={(e) => setTitle(e.target.value)}
            placeholder="Report title"
            className="glass-input rounded-xl px-3 py-2.5 text-sm md:col-span-2"
          />
          <select value={scope} onChange={(e) => setScope(e.target.value as any)} className="glass-input rounded-xl px-3 py-2.5 text-sm">
            <option value="consolidated">Consolidated SOC</option>
            <option value="individual">Individual Scan ID</option>
            <option value="bulk">Bulk Job ID</option>
          </select>
          {scope !== 'consolidated' ? (
            <input
              type="number"
              required
              value={targetId}
              onChange={(e) => setTargetId(e.target.value)}
              placeholder={scope === 'individual' ? 'Scan ID' : 'Bulk Job ID'}
              className="glass-input rounded-xl px-3 py-2.5 text-sm"
            />
          ) : (
            <select value={format} onChange={(e) => setFormat(e.target.value as any)} className="glass-input rounded-xl px-3 py-2.5 text-sm">
              <option value="pdf">PDF Document</option>
              <option value="xlsx">Excel XLSX</option>
              <option value="csv">CSV Export</option>
              <option value="json">JSON Export</option>
            </select>
          )}
          <SilverButton type="submit" disabled={busy}>
            <FileBarChart2 className="w-4 h-4" /> {busy ? 'Generating...' : 'Generate & Download'}
          </SilverButton>
        </form>
        {scope !== 'consolidated' && (
          <div className="mt-3 flex gap-2 text-xs text-[#C4B5FD]">
            <span>Format:</span>
            {(['pdf', 'xlsx', 'csv', 'json'] as const).map((f) => (
              <button
                key={f}
                type="button"
                onClick={() => setFormat(f)}
                className={`px-2.5 py-1 rounded-lg border ${format === f ? 'border-[#C4B5FD]/50 bg-white/10' : 'border-[#8B5CF6]/20'}`}
              >
                {f.toUpperCase()}
              </button>
            ))}
          </div>
        )}
      </GlassCard>

      <GlassCard className="p-5">
        <h3 className="font-editorial text-base font-semibold text-[#F1EDFF] mb-3">Generated Reports Archive</h3>
        <div className="overflow-x-auto">
          <table className="w-full text-sm text-left">
            <thead className="text-xs uppercase text-[#9F96B8] border-b border-[#8B5CF6]/20">
              <tr>
                <th className="py-2 pr-3">ID</th>
                <th className="py-2 pr-3">Title</th>
                <th className="py-2 pr-3">Scope</th>
                <th className="py-2 pr-3">Format</th>
                <th className="py-2 pr-3">URLs</th>
                <th className="py-2 pr-3">Size</th>
                <th className="py-2">Download</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/[0.06]">
              {reports.map((r) => (
                <tr key={r.id}>
                  <td className="py-2.5 pr-3 text-[#9F96B8]">#{r.id}</td>
                  <td className="py-2.5 pr-3 text-[#F1EDFF] font-medium">{r.title}</td>
                  <td className="py-2.5 pr-3 text-xs uppercase text-[#C4B5FD]">{r.scope}</td>
                  <td className="py-2.5 pr-3 text-xs uppercase text-[#91B9A0]">{r.format}</td>
                  <td className="py-2.5 pr-3 text-xs text-[#C4B5FD]">{r.summary_stats?.total_urls_analyzed ?? 0}</td>
                  <td className="py-2.5 pr-3 text-xs text-[#9F96B8]">{(r.file_size_bytes / 1024).toFixed(1)} KB</td>
                  <td className="py-2.5">
                    <SilverButton
                      variant="ghost"
                      className="py-1 px-3 text-xs"
                      onClick={() => downloadAuthenticatedFile(`/reports/${r.id}/download`, `aegis_report_${r.id}.${r.format}`)}
                    >
                      <Download className="w-3.5 h-3.5" /> Download
                    </SilverButton>
                  </td>
                </tr>
              ))}
              {!reports.length && (
                <tr>
                  <td colSpan={7} className="py-6 text-center text-[#9F96B8]">
                    No reports generated yet.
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
