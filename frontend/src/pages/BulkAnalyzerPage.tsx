import React, { useCallback, useEffect, useRef, useState } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import {
  AlertCircle,
  CheckCircle2,
  ChevronLeft,
  ChevronRight,
  Download,
  FileSpreadsheet,
  Play,
  RefreshCw,
  Search,
  StopCircle,
  UploadCloud,
} from 'lucide-react';
import { apiRequest, downloadAuthenticatedFile } from '../lib/api';
import { GlassCard, PageHeader, SilverButton, StatTile, VerdictBadge } from '../components/GlassUI';

interface ValidationSummary {
  total_lines: number;
  empty_lines: number;
  total_submitted: number;
  valid_count: number;
  invalid_count: number;
  duplicate_count: number;
  invalid_preview?: { row: number; raw_url: string; reason: string }[];
  duplicate_preview?: { row: number; raw_url: string; normalized_url: string }[];
  filename?: string;
}

export const BulkAnalyzerPage: React.FC = () => {
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();

  const [title, setTitle] = useState('SOC Batch URL Investigation');
  const [rawText, setRawText] = useState('');
  const [textValidation, setTextValidation] = useState<ValidationSummary | null>(null);
  const [file, setFile] = useState<File | null>(null);
  const [fileValidation, setFileValidation] = useState<ValidationSummary | null>(null);
  const [liveNet, setLiveNet] = useState(true);

  const [jobs, setJobs] = useState<any[]>([]);
  const [selectedJobId, setSelectedJobId] = useState<number | null>(() => {
    const param = searchParams.get('jobId');
    return param && !isNaN(Number(param)) ? Number(param) : null;
  });
  const [selectedDetail, setSelectedDetail] = useState<any>(null);

  // Results search / filter / sort / pagination
  const [itemQuery, setItemQuery] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [verdictFilter, setVerdictFilter] = useState('');
  const [sortBy, setSortBy] = useState<'row_number' | 'risk_score' | 'status' | 'url'>('row_number');
  const [sortDir, setSortDir] = useState<'asc' | 'desc'>('asc');
  const [page, setPage] = useState(1);
  const pageSize = 25;

  const [submitting, setSubmitting] = useState(false);
  const [exportingFmt, setExportingFmt] = useState<string | null>(null);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const fetchJobDetail = useCallback(
    async (jobId: number) => {
      const params = new URLSearchParams({
        page: String(page),
        page_size: String(pageSize),
        sort_by: sortBy,
        sort_dir: sortDir,
      });
      if (itemQuery.trim()) params.set('q', itemQuery.trim());
      if (statusFilter) params.set('status', statusFilter);
      if (verdictFilter) params.set('verdict', verdictFilter);
      const detail = await apiRequest(`/bulk/jobs/${jobId}?${params.toString()}`);
      setSelectedDetail(detail);
      return detail;
    },
    [page, pageSize, sortBy, sortDir, itemQuery, statusFilter, verdictFilter],
  );

  const loadJobs = useCallback(async () => {
    try {
      const list = await apiRequest('/bulk/jobs');
      setJobs(list);
      const targetId = selectedJobId ?? (list.length ? list[0].id : null);
      if (targetId) {
        if (!selectedJobId) {
          setSelectedJobId(targetId);
          setSearchParams({ jobId: String(targetId) }, { replace: true });
        }
        await fetchJobDetail(targetId);
      }
    } catch (err: any) {
      setError(err.message || 'Failed to load bulk jobs');
    }
  }, [selectedJobId, fetchJobDetail, setSearchParams]);

  useEffect(() => {
    loadJobs();
  }, [loadJobs]);

  // Poll ONLY when any job in queue or selected job is actively queued/processing
  const hasActiveJob =
    jobs.some((j) => j.status === 'queued' || j.status === 'processing') ||
    selectedDetail?.job?.status === 'queued' ||
    selectedDetail?.job?.status === 'processing';

  useEffect(() => {
    if (!hasActiveJob) return;
    const timer = setInterval(() => {
      loadJobs();
    }, 1500);
    return () => clearInterval(timer);
  }, [hasActiveJob, loadJobs]);

  // Debounced server-side pre-validation for pasted text URLs
  useEffect(() => {
    if (!rawText.trim()) {
      setTextValidation(null);
      return;
    }
    const timer = setTimeout(async () => {
      try {
        const lines = rawText.split(/\r?\n/);
        const res = await apiRequest<ValidationSummary>('/bulk/validate', {
          method: 'POST',
          body: JSON.stringify({ urls: lines }),
        });
        setTextValidation(res);
      } catch {
        // Ignore transient validation errors while typing
      }
    }, 350);
    return () => clearTimeout(timer);
  }, [rawText]);

  const handleFileSelected = async (chosen: File | null) => {
    setFile(chosen);
    setFileValidation(null);
    setError('');
    if (!chosen) return;

    try {
      const form = new FormData();
      form.append('file', chosen);
      const res = await apiRequest<ValidationSummary>('/bulk/validate-file', {
        method: 'POST',
        body: form,
      });
      setFileValidation(res);
    } catch (err: any) {
      setFile(null);
      if (fileInputRef.current) fileInputRef.current.value = '';
      setError(err.message || 'Failed to parse uploaded file');
    }
  };

  const handleTextSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const urls = rawText.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
    if (!urls.length) {
      setError('Please enter at least one non-empty URL.');
      return;
    }
    setSubmitting(true);
    setError('');
    setNotice('');
    try {
      const job = await apiRequest('/bulk/submit', {
        method: 'POST',
        body: JSON.stringify({ title, urls, run_live_network: liveNet }),
      });
      setRawText('');
      setTextValidation(null);
      setSelectedJobId(job.id);
      setPage(1);
      setSearchParams({ jobId: String(job.id) }, { replace: true });
      setNotice(
        `Queued bulk job #${job.id}: ${job.total_items} submitted (${job.duplicate_count} duplicates skipped, ${job.failure_count} invalid).`,
      );
      await fetchJobDetail(job.id);
      loadJobs();
    } catch (err: any) {
      setError(err.message || 'Bulk submission failed');
    } finally {
      setSubmitting(false);
    }
  };

  const handleFileUpload = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!file) return;
    setSubmitting(true);
    setError('');
    setNotice('');
    try {
      const form = new FormData();
      form.append('file', file);
      form.append('title', title || `Import: ${file.name}`);
      form.append('run_live_network', String(liveNet));
      const job = await apiRequest('/bulk/upload', { method: 'POST', body: form });
      const fname = file.name;
      setFile(null);
      setFileValidation(null);
      if (fileInputRef.current) fileInputRef.current.value = '';
      setSelectedJobId(job.id);
      setPage(1);
      setSearchParams({ jobId: String(job.id) }, { replace: true });
      setNotice(
        `Uploaded ${fname} → job #${job.id} (${job.total_items} URLs, ${job.duplicate_count} duplicates, ${job.failure_count} invalid).`,
      );
      await fetchJobDetail(job.id);
      loadJobs();
    } catch (err: any) {
      setError(err.message || 'Bulk file upload failed');
    } finally {
      setSubmitting(false);
    }
  };

  const handleSelectJob = async (jobId: number) => {
    setError('');
    setSelectedJobId(jobId);
    setPage(1);
    setSearchParams({ jobId: String(jobId) }, { replace: true });
    try {
      await fetchJobDetail(jobId);
    } catch (err: any) {
      setError(err.message);
    }
  };

  const handleCancel = async (jobId: number) => {
    setError('');
    setNotice('');
    try {
      await apiRequest(`/bulk/jobs/${jobId}/cancel`, { method: 'POST' });
      setNotice(`Cancellation requested for job #${jobId}. Completed results are preserved.`);
      await loadJobs();
    } catch (err: any) {
      setError(err.message || 'Failed to cancel job');
    }
  };

  const handleRetry = async (jobId: number) => {
    setError('');
    setNotice('');
    try {
      await apiRequest(`/bulk/jobs/${jobId}/retry?run_live_network=${liveNet}`, { method: 'POST' });
      setNotice(`Re-queued failed/cancelled items in job #${jobId}.`);
      await loadJobs();
    } catch (err: any) {
      setError(err.message || 'Failed to retry job items');
    }
  };

  const handleBulkReport = async (jobId: number, fmt: 'pdf' | 'xlsx' | 'csv' | 'json') => {
    setError('');
    setExportingFmt(fmt);
    try {
      const rep = await apiRequest('/reports/generate', {
        method: 'POST',
        body: JSON.stringify({
          title: `Bulk Job #${jobId} Report`,
          scope: 'bulk',
          format: fmt,
          bulk_job_id: jobId,
        }),
      });
      await downloadAuthenticatedFile(`/reports/${rep.id}/download`, `aegis_bulk_${jobId}.${fmt}`);
      setNotice(`Downloaded ${fmt.toUpperCase()} report for Bulk Job #${jobId}.`);
    } catch (err: any) {
      setError(err.message || `Failed to export ${fmt.toUpperCase()} report`);
    } finally {
      setExportingFmt(null);
    }
  };

  const renderValidationBar = (val: ValidationSummary | null) => {
    if (!val) return null;
    return (
      <div className="p-3 rounded-xl bg-white/[0.03] border border-[#8B5CF6]/24 text-xs space-y-2">
        <div className="flex flex-wrap items-center gap-4">
          <span className="text-[#F1EDFF]">
            Total URLs: <strong>{val.total_submitted}</strong>
          </span>
          <span className="text-[#91B9A0]">
            Valid Unique: <strong>{val.valid_count}</strong>
          </span>
          <span className={val.invalid_count > 0 ? 'text-[#C75B65]' : 'text-[#9F96B8]'}>
            Invalid: <strong>{val.invalid_count}</strong>
          </span>
          <span className="text-[#C4B5FD]">
            Duplicates: <strong>{val.duplicate_count}</strong>
          </span>
          {val.empty_lines > 0 && (
            <span className="text-[#9F96B8]">Empty Lines Ignored: {val.empty_lines}</span>
          )}
        </div>
        {val.invalid_preview && val.invalid_preview.length > 0 && (
          <div className="text-[11px] text-[#C75B65] max-h-20 overflow-y-auto">
            {val.invalid_preview.slice(0, 5).map((inv) => (
              <div key={inv.row}>
                Line {inv.row}: "{inv.raw_url}" — {inv.reason}
              </div>
            ))}
          </div>
        )}
      </div>
    );
  };

  const job = selectedDetail?.job;
  const items = selectedDetail?.items || [];
  const totalPages = selectedDetail?.total_pages || 1;
  const totalMatched = selectedDetail?.total_items_matched ?? items.length;
  const retryableCount = items.filter((it: any) => it.status === 'failed' || it.status === 'cancelled').length;

  return (
    <div className="space-y-6">
      <PageHeader
        title="Bulk URL Analyzer"
        subtitle="Pre-validate, deduplicate, and process large URL batches from pasted lists, TXT, CSV, or XLSX files using controlled background workers."
      />

      {error && (
        <div className="p-3 rounded-xl bg-[#C75B65]/15 border border-[#C75B65]/40 text-sm flex items-center gap-2">
          <AlertCircle className="w-4 h-4 text-[#C75B65] shrink-0" />
          <span>{error}</span>
        </div>
      )}
      {notice && (
        <div className="p-3 rounded-xl bg-[#91B9A0]/15 border border-[#91B9A0]/35 text-sm flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 text-[#91B9A0] shrink-0" />
          <span>{notice}</span>
        </div>
      )}

      {/* Submission Cards */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <GlassCard ornate className="p-5">
          <h2 className="font-editorial text-lg font-semibold text-[#F1EDFF] mb-3">Paste URL Batch</h2>
          <form onSubmit={handleTextSubmit} className="space-y-3">
            <input
              type="text"
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              placeholder="Batch Title"
              className="glass-input w-full rounded-xl px-3.5 py-2.5 text-sm"
            />
            <textarea
              rows={6}
              value={rawText}
              onChange={(e) => setRawText(e.target.value)}
              placeholder={"https://github.com\nhttps://wikipedia.org\nhttp://paypa1-security.xyz"}
              className="glass-input w-full rounded-xl px-3.5 py-2.5 text-sm font-mono"
            />
            {renderValidationBar(textValidation)}
            <div className="flex flex-wrap items-center justify-between gap-2">
              <label className="inline-flex items-center gap-2 text-xs text-[#C4B5FD] cursor-pointer">
                <input type="checkbox" checked={liveNet} onChange={(e) => setLiveNet(e.target.checked)} />
                Run Live Network & Vendor Queries
              </label>
              <SilverButton type="submit" disabled={submitting || !rawText.trim()}>
                <Play className="w-4 h-4" /> {submitting ? 'Submitting...' : 'Queue Batch'}
              </SilverButton>
            </div>
          </form>
        </GlassCard>

        <GlassCard className="p-5">
          <h2 className="font-editorial text-lg font-semibold text-[#F1EDFF] mb-3">Import TXT / CSV / XLSX</h2>
          <form onSubmit={handleFileUpload} className="space-y-3">
            <label className="flex flex-col items-center justify-center border border-dashed border-[#C4B5FD]/30 rounded-2xl p-7 bg-white/[0.02] hover:bg-white/[0.04] cursor-pointer transition">
              <UploadCloud className="w-8 h-8 text-[#C4B5FD] mb-2" />
              <span className="text-sm text-[#F1EDFF]">{file ? file.name : 'Select .txt, .csv, or .xlsx file'}</span>
              <span className="text-xs text-[#9F96B8] mt-1">
                Automatically detects URL columns, ignores blank lines, and validates before processing
              </span>
              <input
                ref={fileInputRef}
                type="file"
                accept=".csv,.txt,.xlsx"
                className="hidden"
                onChange={(e) => handleFileSelected(e.target.files?.[0] || null)}
              />
            </label>
            {renderValidationBar(fileValidation)}
            <div className="flex justify-end">
              <SilverButton type="submit" disabled={!file || submitting}>
                <FileSpreadsheet className="w-4 h-4" /> {submitting ? 'Uploading...' : 'Upload & Start Background Job'}
              </SilverButton>
            </div>
          </form>
        </GlassCard>
      </div>

      {/* Queue & Detailed Inspector */}
      <div className="grid grid-cols-1 lg:grid-cols-4 gap-5">
        <GlassCard className="p-5">
          <div className="flex items-center justify-between mb-3">
            <h3 className="font-editorial text-base font-semibold text-[#F1EDFF]">Processing Queue</h3>
            <button onClick={loadJobs} className="text-[#9F96B8] hover:text-[#F1EDFF]" title="Refresh queue">
              <RefreshCw className={`w-4 h-4 ${hasActiveJob ? 'animate-spin' : ''}`} />
            </button>
          </div>
          <div className="space-y-2.5 max-h-[600px] overflow-y-auto">
            {jobs.map((j) => (
              <div
                key={j.id}
                onClick={() => handleSelectJob(j.id)}
                className={`p-3 rounded-xl border cursor-pointer transition ${
                  selectedJobId === j.id
                    ? 'bg-white/[0.08] border-[#C4B5FD]/40'
                    : 'bg-white/[0.03] border-[#8B5CF6]/20 hover:border-white/25'
                }`}
              >
                <div className="flex items-center justify-between text-xs font-medium text-[#F1EDFF]">
                  <span className="truncate">#{j.id} {j.title}</span>
                  <span className="uppercase text-[10px] text-[#C4B5FD]">{j.status}</span>
                </div>
                <div className="mt-2 h-1.5 rounded-full bg-white/10 overflow-hidden">
                  <div className="h-full bg-[#91B9A0] transition-all" style={{ width: `${j.progress_pct}%` }} />
                </div>
                <div className="mt-1.5 text-[11px] text-[#9F96B8]">
                  {j.processed_items}/{j.total_items} • {j.success_count} ok • {j.failure_count} err • {j.duplicate_count} dup
                </div>
              </div>
            ))}
            {!jobs.length && <div className="text-sm text-[#9F96B8]">No bulk jobs submitted yet.</div>}
          </div>
        </GlassCard>

        <GlassCard className="p-5 lg:col-span-3">
          {job ? (
            <div className="space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <h3 className="font-editorial text-lg font-semibold text-[#F1EDFF]">
                    Job #{job.id}: {job.title}
                  </h3>
                  <div className="text-xs text-[#9F96B8]">
                    Status: <span className="uppercase text-[#F1EDFF]">{job.status}</span> • Progress:{' '}
                    <span className="text-[#F1EDFF]">{job.progress_pct}%</span> • Source: {job.source_filename || job.source_type}
                  </div>
                </div>
                <div className="flex flex-wrap gap-2">
                  {(job.status === 'queued' || job.status === 'processing') && (
                    <SilverButton variant="danger" onClick={() => handleCancel(job.id)}>
                      <StopCircle className="w-4 h-4" /> Cancel
                    </SilverButton>
                  )}
                  {(job.failure_count > 0 || job.status === 'cancelled' || retryableCount > 0) &&
                    job.status !== 'processing' &&
                    job.status !== 'queued' && (
                      <SilverButton variant="ghost" onClick={() => handleRetry(job.id)}>
                        <RefreshCw className="w-3.5 h-3.5" /> Retry Failed / Cancelled
                      </SilverButton>
                    )}
                  {(['pdf', 'xlsx', 'csv', 'json'] as const).map((fmt) => (
                    <SilverButton
                      key={fmt}
                      variant="ghost"
                      disabled={exportingFmt === fmt}
                      onClick={() => handleBulkReport(job.id, fmt)}
                    >
                      <Download className="w-3.5 h-3.5" /> {exportingFmt === fmt ? '...' : fmt.toUpperCase()}
                    </SilverButton>
                  ))}
                </div>
              </div>

              {/* Job Metrics Strip */}
              <div className="grid grid-cols-2 md:grid-cols-5 gap-2.5">
                <StatTile label="Total" value={job.total_items} />
                <StatTile label="Completed" value={job.success_count} tone="sage" />
                <StatTile label="Failed" value={job.failure_count} tone={job.failure_count > 0 ? 'crimson' : 'neutral'} />
                <StatTile label="Duplicates" value={job.duplicate_count} />
                <StatTile label="Remaining" value={job.remaining_items ?? Math.max(0, job.total_items - job.processed_items)} />
              </div>

              {/* Search, Filter & Sort Controls */}
              <div className="grid grid-cols-1 md:grid-cols-5 gap-2.5">
                <div className="relative md:col-span-2">
                  <Search className="w-4 h-4 text-[#9F96B8] absolute left-3 top-2.5" />
                  <input
                    type="text"
                    value={itemQuery}
                    onChange={(e) => {
                      setItemQuery(e.target.value);
                      setPage(1);
                    }}
                    placeholder="Search URL or category..."
                    className="glass-input w-full rounded-xl pl-9 pr-3 py-2 text-xs"
                  />
                </div>
                <select
                  value={statusFilter}
                  onChange={(e) => {
                    setStatusFilter(e.target.value);
                    setPage(1);
                  }}
                  className="glass-input rounded-xl px-3 py-2 text-xs"
                >
                  <option value="">All Item States</option>
                  <option value="completed">Completed</option>
                  <option value="failed">Failed</option>
                  <option value="skipped_duplicate">Duplicate Skipped</option>
                  <option value="cancelled">Cancelled</option>
                  <option value="pending">Pending</option>
                </select>
                <select
                  value={verdictFilter}
                  onChange={(e) => {
                    setVerdictFilter(e.target.value);
                    setPage(1);
                  }}
                  className="glass-input rounded-xl px-3 py-2 text-xs"
                >
                  <option value="">All Verdicts</option>
                  <option value="safe">Safe</option>
                  <option value="suspicious">Suspicious</option>
                  <option value="malicious">Malicious</option>
                  <option value="unknown">Unknown</option>
                </select>
                <select
                  value={`${sortBy}:${sortDir}`}
                  onChange={(e) => {
                    const [sb, sd] = e.target.value.split(':') as any;
                    setSortBy(sb);
                    setSortDir(sd);
                    setPage(1);
                  }}
                  className="glass-input rounded-xl px-3 py-2 text-xs"
                >
                  <option value="row_number:asc">Row # (Asc)</option>
                  <option value="risk_score:desc">Risk Score (High→Low)</option>
                  <option value="risk_score:asc">Risk Score (Low→High)</option>
                  <option value="url:asc">URL (A→Z)</option>
                  <option value="status:asc">Status</option>
                </select>
              </div>

              {/* Detailed Results Table */}
              <div className="overflow-x-auto">
                <table className="w-full text-xs text-left">
                  <thead className="uppercase text-[#9F96B8] border-b border-[#8B5CF6]/20">
                    <tr>
                      <th className="py-2 pr-3">#</th>
                      <th className="py-2 pr-3">URL</th>
                      <th className="py-2 pr-3">Status</th>
                      <th className="py-2 pr-3">Category</th>
                      <th className="py-2 pr-3">Risk & Threat Level</th>
                      <th className="py-2 pr-3">Confidence</th>
                      <th className="py-2">Evidence / Error</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-white/[0.06]">
                    {items.map((it: any) => {
                      const sc = it.scan_summary;
                      return (
                        <tr
                          key={it.id}
                          onClick={() => it.scan_id && navigate(`/analyze?scanId=${it.scan_id}`)}
                          className={it.scan_id ? 'hover:bg-white/[0.04] cursor-pointer transition' : ''}
                        >
                          <td className="py-2.5 pr-3 text-[#9F96B8]">{it.row_number}</td>
                          <td className="py-2.5 pr-3 text-[#F1EDFF] max-w-[230px] truncate font-medium">
                            {it.normalized_url || it.raw_url}
                          </td>
                          <td className="py-2.5 pr-3">
                            {sc ? (
                              <VerdictBadge verdict={sc.verdict_status} />
                            ) : (
                              <span className="text-[#9F96B8]">{it.status}</span>
                            )}
                          </td>
                          <td className="py-2.5 pr-3 text-[#C4B5FD]">
                            {sc ? sc.primary_category_name : '-'}
                          </td>
                          <td className="py-2.5 pr-3 text-[#C4B5FD]">
                            {sc ? `${sc.risk_score}/100 (${sc.risk_level})` : '-'}
                          </td>
                          <td className="py-2.5 pr-3 text-[#C4B5FD]">
                            {sc ? `${sc.confidence_score}%` : '-'}
                          </td>
                          <td className="py-2.5 text-[#9F96B8] max-w-[260px] truncate">
                            {sc?.evidence?.length
                              ? sc.evidence.join(' • ')
                              : it.error_message || (it.status === 'skipped_duplicate' ? 'Duplicate skipped' : '-')}
                          </td>
                        </tr>
                      );
                    })}
                    {!items.length && (
                      <tr>
                        <td colSpan={7} className="py-6 text-center text-[#9F96B8]">
                          No items match the current filter.
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>

              {/* Pagination Footer */}
              <div className="flex items-center justify-between pt-2 border-t border-[#8B5CF6]/20 text-xs text-[#9F96B8]">
                <span>
                  Showing {items.length} of {totalMatched} matching items (Page {page} of {totalPages})
                </span>
                <div className="flex items-center gap-2">
                  <SilverButton
                    variant="ghost"
                    className="py-1 px-2.5 text-xs"
                    disabled={page <= 1}
                    onClick={() => setPage((p) => Math.max(1, p - 1))}
                  >
                    <ChevronLeft className="w-3.5 h-3.5" /> Prev
                  </SilverButton>
                  <SilverButton
                    variant="ghost"
                    className="py-1 px-2.5 text-xs"
                    disabled={page >= totalPages}
                    onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                  >
                    Next <ChevronRight className="w-3.5 h-3.5" />
                  </SilverButton>
                </div>
              </div>
            </div>
          ) : (
            <div className="h-64 flex items-center justify-center text-sm text-[#9F96B8]">
              Select a bulk job on the left or submit URLs above to inspect results and export reports.
            </div>
          )}
        </GlassCard>
      </div>
    </div>
  );
};
