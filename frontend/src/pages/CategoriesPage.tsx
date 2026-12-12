import React, { useCallback, useEffect, useState } from 'react';
import { Plus, Search, Trash2 } from 'lucide-react';
import { apiRequest } from '../lib/api';
import { GlassCard, PageHeader, SilverButton } from '../components/GlassUI';

const GROUP_OPTIONS = [
  ['', 'All Groups (150 Categories)'],
  ['A', 'A. Security Threats (1-20)'],
  ['B', 'B. Fraud & Suspicious (21-40)'],
  ['C', 'C. Adult & Restricted (41-53)'],
  ['D', 'D. Communication & Social (54-63)'],
  ['E', 'E. E-Commerce & Business (64-78)'],
  ['F', 'F. Education & Government (79-89)'],
  ['G', 'G. Healthcare (90-96)'],
  ['H', 'H. Technology & Infrastructure (97-110)'],
  ['I', 'I. Media & Entertainment (111-122)'],
  ['J', 'J. Downloads & Distribution (123-130)'],
  ['K', 'K. Travel & Lifestyle (131-141)'],
  ['L', 'L. Additional Categories (142-150)'],
];

export const CategoriesPage: React.FC = () => {
  const [categories, setCategories] = useState<any[]>([]);
  const [rules, setRules] = useState<any[]>([]);
  const [q, setQ] = useState('');
  const [group, setGroup] = useState('');
  const [ruleName, setRuleName] = useState('');
  const [ruleCatId, setRuleCatId] = useState(1);
  const [ruleField, setRuleField] = useState('domain');
  const [rulePattern, setRulePattern] = useState('');
  const [newCatName, setNewCatName] = useState('');
  const [newCatGroup, setNewCatGroup] = useState('L');
  const [newCatDesc, setNewCatDesc] = useState('');
  const [newCatWeight, setNewCatWeight] = useState(15);
  const [notice, setNotice] = useState('');
  const [error, setError] = useState('');

  const loadData = useCallback(async () => {
    try {
      const params = new URLSearchParams();
      if (q.trim()) params.set('q', q.trim());
      if (group) params.set('group_code', group);
      const [catRes, ruleRes] = await Promise.all([
        apiRequest(`/categories?${params.toString()}`),
        apiRequest('/categories/rules'),
      ]);
      setCategories(catRes.categories || []);
      setRules(ruleRes || []);
    } catch (err: any) {
      setError(err.message);
    }
  }, [q, group]);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const handleCreateRule = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!ruleName.trim() || !rulePattern.trim()) return;
    setError('');
    setNotice('');
    try {
      await apiRequest('/categories/rules', {
        method: 'POST',
        body: JSON.stringify({
          category_id: Number(ruleCatId),
          rule_name: ruleName.trim(),
          match_field: ruleField,
          pattern: rulePattern.trim(),
          confidence_boost: 45,
        }),
      });
      setRuleName('');
      setRulePattern('');
      setNotice('Classification rule created.');
      loadData();
    } catch (err: any) {
      setError(err.message);
    }
  };

  const handleDeleteRule = async (id: number) => {
    setError('');
    try {
      await apiRequest(`/categories/rules/${id}`, { method: 'DELETE' });
      loadData();
    } catch (err: any) {
      setError(err.message);
    }
  };

  const handleCreateCategory = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newCatName.trim() || !newCatDesc.trim()) return;
    setError('');
    setNotice('');
    try {
      const grpOption = GROUP_OPTIONS.find(([code]) => code === newCatGroup);
      const grpLabel = grpOption ? grpOption[1].replace(/^[A-Z]\.\s*/, '').replace(/\s*\(.*\)$/, '') : 'Additional Categories';
      const created = await apiRequest('/categories', {
        method: 'POST',
        body: JSON.stringify({
          name: newCatName.trim(),
          group_code: newCatGroup,
          group_name: grpLabel,
          description: newCatDesc.trim(),
          risk_weight: Number(newCatWeight),
        }),
      });
      setNewCatName('');
      setNewCatDesc('');
      setNotice(`Registered category #${created.id}: ${created.name}`);
      loadData();
    } catch (err: any) {
      setError(err.message);
    }
  };

  return (
    <div className="space-y-6">
      <PageHeader
        title="150-Category URL Classification Engine"
        subtitle="Multi-evidence taxonomy across 12 security, compliance, and content groups with custom database classification rules."
      />

      {error && <div className="p-3 rounded-xl bg-[#C75B65]/15 border border-[#C75B65]/40 text-sm">{error}</div>}
      {notice && <div className="p-3 rounded-xl bg-[#91B9A0]/15 border border-[#91B9A0]/35 text-sm">{notice}</div>}

      <GlassCard className="p-4">
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          <div className="relative md:col-span-2">
            <Search className="w-4 h-4 text-[#9F96B8] absolute left-3.5 top-3" />
            <input
              type="text"
              value={q}
              onChange={(e) => setQ(e.target.value)}
              placeholder="Search 150 categories by name or description..."
              className="glass-input w-full rounded-xl pl-10 pr-3 py-2.5 text-sm"
            />
          </div>
          <select value={group} onChange={(e) => setGroup(e.target.value)} className="glass-input rounded-xl px-3 py-2.5 text-sm">
            {GROUP_OPTIONS.map(([val, label]) => (
              <option key={val} value={val}>
                {label}
              </option>
            ))}
          </select>
        </div>
      </GlassCard>

      {/* Custom Rule Builder */}
      <GlassCard className="p-5">
        <h2 className="font-editorial text-base font-semibold text-[#F1EDFF] mb-3">Custom Classification Rule Builder</h2>
        <form onSubmit={handleCreateRule} className="grid grid-cols-1 md:grid-cols-5 gap-3">
          <input
            type="text"
            value={ruleName}
            onChange={(e) => setRuleName(e.target.value)}
            placeholder="Rule name"
            className="glass-input rounded-xl px-3 py-2 text-sm"
          />
          <select value={ruleCatId} onChange={(e) => setRuleCatId(Number(e.target.value))} className="glass-input rounded-xl px-3 py-2 text-sm">
            {categories.map((c) => (
              <option key={c.id} value={c.id}>
                #{c.id} {c.name}
              </option>
            ))}
          </select>
          <select value={ruleField} onChange={(e) => setRuleField(e.target.value)} className="glass-input rounded-xl px-3 py-2 text-sm">
            <option value="domain">Domain contains</option>
            <option value="url">URL contains</option>
            <option value="tld">Exact TLD</option>
            <option value="metadata">Page Title/Meta</option>
            <option value="regex">Regex match</option>
          </select>
          <input
            type="text"
            value={rulePattern}
            onChange={(e) => setRulePattern(e.target.value)}
            placeholder="Pattern (e.g. login-verify)"
            className="glass-input rounded-xl px-3 py-2 text-sm"
          />
          <SilverButton type="submit">
            <Plus className="w-4 h-4" /> Add Rule
          </SilverButton>
        </form>

        {rules.length > 0 && (
          <div className="mt-4 flex flex-wrap gap-2">
            {rules.map((r) => (
              <div key={r.id} className="inline-flex items-center gap-2 px-3 py-1.5 rounded-xl bg-white/[0.04] border border-[#8B5CF6]/24 text-xs">
                <span className="text-[#F1EDFF] font-medium">{r.rule_name}</span>
                <span className="text-[#9F96B8]">
                  ({r.match_field}: {r.pattern}) → {r.category_name}
                </span>
                <button onClick={() => handleDeleteRule(r.id)} className="text-[#9F96B8] hover:text-[#C75B65]">
                  <Trash2 className="w-3.5 h-3.5" />
                </button>
              </div>
            ))}
          </div>
        )}
      </GlassCard>

      {/* Custom Category Creation (Admin) */}
      <GlassCard className="p-5">
        <h2 className="font-editorial text-base font-semibold text-[#F1EDFF] mb-3">Register Additional Taxonomy Category</h2>
        <form onSubmit={handleCreateCategory} className="grid grid-cols-1 md:grid-cols-5 gap-3">
          <input
            type="text"
            value={newCatName}
            onChange={(e) => setNewCatName(e.target.value)}
            placeholder="Category name"
            className="glass-input rounded-xl px-3 py-2 text-sm"
          />
          <select value={newCatGroup} onChange={(e) => setNewCatGroup(e.target.value)} className="glass-input rounded-xl px-3 py-2 text-sm">
            {GROUP_OPTIONS.filter(([v]) => v !== '').map(([val, label]) => (
              <option key={val} value={val}>{label}</option>
            ))}
          </select>
          <input
            type="text"
            value={newCatDesc}
            onChange={(e) => setNewCatDesc(e.target.value)}
            placeholder="Category description"
            className="glass-input rounded-xl px-3 py-2 text-sm md:col-span-2"
          />
          <div className="flex gap-2">
            <input
              type="number"
              min={0}
              max={100}
              value={newCatWeight}
              onChange={(e) => setNewCatWeight(Number(e.target.value))}
              className="glass-input rounded-xl px-3 py-2 text-sm w-20"
              title="Risk weight"
            />
            <SilverButton type="submit" className="flex-1">
              <Plus className="w-4 h-4" /> Add
            </SilverButton>
          </div>
        </form>
      </GlassCard>

      {/* Taxonomy Grid */}
      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
        {categories.map((c) => (
          <GlassCard key={c.id} className="p-4">
            <div className="flex items-start justify-between gap-2">
              <div>
                <div className="text-[11px] uppercase tracking-wider text-[#9F96B8]">
                  #{c.id} • {c.group_code}. {c.group_name}
                </div>
                <h3 className="text-base font-semibold text-[#F1EDFF] mt-0.5">{c.name}</h3>
              </div>
              <span
                className={`text-[11px] px-2 py-0.5 rounded-full border ${
                  c.is_threat
                    ? 'bg-[#C75B65]/15 text-[#C75B65] border-[#C75B65]/35'
                    : c.is_restricted
                      ? 'bg-amber-400/10 text-amber-200 border-amber-300/30'
                      : 'bg-[#91B9A0]/12 text-[#91B9A0] border-[#91B9A0]/25'
                }`}
              >
                {c.severity}
              </span>
            </div>
            <p className="mt-2 text-xs text-[#9F96B8] leading-relaxed">{c.description}</p>
            <div className="mt-3 pt-2 border-t border-[#8B5CF6]/20 flex items-center justify-between text-[11px] text-[#C4B5FD]">
              <span>Risk Weight: {c.risk_weight}</span>
              <span>Matched Scans: {c.matched_scans}</span>
            </div>
          </GlassCard>
        ))}
      </div>
    </div>
  );
};
