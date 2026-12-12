import React from 'react';
import { motion } from 'framer-motion';
import { ArabicArchDivider, ArabicCornerFiligree } from './ArabicOrnaments';

export const GlassCard: React.FC<{
  children: React.ReactNode;
  className?: string;
  ornate?: boolean;
}> = ({ children, className = '', ornate = false }) => (
  <motion.div
    initial={{ opacity: 0, y: 10 }}
    animate={{ opacity: 1, y: 0 }}
    transition={{ duration: 0.25 }}
    className={`glass-panel rounded-2xl overflow-hidden ${className}`}
  >
    {ornate && <ArabicCornerFiligree className="absolute top-0 right-0 w-36 h-36 opacity-75" />}
    <div className="relative z-10">{children}</div>
  </motion.div>
);

export const PageHeader: React.FC<{
  title: string;
  subtitle: string;
  actions?: React.ReactNode;
}> = ({ title, subtitle, actions }) => (
  <div className="mb-6">
    <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
      <div>
        <h1 className="font-editorial text-2xl md:text-3xl font-bold tracking-tight text-[#E5E7EB]">
          {title}
        </h1>
        <p className="mt-1 text-sm text-[#9299A3] max-w-2xl">{subtitle}</p>
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2.5">{actions}</div>}
    </div>
    <ArabicArchDivider className="mt-3 opacity-80" />
  </div>
);

export const StatTile: React.FC<{
  label: string;
  value: string | number;
  hint?: string;
  tone?: 'neutral' | 'sage' | 'crimson' | 'silver';
  icon?: React.ReactNode;
}> = ({ label, value, hint, tone = 'neutral', icon }) => {
  const toneBorder =
    tone === 'sage'
      ? 'border-[#91B9A0]/25'
      : tone === 'crimson'
        ? 'border-[#C75B65]/30'
        : 'border-white/12';
  const valueColor =
    tone === 'sage'
      ? 'text-[#91B9A0]'
      : tone === 'crimson'
        ? 'text-[#C75B65]'
        : 'text-[#E5E7EB]';

  return (
    <div className={`glass-panel rounded-2xl p-4 border ${toneBorder} transition hover:border-[#C8CDD4]/30`}>
      <div className="flex items-start justify-between gap-2">
        <span className="text-xs uppercase tracking-wider text-[#9299A3] font-medium">{label}</span>
        {icon && <span className="text-[#C8CDD4]/70">{icon}</span>}
      </div>
      <div className={`mt-2 text-2xl font-semibold tracking-tight ${valueColor}`}>{value}</div>
      {hint && <div className="mt-1 text-xs text-[#9299A3] truncate">{hint}</div>}
    </div>
  );
};

export const VerdictBadge: React.FC<{ verdict: string }> = ({ verdict }) => {
  const v = (verdict || 'unknown').toLowerCase();
  let cls = 'bg-[#9299A3]/15 text-[#C8CDD4] border-[#9299A3]/30';
  if (v === 'safe' || v === 'clean') {
    cls = 'bg-[#91B9A0]/15 text-[#91B9A0] border-[#91B9A0]/35';
  } else if (v === 'malicious' || v === 'phishing' || v === 'malware') {
    cls = 'bg-[#C75B65]/18 text-[#C75B65] border-[#C75B65]/40';
  } else if (v === 'suspicious' || v === 'spam') {
    cls = 'bg-amber-400/10 text-amber-200 border-amber-300/30';
  } else if (v === 'not supported' || v === 'not configured' || v === 'api error' || v === 'rate limited') {
    cls = 'bg-white/[0.04] text-[#9299A3] border-white/10';
  }
  return (
    <span className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-medium border capitalize ${cls}`}>
      {verdict}
    </span>
  );
};

export const SilverButton: React.FC<
  React.ButtonHTMLAttributes<HTMLButtonElement> & { variant?: 'primary' | 'ghost' | 'danger' }
> = ({ variant = 'primary', className = '', children, ...props }) => {
  const base =
    'inline-flex items-center justify-center gap-2 rounded-xl px-4 py-2 text-sm font-medium transition disabled:opacity-45 disabled:cursor-not-allowed';
  const style =
    variant === 'primary'
      ? 'bg-gradient-to-r from-[#C8CDD4]/25 to-[#E5E7EB]/15 hover:from-[#C8CDD4]/35 hover:to-[#E5E7EB]/25 text-[#E5E7EB] border border-[#C8CDD4]/35 shadow-glass-sm'
      : variant === 'danger'
        ? 'bg-[#C75B65]/20 hover:bg-[#C75B65]/30 text-[#E5E7EB] border border-[#C75B65]/45'
        : 'bg-white/[0.04] hover:bg-white/[0.09] text-[#C8CDD4] border border-white/12';

  return (
    <button className={`${base} ${style} ${className}`} {...props}>
      {children}
    </button>
  );
};
