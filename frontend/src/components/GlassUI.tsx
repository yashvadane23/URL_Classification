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
        <h1 className="font-editorial text-2xl md:text-3xl font-bold tracking-tight text-[#F1EDFF]">
          {title}
        </h1>
        <p className="mt-1 text-sm text-[#C4B5FD]/80 max-w-2xl">{subtitle}</p>
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2.5">{actions}</div>}
    </div>
    <ArabicArchDivider className="mt-3 opacity-85" />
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
      ? 'border-[#91B9A0]/35'
      : tone === 'crimson'
        ? 'border-[#C75B65]/40'
        : 'border-[#8B5CF6]/25';
  const valueColor =
    tone === 'sage'
      ? 'text-[#91B9A0]'
      : tone === 'crimson'
        ? 'text-[#C75B65]'
        : tone === 'silver'
          ? 'text-[#C4B5FD]'
          : 'text-[#F1EDFF]';

  return (
    <div
      className={`glass-panel rounded-2xl p-4 border ${toneBorder} transition duration-200 hover:border-[#C4B5FD]/50 hover:shadow-[0_0_20px_rgba(139,92,246,0.18)]`}
    >
      <div className="flex items-start justify-between gap-2">
        <span className="text-xs uppercase tracking-wider text-[#C4B5FD]/75 font-medium">{label}</span>
        {icon && <span className="text-[#C4B5FD]/80">{icon}</span>}
      </div>
      <div className={`mt-2 text-2xl font-semibold tracking-tight ${valueColor}`}>{value}</div>
      {hint && <div className="mt-1 text-xs text-[#9F96B8] truncate">{hint}</div>}
    </div>
  );
};

export const VerdictBadge: React.FC<{ verdict: string }> = ({ verdict }) => {
  const v = (verdict || 'unknown').toLowerCase();
  let cls = 'bg-[#8B5CF6]/15 text-[#C4B5FD] border-[#8B5CF6]/35';
  if (v === 'safe' || v === 'clean') {
    cls = 'bg-[#91B9A0]/15 text-[#91B9A0] border-[#91B9A0]/35';
  } else if (v === 'malicious' || v === 'phishing' || v === 'malware') {
    cls = 'bg-[#C75B65]/20 text-[#F1EDFF] border-[#C75B65]/50';
  } else if (v === 'suspicious' || v === 'spam') {
    cls = 'bg-amber-400/12 text-amber-200 border-amber-300/35';
  } else if (v === 'not supported' || v === 'not configured' || v === 'api error' || v === 'rate limited') {
    cls = 'bg-[#211A35]/70 text-[#9F96B8] border-[#8B5CF6]/20';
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
    'inline-flex items-center justify-center gap-2 rounded-xl px-4 py-2 text-sm font-medium transition-all duration-200 disabled:opacity-45 disabled:cursor-not-allowed';
  const style =
    variant === 'primary'
      ? 'bg-[#8B5CF6] hover:bg-[#C4B5FD] hover:text-[#0D0B16] text-[#F1EDFF] border border-[#C4B5FD]/40 shadow-[0_0_18px_rgba(139,92,246,0.35)] hover:shadow-[0_0_24px_rgba(196,181,253,0.45)]'
      : variant === 'danger'
        ? 'bg-[#C75B65]/25 hover:bg-[#C75B65]/40 text-[#F1EDFF] border border-[#C75B65]/50'
        : 'bg-[#211A35]/70 hover:bg-[#8B5CF6]/20 text-[#F1EDFF] hover:text-[#C4B5FD] border border-[#8B5CF6]/30 hover:border-[#C4B5FD]/50';

  return (
    <button className={`${base} ${style} ${className}`} {...props}>
      {children}
    </button>
  );
};
