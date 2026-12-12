import React, { useState } from 'react';
import { NavLink, Outlet, useNavigate } from 'react-router-dom';
import {
  Activity,
  AlertTriangle,
  Ban,
  CheckCircle2,
  Database,
  FileBarChart2,
  Globe2,
  History,
  KeyRound,
  Layers,
  LayoutDashboard,
  Lock,
  LogOut,
  Menu,
  Network,
  Search,
  ServerCog,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Sliders,
  UploadCloud,
  Users,
  X,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { ArabicOctagonCrest } from './ArabicOrnaments';

interface NavSection {
  title: string;
  items: { to: string; label: string; icon: React.ReactNode; adminOnly?: boolean }[];
}

const NAV_SECTIONS: NavSection[] = [
  {
    title: 'Operations & Analysis',
    items: [
      { to: '/', label: 'Security Dashboard', icon: <LayoutDashboard className="w-4 h-4" /> },
      { to: '/analyze', label: 'Single URL Analyzer', icon: <Search className="w-4 h-4" /> },
      { to: '/bulk', label: 'Bulk URL Analyzer', icon: <UploadCloud className="w-4 h-4" /> },
      { to: '/history', label: 'Scan History', icon: <History className="w-4 h-4" /> },
    ],
  },
  {
    title: 'Intelligence Engines',
    items: [
      { to: '/categories', label: '150-Category Engine', icon: <Layers className="w-4 h-4" /> },
      { to: '/vendors', label: 'Worldwide Vendors', icon: <Globe2 className="w-4 h-4" /> },
      { to: '/threats', label: 'Threat Intel Center', icon: <ShieldAlert className="w-4 h-4" /> },
      { to: '/domain-ip', label: 'Domain, IP, DNS & SSL', icon: <Network className="w-4 h-4" /> },
    ],
  },
  {
    title: 'Protection & Reporting',
    items: [
      { to: '/blocking', label: 'URL Blocking Engine', icon: <Ban className="w-4 h-4" /> },
      { to: '/reports', label: 'Automated Reports', icon: <FileBarChart2 className="w-4 h-4" /> },
    ],
  },
  {
    title: 'Platform & Governance',
    items: [
      { to: '/api-management', label: 'API Management', icon: <KeyRound className="w-4 h-4" /> },
      { to: '/health', label: 'System Health Monitor', icon: <Activity className="w-4 h-4" /> },
      { to: '/rules-limits', label: 'Rules & Limits', icon: <Sliders className="w-4 h-4" /> },
      { to: '/users', label: 'User Management', icon: <Users className="w-4 h-4" />, adminOnly: true },
      { to: '/audit-logs', label: 'Audit Logs', icon: <Database className="w-4 h-4" />, adminOnly: true },
      { to: '/settings', label: 'App Settings', icon: <Settings className="w-4 h-4" /> },
    ],
  },
];

export const Layout: React.FC = () => {
  const { user, logout } = useAuth();
  const navigate = useNavigate();
  const [mobileOpen, setMobileOpen] = useState(false);

  const handleLogout = async () => {
    await logout();
    navigate('/login');
  };

  const renderSidebarBody = () => (
    <div className="flex flex-col h-full bg-[#211A35]/85">
      <div className="px-4 pt-5 pb-4 border-b border-[#8B5CF6]/25 flex items-center gap-3">
        <ArabicOctagonCrest className="w-9 h-9 shrink-0" />
        <div className="min-w-0">
          <div className="font-brand text-base font-bold text-[#F1EDFF] tracking-widest truncate">
            THREATCHECK
          </div>
          <div className="text-[11px] uppercase tracking-[0.14em] text-[#C4B5FD]/75">
            Threat Intelligence
          </div>
        </div>
      </div>

      <nav className="flex-1 overflow-y-auto px-3 py-4 space-y-5">
        {NAV_SECTIONS.map((sec) => {
          const visibleItems = sec.items.filter((it) => !it.adminOnly || user?.role === 'admin');
          if (!visibleItems.length) return null;
          return (
            <div key={sec.title}>
              <div className="px-3 mb-2 text-[10px] font-semibold uppercase tracking-[0.18em] text-[#C4B5FD]/60">
                {sec.title}
              </div>
              <div className="space-y-1">
                {visibleItems.map((item) => (
                  <NavLink
                    key={item.to}
                    to={item.to}
                    end={item.to === '/'}
                    onClick={() => setMobileOpen(false)}
                    className={({ isActive }) =>
                      `flex items-center gap-3 px-3 py-2 rounded-xl text-sm transition-all duration-200 ${
                        isActive
                          ? 'bg-[#8B5CF6]/25 text-[#F1EDFF] border border-[#8B5CF6]/55 shadow-[0_0_16px_rgba(139,92,246,0.22)]'
                          : 'text-[#C4B5FD]/75 hover:text-[#F1EDFF] hover:bg-[#8B5CF6]/12 hover:border-[#C4B5FD]/30 border border-transparent'
                      }`
                    }
                  >
                    {item.icon}
                    <span className="truncate">{item.label}</span>
                  </NavLink>
                ))}
              </div>
            </div>
          );
        })}
      </nav>

      <div className="p-3 border-t border-[#8B5CF6]/25">
        <div className="glass-panel rounded-xl p-3 flex items-center justify-between gap-2">
          <div className="min-w-0">
            <div className="text-xs font-semibold text-[#F1EDFF] truncate">{user?.full_name || user?.username}</div>
            <div className="text-[11px] text-[#C4B5FD]/75 flex items-center gap-1.5">
              <span className="inline-block w-1.5 h-1.5 rounded-full bg-[#8B5CF6]" />
              <span className="uppercase tracking-wider">{user?.role}</span>
            </div>
          </div>
          <button
            onClick={handleLogout}
            title="Sign out"
            className="p-2 rounded-lg text-[#C4B5FD]/75 hover:text-[#C75B65] hover:bg-[#8B5CF6]/15 transition"
          >
            <LogOut className="w-4 h-4" />
          </button>
        </div>
      </div>
    </div>
  );

  return (
    <div className="min-h-screen aegis-ambient-bg flex">
      {/* Desktop Floating Deep Purple Sidebar */}
      <aside className="hidden lg:block w-72 shrink-0 p-4">
        <div className="glass-panel-elevated rounded-2xl h-[calc(100vh-2rem)] sticky top-4 overflow-hidden">
          {renderSidebarBody()}
        </div>
      </aside>

      {/* Mobile Drawer */}
      {mobileOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div className="fixed inset-0 bg-[#0D0B16]/80 backdrop-blur-sm" onClick={() => setMobileOpen(false)} />
          <div className="relative z-10 w-72 max-w-[85vw] glass-panel-elevated h-full">
            <button
              onClick={() => setMobileOpen(false)}
              className="absolute top-4 right-4 p-1.5 rounded-lg text-[#C4B5FD] hover:text-[#F1EDFF]"
            >
              <X className="w-5 h-5" />
            </button>
            {renderSidebarBody()}
          </div>
        </div>
      )}

      {/* Main Content */}
      <div className="flex-1 min-w-0 flex flex-col">
        <header className="lg:hidden sticky top-0 z-30 glass-panel-elevated border-b border-[#8B5CF6]/25 px-4 py-3 flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <ArabicOctagonCrest className="w-7 h-7" />
            <span className="font-brand font-bold text-sm text-[#F1EDFF] tracking-widest">THREATCHECK</span>
          </div>
          <button
            onClick={() => setMobileOpen(true)}
            className="p-2 rounded-xl bg-[#211A35] border border-[#8B5CF6]/35 text-[#C4B5FD]"
          >
            <Menu className="w-5 h-5" />
          </button>
        </header>

        <main className="flex-1 p-4 md:p-6 lg:p-8 max-w-[1600px] w-full mx-auto">
          <Outlet />
        </main>
      </div>
    </div>
  );
};
