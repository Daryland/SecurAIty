// SecurAIty — Main React Application
// Tauri desktop app: tray icon + dashboard

import React, { useState, useEffect } from 'react';
import { invoke } from '@tauri-apps/api/core';
import { listen } from '@tauri-apps/api/event';
import Dashboard from './components/Dashboard';
import AlertFeed from './components/AlertFeed';
import ScanPanel from './components/ScanPanel';
import Settings from './components/Settings';
import ThreatIntel from './components/ThreatIntel';
export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
export type Tab = 'dashboard' | 'alerts' | 'scan' | 'intel' | 'settings';

interface UpdateInfo { version: string; body: string }
interface DownloadAlert { path: string; filename: string; ext: string; size_bytes: number }

function formatBytes(n: number) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}

export interface Alert {
  id: string;
  timestamp: string;
  severity: Severity;
  event_type: string;
  description: string;
  score: number;
  pid?: number;
  process?: string;
  path?: string;
  network_dest?: string;
  action_taken: string;
  hostname: string;
  username?: string;
  yara_matches: string[];
  ioc_matches: string[];
}

export interface AgentStats {
  total_events: number;
  threat_events: number;
  blocked_events: number;
  uptime_seconds: number;
  ram_mb: number;
  cpu_percent: number;
  tier: string;
  version: string;
}

const SEVERITY_COLORS: Record<Severity, string> = {
  CRITICAL: 'bg-red-600 text-white',
  HIGH:     'bg-orange-500 text-white',
  MEDIUM:   'bg-yellow-400 text-black',
  LOW:      'bg-blue-400 text-white',
};

export default function App() {
  const [tab, setTab] = useState<Tab>('dashboard');
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [stats, setStats] = useState<AgentStats | null>(null);
  const [connected, setConnected] = useState(false);

  // Update banner state
  const [updateInfo, setUpdateInfo] = useState<UpdateInfo | null>(null);
  const [updateProgress, setUpdateProgress] = useState<number | null>(null);
  const [updateDone, setUpdateDone] = useState(false);

  // Download alert queue (show one at a time)
  const [downloadQueue, setDownloadQueue] = useState<DownloadAlert[]>([]);
  const downloadAlert = downloadQueue[0] ?? null;
  const dismissDownloadAlert = () => setDownloadQueue(q => q.slice(1));

  // Connect to agent on mount
  useEffect(() => {
    connectAgent();

    const unlistenAlert = listen<Alert>('securaity://alert', (event) => {
      setAlerts(prev => [event.payload, ...prev].slice(0, 500));
    });

    const unlistenUpdate = listen<UpdateInfo>('securaity://update-available', (event) => {
      setUpdateInfo(event.payload);
      setUpdateDone(false);
      setUpdateProgress(null);
    });

    const unlistenProgress = listen<number>('securaity://update-progress', (event) => {
      setUpdateProgress(event.payload);
    });

    const unlistenDone = listen<void>('securaity://update-done', () => {
      setUpdateDone(true);
      setUpdateProgress(null);
    });

    const unlistenDownload = listen<DownloadAlert>('securaity://download-alert', (event) => {
      setDownloadQueue(q => [...q, event.payload]);
    });

    return () => {
      unlistenAlert.then(f => f());
      unlistenUpdate.then(f => f());
      unlistenProgress.then(f => f());
      unlistenDone.then(f => f());
      unlistenDownload.then(f => f());
    };
  }, []);

  const connectAgent = async () => {
    try {
      const version = await invoke<string>('get_version');
      setConnected(true);
      await refreshStats();
      await loadRecentAlerts();
    } catch (e) {
      console.error('Agent connection failed:', e);
      setConnected(false);
      // Retry in 5s
      setTimeout(connectAgent, 5000);
    }
  };

  const refreshStats = async () => {
    try {
      const s = await invoke<AgentStats>('get_stats');
      setStats(s);
    } catch (e) {
      console.error('Stats fetch failed:', e);
    }
  };

  const loadRecentAlerts = async () => {
    try {
      const recent = await invoke<Alert[]>('get_recent_alerts', { limit: 100 });
      setAlerts(recent);
    } catch (e) {
      console.error('Alerts fetch failed:', e);
    }
  };

  // Refresh stats every 5s
  useEffect(() => {
    const interval = setInterval(refreshStats, 5000);
    return () => clearInterval(interval);
  }, []);

  const criticalCount = alerts.filter(a => a.severity === 'CRITICAL').length;

  return (
    <div className="h-screen bg-gray-950 text-gray-100 flex flex-col font-mono">
      {/* Header */}
      <header className="bg-gray-900 border-b border-gray-700 px-4 py-3 flex items-center justify-between">
        <div className="flex items-center gap-3">
          <div className="w-8 h-8 bg-blue-600 rounded flex items-center justify-center text-sm font-bold">S</div>
          <span className="text-white font-semibold tracking-wide">SecurAIty EDR</span>
          {stats && (
            <span className="text-xs text-gray-400 bg-gray-800 px-2 py-0.5 rounded">
              {stats.tier} — v{stats.version}
            </span>
          )}
        </div>

        <div className="flex items-center gap-4">
          {/* Agent status */}
          <div className="flex items-center gap-1.5 text-xs">
            <div className={`w-2 h-2 rounded-full ${connected ? 'bg-green-400 animate-pulse' : 'bg-red-500'}`} />
            <span className="text-gray-400">{connected ? 'Agent running' : 'Disconnected'}</span>
          </div>

          {/* Resource usage */}
          {stats && (
            <div className="flex gap-3 text-xs text-gray-400">
              <span>RAM: <span className="text-green-400">{stats.ram_mb.toFixed(1)}MB</span></span>
              <span>CPU: <span className="text-green-400">{stats.cpu_percent.toFixed(1)}%</span></span>
            </div>
          )}

          {/* Update available banner */}
          {updateInfo && (
            <div className="flex items-center gap-2 text-xs bg-yellow-900/50 border border-yellow-600/70 px-3 py-1 rounded">
              <span className="text-yellow-300">
                {updateDone
                  ? 'Restart to apply update'
                  : updateProgress !== null
                  ? `Downloading... ${updateProgress}%`
                  : `v${updateInfo.version} available`}
              </span>
              {!updateDone && updateProgress === null && (
                <button
                  onClick={() => invoke('install_update').catch(console.error)}
                  className="bg-yellow-600 hover:bg-yellow-500 text-white px-2 py-0.5 rounded transition-colors"
                >
                  Install
                </button>
              )}
            </div>
          )}

          {/* Critical alert count */}
          {criticalCount > 0 && (
            <div className="bg-red-600 text-white text-xs px-2 py-1 rounded-full font-bold animate-pulse">
              {criticalCount} CRITICAL
            </div>
          )}
        </div>
      </header>

      {/* Navigation */}
      <nav className="bg-gray-900 border-b border-gray-800 flex">
        {(['dashboard', 'alerts', 'scan', 'intel', 'settings'] as Tab[]).map(t => (
          <button
            key={t}
            onClick={() => setTab(t)}
            className={`px-5 py-2.5 text-sm capitalize transition-colors
              ${tab === t
                ? 'text-blue-400 border-b-2 border-blue-400 bg-gray-800'
                : 'text-gray-400 hover:text-gray-200 hover:bg-gray-800'
              }`}
          >
            {t}
            {t === 'alerts' && alerts.length > 0 && (
              <span className="ml-2 bg-gray-700 text-gray-300 text-xs px-1.5 py-0.5 rounded-full">
                {alerts.length}
              </span>
            )}
          </button>
        ))}
      </nav>

      {/* Main content */}
      <main className="flex-1 overflow-hidden">
        {tab === 'dashboard' && <Dashboard stats={stats} alerts={alerts} />}
        {tab === 'alerts' && (
          <AlertFeed
            alerts={alerts}
            severityColors={SEVERITY_COLORS}
            onRefresh={loadRecentAlerts}
          />
        )}
        {tab === 'scan' && <ScanPanel />}
        {tab === 'intel' && <ThreatIntel />}
        {tab === 'settings' && <Settings />}
      </main>

      {/* Download alert modal — full-screen overlay */}
      {downloadAlert && (
        <div className="fixed inset-0 z-50 bg-black/75 flex items-center justify-center">
          <div className="bg-gray-900 border border-orange-600 rounded-lg p-6 w-[480px] shadow-2xl space-y-4">
            {/* Header */}
            <div className="flex items-start gap-3">
              <div className="text-3xl text-orange-400 leading-none mt-0.5">&#9888;</div>
              <div>
                <div className="text-white font-semibold text-base">Dangerous Download Detected</div>
                <div className="text-xs text-gray-400 mt-0.5">
                  SecurAIty intercepted this file — choose how to handle it
                </div>
              </div>
            </div>

            {/* File info */}
            <div className="bg-gray-800 rounded p-3 font-mono space-y-1">
              <div className="text-gray-100 text-sm truncate">{downloadAlert.filename}</div>
              <div className="text-gray-500 text-xs truncate">{downloadAlert.path}</div>
              <div className="text-gray-500 text-xs">
                <span className="text-orange-400 font-semibold">.{downloadAlert.ext.toUpperCase()}</span>
                {' · '}{formatBytes(downloadAlert.size_bytes)}
              </div>
            </div>

            <p className="text-sm text-orange-200/80">
              This file type can execute arbitrary code on your system.
            </p>

            {/* Actions */}
            <div className="flex gap-2 pt-1">
              <button
                onClick={() => {
                  invoke('quarantine_download', { path: downloadAlert.path }).catch(console.error);
                  dismissDownloadAlert();
                }}
                className="flex-1 bg-orange-700 hover:bg-orange-600 text-white text-sm py-2 rounded transition-colors font-medium"
              >
                Quarantine
              </button>
              <button
                onClick={() => {
                  invoke('delete_download', { path: downloadAlert.path }).catch(console.error);
                  dismissDownloadAlert();
                }}
                className="flex-1 bg-red-800 hover:bg-red-700 text-white text-sm py-2 rounded transition-colors font-medium"
              >
                Delete
              </button>
              <button
                onClick={dismissDownloadAlert}
                className="flex-1 bg-gray-700 hover:bg-gray-600 text-gray-200 text-sm py-2 rounded transition-colors font-medium"
              >
                Allow
              </button>
            </div>

            {/* Queue indicator */}
            {downloadQueue.length > 1 && (
              <div className="text-center text-xs text-gray-500">
                {downloadQueue.length - 1} more alert{downloadQueue.length > 2 ? 's' : ''} pending
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
