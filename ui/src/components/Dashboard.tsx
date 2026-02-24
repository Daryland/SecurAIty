// SecurAIty Dashboard — main threat overview

import React from 'react';
import type { Alert, AgentStats } from '../App';

interface Props {
  stats: AgentStats | null;
  alerts: Alert[];
}

const StatCard: React.FC<{ label: string; value: string | number; color?: string; sub?: string }> = ({
  label, value, color = 'text-white', sub
}) => (
  <div className="bg-gray-800 rounded-lg p-4 border border-gray-700">
    <div className="text-gray-400 text-xs uppercase tracking-wider mb-1">{label}</div>
    <div className={`text-2xl font-bold font-mono ${color}`}>{value}</div>
    {sub && <div className="text-gray-500 text-xs mt-1">{sub}</div>}
  </div>
);

const severityBadge = (s: string) => {
  const cls: Record<string, string> = {
    CRITICAL: 'bg-red-900 text-red-300 border border-red-700',
    HIGH:     'bg-orange-900 text-orange-300 border border-orange-700',
    MEDIUM:   'bg-yellow-900 text-yellow-300 border border-yellow-700',
    LOW:      'bg-blue-900 text-blue-300 border border-blue-700',
  };
  return cls[s] || 'bg-gray-800 text-gray-300';
};

export default function Dashboard({ stats, alerts }: Props) {
  const criticalAlerts = alerts.filter(a => a.severity === 'CRITICAL');
  const highAlerts = alerts.filter(a => a.severity === 'HIGH');
  const recentThreats = alerts.filter(a => a.score >= 0.65).slice(0, 5);

  const last24h = alerts.filter(a => {
    const ts = new Date(a.timestamp).getTime();
    return Date.now() - ts < 86_400_000;
  });

  return (
    <div className="h-full overflow-y-auto p-4 space-y-4">
      {/* Status Banner */}
      {criticalAlerts.length > 0 ? (
        <div className="bg-red-900 border border-red-600 rounded-lg p-3 flex items-center gap-3">
          <div className="w-3 h-3 bg-red-400 rounded-full animate-ping" />
          <span className="text-red-200 font-semibold">
            {criticalAlerts.length} CRITICAL threat{criticalAlerts.length > 1 ? 's' : ''} detected
          </span>
          <span className="text-red-400 text-sm">{criticalAlerts[0]?.description}</span>
        </div>
      ) : (
        <div className="bg-green-950 border border-green-800 rounded-lg p-3 flex items-center gap-3">
          <div className="w-3 h-3 bg-green-400 rounded-full" />
          <span className="text-green-300 text-sm">System protected — no critical threats</span>
        </div>
      )}

      {/* Stats Grid */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
        <StatCard
          label="Threats (24h)"
          value={last24h.filter(a => a.score >= 0.65).length}
          color={last24h.filter(a => a.score >= 0.65).length > 0 ? 'text-red-400' : 'text-green-400'}
        />
        <StatCard
          label="Blocked"
          value={stats?.blocked_events ?? 0}
          color="text-orange-400"
          sub="total all time"
        />
        <StatCard
          label="RAM Usage"
          value={`${stats?.ram_mb?.toFixed(1) ?? '..'}MB`}
          color="text-blue-400"
          sub="target: <15MB"
        />
        <StatCard
          label="CPU Usage"
          value={`${stats?.cpu_percent?.toFixed(1) ?? '..'}%`}
          color={stats && stats.cpu_percent > 5 ? 'text-yellow-400' : 'text-green-400'}
          sub="target: <5%"
        />
      </div>

      {/* Secondary Stats */}
      <div className="grid grid-cols-3 gap-3">
        <StatCard
          label="Total Events"
          value={(stats?.total_events ?? 0).toLocaleString()}
          color="text-gray-300"
        />
        <StatCard
          label="Critical"
          value={criticalAlerts.length}
          color={criticalAlerts.length > 0 ? 'text-red-400' : 'text-gray-400'}
        />
        <StatCard
          label="High"
          value={highAlerts.length}
          color={highAlerts.length > 0 ? 'text-orange-400' : 'text-gray-400'}
        />
      </div>

      {/* Recent Threats */}
      <div className="bg-gray-800 rounded-lg border border-gray-700">
        <div className="px-4 py-3 border-b border-gray-700 flex items-center justify-between">
          <h2 className="text-sm font-semibold text-gray-200">Recent Threats</h2>
          <span className="text-xs text-gray-500">Top 5 by score</span>
        </div>
        {recentThreats.length === 0 ? (
          <div className="p-4 text-gray-500 text-sm text-center">No threats detected</div>
        ) : (
          <div className="divide-y divide-gray-700">
            {recentThreats.map(alert => (
              <div key={alert.id} className="px-4 py-3 flex items-start gap-3 hover:bg-gray-750">
                <div className={`text-xs px-2 py-0.5 rounded font-mono mt-0.5 ${severityBadge(alert.severity)}`}>
                  {alert.severity}
                </div>
                <div className="flex-1 min-w-0">
                  <div className="text-sm text-gray-200 truncate">{alert.description}</div>
                  <div className="text-xs text-gray-500 mt-0.5">
                    {alert.event_type}
                    {alert.process && ` · ${alert.process}`}
                    {alert.pid && ` (PID: ${alert.pid})`}
                  </div>
                </div>
                <div className="text-right">
                  <div className="text-sm font-mono font-bold"
                    style={{ color: `hsl(${(1 - alert.score) * 120}, 70%, 55%)` }}>
                    {(alert.score * 100).toFixed(0)}%
                  </div>
                  <div className="text-xs text-gray-500 mt-0.5">{alert.action_taken}</div>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Coverage Status */}
      <div className="bg-gray-800 rounded-lg border border-gray-700">
        <div className="px-4 py-3 border-b border-gray-700">
          <h2 className="text-sm font-semibold text-gray-200">Detection Coverage</h2>
        </div>
        <div className="p-4 grid grid-cols-2 gap-2">
          {[
            ['Process Monitoring', true],
            ['Network Monitoring', true],
            ['File Integrity', true],
            ['ML Behavioral Analysis', true],
            ['YARA Rules', true],
            ['IOC Database', true],
            ['Cloud ML Updates', false],  // Pro+
            ['SIEM Integration', false],  // Enterprise
          ].map(([label, active]) => (
            <div key={label as string} className="flex items-center gap-2 text-sm">
              <div className={`w-2 h-2 rounded-full ${active ? 'bg-green-400' : 'bg-gray-600'}`} />
              <span className={active ? 'text-gray-300' : 'text-gray-600'}>{label as string}</span>
              {!active && <span className="text-xs text-blue-400">Pro</span>}
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
