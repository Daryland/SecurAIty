// Real-time alert feed with filtering and details

import React, { useState, useMemo } from 'react';
import type { Alert, Severity } from '../App';
import { invoke } from '@tauri-apps/api/core';

interface Props {
  alerts: Alert[];
  severityColors: Record<Severity, string>;
  onRefresh: () => void;
}

export default function AlertFeed({ alerts, severityColors, onRefresh }: Props) {
  const [filter, setFilter] = useState<'ALL' | Severity>('ALL');
  const [search, setSearch] = useState('');
  const [selected, setSelected] = useState<Alert | null>(null);

  const filtered = useMemo(() => {
    return alerts.filter(a => {
      if (filter !== 'ALL' && a.severity !== filter) return false;
      if (search && !JSON.stringify(a).toLowerCase().includes(search.toLowerCase())) return false;
      return true;
    });
  }, [alerts, filter, search]);

  const handleQuarantine = async (alert: Alert) => {
    if (!alert.path) return;
    try {
      await invoke('quarantine_file', { path: alert.path });
      alert('File quarantined: ' + alert.path);
    } catch (e) {
      alert('Quarantine failed: ' + e);
    }
  };

  return (
    <div className="h-full flex overflow-hidden">
      {/* Alert list */}
      <div className="flex-1 flex flex-col overflow-hidden">
        {/* Toolbar */}
        <div className="flex items-center gap-2 p-3 border-b border-gray-700 bg-gray-900">
          <input
            type="text"
            placeholder="Search alerts..."
            value={search}
            onChange={e => setSearch(e.target.value)}
            className="flex-1 bg-gray-800 border border-gray-600 rounded px-3 py-1.5 text-sm text-gray-200 placeholder-gray-500 focus:outline-none focus:border-blue-500"
          />
          {(['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'] as const).map(s => (
            <button
              key={s}
              onClick={() => setFilter(s)}
              className={`text-xs px-2.5 py-1 rounded transition-colors
                ${filter === s
                  ? 'bg-blue-600 text-white'
                  : 'bg-gray-800 text-gray-400 hover:bg-gray-700'
                }`}
            >
              {s}
            </button>
          ))}
          <button
            onClick={onRefresh}
            className="text-xs px-3 py-1 rounded bg-gray-700 text-gray-300 hover:bg-gray-600"
          >
            Refresh
          </button>
        </div>

        {/* Alert list */}
        <div className="flex-1 overflow-y-auto">
          {filtered.length === 0 ? (
            <div className="p-8 text-center text-gray-500">No alerts matching filter</div>
          ) : (
            filtered.map(alert => (
              <div
                key={alert.id}
                onClick={() => setSelected(alert)}
                className={`flex items-start gap-3 px-4 py-3 border-b border-gray-800 cursor-pointer hover:bg-gray-800 transition-colors
                  ${selected?.id === alert.id ? 'bg-gray-800 border-l-2 border-l-blue-500' : ''}`}
              >
                {/* Severity dot */}
                <div className={`mt-1 w-2 h-2 rounded-full flex-shrink-0 ${
                  alert.severity === 'CRITICAL' ? 'bg-red-500 animate-pulse' :
                  alert.severity === 'HIGH' ? 'bg-orange-500' :
                  alert.severity === 'MEDIUM' ? 'bg-yellow-500' : 'bg-blue-500'
                }`} />

                <div className="flex-1 min-w-0">
                  <div className="flex items-center gap-2">
                    <span className="text-xs font-mono text-gray-500">
                      {new Date(alert.timestamp).toLocaleTimeString()}
                    </span>
                    <span className={`text-xs px-1.5 py-0.5 rounded text-gray-300 bg-gray-700`}>
                      {alert.event_type}
                    </span>
                    {alert.yara_matches.length > 0 && (
                      <span className="text-xs px-1.5 py-0.5 rounded bg-purple-900 text-purple-300">
                        YARA
                      </span>
                    )}
                    {alert.ioc_matches.length > 0 && (
                      <span className="text-xs px-1.5 py-0.5 rounded bg-red-900 text-red-300">
                        IOC
                      </span>
                    )}
                  </div>
                  <div className="text-sm text-gray-200 mt-0.5 truncate">{alert.description}</div>
                  <div className="text-xs text-gray-500 mt-0.5 truncate">
                    {alert.process && `${alert.process} · `}
                    {alert.path}
                  </div>
                </div>

                <div className="text-right flex-shrink-0">
                  <div className="text-sm font-mono font-bold"
                    style={{ color: `hsl(${(1 - alert.score) * 120}, 70%, 55%)` }}>
                    {(alert.score * 100).toFixed(0)}%
                  </div>
                  <div className="text-xs text-gray-500">{alert.action_taken}</div>
                </div>
              </div>
            ))
          )}
        </div>
      </div>

      {/* Detail panel */}
      {selected && (
        <div className="w-80 border-l border-gray-700 bg-gray-900 flex flex-col overflow-hidden">
          <div className="px-4 py-3 border-b border-gray-700 flex items-center justify-between">
            <span className="text-sm font-semibold text-gray-200">Alert Detail</span>
            <button onClick={() => setSelected(null)} className="text-gray-500 hover:text-gray-300">×</button>
          </div>
          <div className="flex-1 overflow-y-auto p-4 space-y-3 text-sm">
            <Field label="ID" value={selected.id} mono />
            <Field label="Time" value={new Date(selected.timestamp).toLocaleString()} />
            <Field label="Severity" value={selected.severity} />
            <Field label="Score" value={`${(selected.score * 100).toFixed(1)}%`} mono />
            <Field label="Type" value={selected.event_type} mono />
            <Field label="Description" value={selected.description} />
            <Field label="Action Taken" value={selected.action_taken} />
            <Field label="Host" value={selected.hostname} />
            {selected.username && <Field label="User" value={selected.username} />}
            {selected.pid && <Field label="PID" value={selected.pid} mono />}
            {selected.process && <Field label="Process" value={selected.process} mono />}
            {selected.path && <Field label="Path" value={selected.path} mono />}
            {selected.network_dest && <Field label="Dest" value={(selected as any).network_dest} mono />}
            {selected.yara_matches.length > 0 && (
              <Field label="YARA Matches" value={selected.yara_matches.join('\n')} mono />
            )}
            {selected.ioc_matches.length > 0 && (
              <Field label="IOC Matches" value={selected.ioc_matches.join('\n')} mono />
            )}
          </div>
          {/* Actions */}
          <div className="p-3 border-t border-gray-700 space-y-2">
            {selected.path && (
              <button
                onClick={() => handleQuarantine(selected)}
                className="w-full bg-orange-700 hover:bg-orange-600 text-white text-xs py-2 rounded transition-colors"
              >
                Quarantine File
              </button>
            )}
            <button
              onClick={() => {
                if (selected.pid) invoke('kill_process', { pid: selected.pid });
              }}
              className="w-full bg-red-800 hover:bg-red-700 text-white text-xs py-2 rounded transition-colors"
              disabled={!selected.pid}
            >
              Kill Process
            </button>
          </div>
        </div>
      )}
    </div>
  );
}

function Field({ label, value, mono }: { label: string; value: any; mono?: boolean }) {
  return (
    <div>
      <div className="text-xs text-gray-500 uppercase tracking-wide mb-0.5">{label}</div>
      <div className={`text-gray-200 break-all ${mono ? 'font-mono text-xs' : 'text-sm'}`}>
        {String(value)}
      </div>
    </div>
  );
}
