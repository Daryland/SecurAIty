// Manual scan controls

import React, { useState } from 'react';
import { invoke } from '@tauri-apps/api/core';
import { listen } from '@tauri-apps/api/event';

interface ScanProgress {
  total_files: number;
  scanned_files: number;
  threats_found: number;
  current_path: string;
  elapsed_seconds: number;
}

type ScanState = 'idle' | 'running' | 'complete';

export default function ScanPanel() {
  const [scanState, setScanState] = useState<ScanState>('idle');
  const [progress, setProgress] = useState<ScanProgress | null>(null);
  const [scanResults, setScanResults] = useState<any[]>([]);
  const [scanPath, setScanPath] = useState('');

  const startScan = async (path?: string) => {
    setScanState('running');
    setScanResults([]);
    setProgress(null);

    // Listen for progress events
    const unlisten = await listen<ScanProgress>('securaixty://scan-progress', (event) => {
      setProgress(event.payload);
    });

    try {
      const results = await invoke<any[]>('start_scan', { path: path || null });
      setScanResults(results);
      setScanState('complete');
    } catch (e) {
      console.error('Scan failed:', e);
      setScanState('idle');
    } finally {
      unlisten();
    }
  };

  const cancelScan = async () => {
    await invoke('cancel_scan');
    setScanState('idle');
  };

  const percentComplete = progress
    ? Math.round((progress.scanned_files / Math.max(progress.total_files, 1)) * 100)
    : 0;

  return (
    <div className="h-full overflow-y-auto p-4 space-y-4">
      <h2 className="text-lg font-semibold text-gray-200">Manual Scan</h2>

      {/* Scan options */}
      <div className="bg-gray-800 rounded-lg border border-gray-700 p-4 space-y-3">
        <div className="grid grid-cols-3 gap-3">
          {[
            { label: 'Quick Scan', desc: 'Memory + startup items', path: 'quick' },
            { label: 'Full Scan', desc: 'All drives (5-10 min)', path: undefined },
            { label: 'Custom Path', desc: 'Specific directory', path: 'custom' },
          ].map(({ label, desc, path }) => (
            <button
              key={label}
              disabled={scanState === 'running'}
              onClick={() => {
                if (path === 'custom') {
                  if (scanPath) startScan(scanPath);
                } else {
                  startScan(path);
                }
              }}
              className={`p-3 rounded-lg border text-left transition-colors
                ${scanState === 'running'
                  ? 'border-gray-700 bg-gray-850 opacity-50 cursor-not-allowed'
                  : 'border-gray-600 bg-gray-750 hover:border-blue-500 hover:bg-gray-700 cursor-pointer'
                }`}
            >
              <div className="text-sm font-medium text-gray-200">{label}</div>
              <div className="text-xs text-gray-500 mt-1">{desc}</div>
            </button>
          ))}
        </div>

        <div className="flex gap-2">
          <input
            type="text"
            placeholder="Custom path (e.g. C:\Users\Downloads)"
            value={scanPath}
            onChange={e => setScanPath(e.target.value)}
            className="flex-1 bg-gray-700 border border-gray-600 rounded px-3 py-1.5 text-sm text-gray-200 placeholder-gray-500 focus:outline-none focus:border-blue-500 font-mono"
          />
        </div>
      </div>

      {/* Progress */}
      {scanState === 'running' && progress && (
        <div className="bg-gray-800 rounded-lg border border-gray-700 p-4 space-y-3">
          <div className="flex items-center justify-between">
            <span className="text-sm text-gray-300">Scanning...</span>
            <button
              onClick={cancelScan}
              className="text-xs text-red-400 hover:text-red-300"
            >
              Cancel
            </button>
          </div>

          {/* Progress bar */}
          <div className="h-2 bg-gray-700 rounded-full overflow-hidden">
            <div
              className="h-full bg-blue-500 transition-all duration-300 rounded-full"
              style={{ width: `${percentComplete}%` }}
            />
          </div>

          <div className="flex justify-between text-xs text-gray-500">
            <span>{progress.scanned_files.toLocaleString()} / {progress.total_files.toLocaleString()} files</span>
            <span>{progress.threats_found} threats found</span>
            <span>{progress.elapsed_seconds}s elapsed</span>
          </div>

          <div className="text-xs font-mono text-gray-600 truncate">
            {progress.current_path}
          </div>
        </div>
      )}

      {/* Results */}
      {scanState === 'complete' && (
        <div className="bg-gray-800 rounded-lg border border-gray-700">
          <div className="px-4 py-3 border-b border-gray-700 flex items-center justify-between">
            <span className="text-sm font-semibold text-gray-200">
              Scan Complete — {scanResults.length} threats found
            </span>
            <button
              onClick={() => { setScanState('idle'); setScanResults([]); }}
              className="text-xs text-gray-500 hover:text-gray-300"
            >
              Clear
            </button>
          </div>

          {scanResults.length === 0 ? (
            <div className="p-8 text-center">
              <div className="text-green-400 text-2xl mb-2">✓</div>
              <div className="text-gray-400">No threats detected</div>
            </div>
          ) : (
            <div className="divide-y divide-gray-700">
              {scanResults.map((result, i) => (
                <div key={i} className="px-4 py-3 flex items-start gap-3">
                  <div className="text-red-400 mt-0.5">⚠</div>
                  <div className="flex-1 min-w-0">
                    <div className="text-sm text-gray-200">{result.description}</div>
                    <div className="text-xs font-mono text-gray-500 truncate mt-0.5">{result.path}</div>
                  </div>
                  <button
                    onClick={() => invoke('quarantine_file', { path: result.path })}
                    className="text-xs bg-orange-800 hover:bg-orange-700 text-orange-200 px-2 py-1 rounded"
                  >
                    Quarantine
                  </button>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* Quarantine vault */}
      <QuarantineVault />
    </div>
  );
}

function QuarantineVault() {
  const [entries, setEntries] = useState<any[]>([]);
  const [loaded, setLoaded] = useState(false);

  const loadVault = async () => {
    try {
      const list = await invoke<any[]>('quarantine_list');
      setEntries(list);
      setLoaded(true);
    } catch (e) {
      console.error(e);
    }
  };

  return (
    <div className="bg-gray-800 rounded-lg border border-gray-700">
      <div className="px-4 py-3 border-b border-gray-700 flex items-center justify-between">
        <span className="text-sm font-semibold text-gray-200">Quarantine Vault</span>
        <button onClick={loadVault} className="text-xs text-blue-400 hover:text-blue-300">
          {loaded ? 'Refresh' : 'Load'}
        </button>
      </div>

      {loaded && entries.length === 0 && (
        <div className="p-4 text-center text-gray-500 text-sm">Vault is empty</div>
      )}

      {entries.map((entry, i) => (
        <div key={i} className="px-4 py-3 border-b border-gray-700 flex items-center gap-3">
          <div className="flex-1 min-w-0">
            <div className="text-xs font-mono text-gray-300 truncate">{entry.original_path}</div>
            <div className="text-xs text-gray-500 mt-0.5">
              {entry.classification} · {entry.quarantine_time}
            </div>
          </div>
          <button
            onClick={() => invoke('restore_file', { vault_name: entry.vault_name })}
            className="text-xs text-green-400 hover:text-green-300 flex-shrink-0"
          >
            Restore
          </button>
          <button
            onClick={() => invoke('delete_quarantined', { vault_name: entry.vault_name })}
            className="text-xs text-red-400 hover:text-red-300 flex-shrink-0"
          >
            Delete
          </button>
        </div>
      ))}
    </div>
  );
}
