// URL Threat Intelligence Checker
// Uses URLhaus (abuse.ch) — free, no API key required

import React, { useState } from 'react';
import { invoke } from '@tauri-apps/api/core';

interface BlacklistStatus {
  name: string;
  listed: boolean;
}

interface UrlCheckResult {
  url: string;
  verdict: 'malicious' | 'unknown' | 'clean';
  threat: string | null;
  url_status: string | null;
  urlhaus_reference: string | null;
  date_added: string | null;
  blacklists: BlacklistStatus[];
  sources_checked: string[];
}

const THREAT_LABELS: Record<string, string> = {
  malware_download: 'Malware Download',
  botnet_cc: 'Botnet C2',
  phishing: 'Phishing',
  exploit: 'Exploit Kit',
};

export default function ThreatIntel() {
  const [url, setUrl] = useState('');
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<UrlCheckResult | null>(null);
  const [error, setError] = useState<string | null>(null);

  const handleCheck = async () => {
    const trimmed = url.trim();
    if (!trimmed) return;

    setLoading(true);
    setResult(null);
    setError(null);

    try {
      const res = await invoke<UrlCheckResult>('check_url', { url: trimmed });
      setResult(res);
    } catch (e) {
      setError(String(e));
    } finally {
      setLoading(false);
    }
  };

  const handleKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === 'Enter') handleCheck();
  };

  return (
    <div className="h-full overflow-y-auto p-6 bg-gray-950">
      <div className="max-w-2xl mx-auto space-y-6">

        {/* Header */}
        <div>
          <h2 className="text-lg font-semibold text-gray-100">URL Threat Intelligence</h2>
          <p className="text-sm text-gray-400 mt-1">
            Check any URL against threat intelligence databases. Powered by{' '}
            <span className="text-blue-400 font-mono">URLhaus (abuse.ch)</span> — no API key required.
          </p>
        </div>

        {/* Input */}
        <div className="flex gap-2">
          <input
            type="text"
            value={url}
            onChange={e => setUrl(e.target.value)}
            onKeyDown={handleKeyDown}
            placeholder="https://example.com/suspicious-path"
            className="flex-1 bg-gray-800 border border-gray-600 rounded px-3 py-2 text-sm font-mono text-gray-200 placeholder-gray-500 focus:outline-none focus:border-blue-500"
            disabled={loading}
          />
          <button
            onClick={handleCheck}
            disabled={loading || !url.trim()}
            className="px-4 py-2 bg-blue-600 hover:bg-blue-500 disabled:bg-gray-700 disabled:text-gray-500 text-white text-sm rounded transition-colors flex items-center gap-2"
          >
            {loading ? (
              <>
                <span className="inline-block w-3 h-3 border-2 border-white border-t-transparent rounded-full animate-spin" />
                Checking...
              </>
            ) : (
              'Check URL'
            )}
          </button>
        </div>

        {/* Error */}
        {error && (
          <div className="bg-red-900/40 border border-red-700 rounded p-4 text-sm text-red-300">
            <span className="font-semibold">Error: </span>{error}
          </div>
        )}

        {/* Result */}
        {result && <ResultCard result={result} />}

        {/* Legend */}
        {!result && !loading && (
          <div className="border border-gray-800 rounded p-4 space-y-3">
            <p className="text-xs text-gray-500 font-semibold uppercase tracking-wider">How it works</p>
            <div className="space-y-2 text-sm text-gray-400">
              <div className="flex items-start gap-2">
                <span className="text-red-400 mt-0.5">●</span>
                <span><span className="text-gray-200">MALICIOUS</span> — URL is in the URLhaus malware/botnet database</span>
              </div>
              <div className="flex items-start gap-2">
                <span className="text-yellow-400 mt-0.5">●</span>
                <span><span className="text-gray-200">UNKNOWN</span> — Not found in any checked database (not a guarantee of safety)</span>
              </div>
              <div className="flex items-start gap-2">
                <span className="text-green-400 mt-0.5">●</span>
                <span><span className="text-gray-200">CLEAN</span> — Explicitly listed as safe</span>
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

function ResultCard({ result }: { result: UrlCheckResult }) {
  const isMalicious = result.verdict === 'malicious';
  const isUnknown = result.verdict === 'unknown';

  const bannerClass = isMalicious
    ? 'border-red-700 bg-red-900/30'
    : isUnknown
    ? 'border-yellow-700 bg-yellow-900/20'
    : 'border-green-700 bg-green-900/20';

  const verdictColor = isMalicious
    ? 'text-red-400'
    : isUnknown
    ? 'text-yellow-400'
    : 'text-green-400';

  const verdictIcon = isMalicious ? '✗' : isUnknown ? '?' : '✓';
  const verdictLabel = result.verdict.toUpperCase();

  return (
    <div className={`border rounded-lg overflow-hidden ${bannerClass}`}>
      {/* Verdict banner */}
      <div className="px-5 py-4 flex items-center gap-3">
        <span className={`text-2xl font-bold ${verdictColor}`}>{verdictIcon}</span>
        <div>
          <div className={`text-xl font-bold font-mono ${verdictColor}`}>{verdictLabel}</div>
          <div className="text-xs text-gray-400 mt-0.5 font-mono break-all">{result.url}</div>
        </div>
      </div>

      <div className="border-t border-gray-700 px-5 py-4 space-y-4">
        {/* Threat details */}
        {isMalicious && (
          <div className="grid grid-cols-2 gap-3">
            {result.threat && (
              <Detail
                label="Threat Type"
                value={THREAT_LABELS[result.threat] ?? result.threat}
                highlight
              />
            )}
            {result.url_status && (
              <Detail
                label="Host Status"
                value={result.url_status}
                highlight={result.url_status === 'online'}
              />
            )}
            {result.date_added && (
              <Detail label="First Seen" value={result.date_added} />
            )}
          </div>
        )}

        {/* Blacklist table */}
        {result.blacklists.length > 0 && (
          <div>
            <p className="text-xs text-gray-500 uppercase tracking-wider mb-2">Blacklists</p>
            <div className="space-y-1">
              {result.blacklists.map(bl => (
                <div key={bl.name} className="flex items-center justify-between text-sm">
                  <span className="font-mono text-gray-300">{bl.name}</span>
                  <span className={bl.listed ? 'text-red-400 font-semibold' : 'text-gray-500'}>
                    {bl.listed ? 'listed' : 'not listed'}
                  </span>
                </div>
              ))}
            </div>
          </div>
        )}

        {/* Unknown verdict explanation */}
        {isUnknown && (
          <p className="text-sm text-yellow-300/70">
            This URL was not found in the checked databases. That does not guarantee it is safe —
            newly registered malicious URLs may not yet appear in threat intelligence feeds.
          </p>
        )}

        {/* Sources + report link */}
        <div className="flex items-center justify-between pt-1">
          <div className="flex items-center gap-2">
            <span className="text-xs text-gray-500">Sources checked:</span>
            {result.sources_checked.map(s => (
              <span
                key={s}
                className="text-xs px-2 py-0.5 rounded bg-gray-700 text-gray-300 font-mono"
              >
                {s}
              </span>
            ))}
          </div>
          {result.urlhaus_reference && (
            <a
              href={result.urlhaus_reference}
              target="_blank"
              rel="noopener noreferrer"
              className="text-xs text-blue-400 hover:text-blue-300 underline"
            >
              View full report ↗
            </a>
          )}
        </div>
      </div>
    </div>
  );
}

function Detail({
  label,
  value,
  highlight,
}: {
  label: string;
  value: string;
  highlight?: boolean;
}) {
  return (
    <div>
      <div className="text-xs text-gray-500 uppercase tracking-wide mb-0.5">{label}</div>
      <div className={`text-sm font-mono ${highlight ? 'text-red-300' : 'text-gray-200'}`}>
        {value}
      </div>
    </div>
  );
}
