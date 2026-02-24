// Settings panel — config UI

import React, { useState, useEffect } from 'react';
import { invoke } from '@tauri-apps/api/core';

interface Config {
  tier: string;
  alert_threshold: number;
  auto_block_threshold: number;
  monitor_processes: boolean;
  monitor_network: boolean;
  monitor_files: boolean;
  monitor_registry: boolean;
  notifications: {
    slack_webhook?: string;
    discord_webhook?: string;
    min_score: number;
    email?: {
      smtp_host: string;
      smtp_port: number;
      username: string;
      from: string;
      to: string[];
    };
  };
  process_allowlist: string[];
}

export default function Settings() {
  const [config, setConfig] = useState<Config | null>(null);
  const [saved, setSaved] = useState(false);

  useEffect(() => {
    invoke<Config>('get_config').then(setConfig).catch(console.error);
  }, []);

  const save = async () => {
    if (!config) return;
    try {
      await invoke('update_config', { config });
      setSaved(true);
      setTimeout(() => setSaved(false), 2000);
    } catch (e) {
      alert('Save failed: ' + e);
    }
  };

  if (!config) return (
    <div className="p-8 text-center text-gray-500">Loading config...</div>
  );

  return (
    <div className="h-full overflow-y-auto p-4 max-w-2xl space-y-4">
      <div className="flex items-center justify-between">
        <h2 className="text-lg font-semibold text-gray-200">Settings</h2>
        <button
          onClick={save}
          className={`text-sm px-4 py-1.5 rounded transition-colors
            ${saved ? 'bg-green-700 text-green-200' : 'bg-blue-600 hover:bg-blue-500 text-white'}`}
        >
          {saved ? 'Saved!' : 'Save Changes'}
        </button>
      </div>

      {/* Tier */}
      <Section title="License">
        <div className="flex items-center gap-3">
          <span className="text-sm text-gray-400">Current tier:</span>
          <span className="text-sm font-semibold text-blue-400">{config.tier}</span>
          {config.tier === 'Free' && (
            <a href="#" className="text-xs text-green-400 hover:text-green-300">
              Upgrade to Pro ($9.99/mo) →
            </a>
          )}
        </div>
      </Section>

      {/* Detection Thresholds */}
      <Section title="Detection Thresholds">
        <Slider
          label="Alert threshold"
          value={config.alert_threshold}
          onChange={v => setConfig({ ...config, alert_threshold: v })}
          min={0.3} max={0.95} step={0.05}
          description="Minimum score to trigger an alert"
        />
        <Slider
          label="Auto-block threshold"
          value={config.auto_block_threshold}
          onChange={v => setConfig({ ...config, auto_block_threshold: v })}
          min={0.5} max={1.0} step={0.05}
          description="Minimum score to automatically kill/block"
        />
      </Section>

      {/* Monitors */}
      <Section title="Monitoring">
        {[
          ['monitor_processes', 'Process monitoring'],
          ['monitor_network', 'Network monitoring'],
          ['monitor_files', 'File integrity monitoring'],
          ['monitor_registry', 'Registry monitoring (Windows)'],
        ].map(([key, label]) => (
          <Toggle
            key={key}
            label={label as string}
            value={(config as any)[key]}
            onChange={v => setConfig({ ...config, [key]: v } as Config)}
          />
        ))}
      </Section>

      {/* Notifications */}
      <Section title="Notifications">
        <Slider
          label="Minimum notification score"
          value={config.notifications.min_score}
          onChange={v => setConfig({
            ...config,
            notifications: { ...config.notifications, min_score: v }
          })}
          min={0.3} max={1.0} step={0.05}
          description="Lower = more notifications"
        />
        <TextInput
          label="Slack Webhook URL"
          value={config.notifications.slack_webhook || ''}
          onChange={v => setConfig({
            ...config,
            notifications: { ...config.notifications, slack_webhook: v || undefined }
          })}
          placeholder="https://hooks.slack.com/services/..."
        />
        <TextInput
          label="Discord Webhook URL"
          value={config.notifications.discord_webhook || ''}
          onChange={v => setConfig({
            ...config,
            notifications: { ...config.notifications, discord_webhook: v || undefined }
          })}
          placeholder="https://discord.com/api/webhooks/..."
        />
      </Section>

      {/* Allowlist */}
      <Section title="Process Allowlist">
        <div className="space-y-2">
          {config.process_allowlist.map((proc, i) => (
            <div key={i} className="flex items-center gap-2">
              <span className="flex-1 text-sm font-mono text-gray-300 bg-gray-700 px-3 py-1 rounded">
                {proc}
              </span>
              <button
                onClick={() => setConfig({
                  ...config,
                  process_allowlist: config.process_allowlist.filter((_, j) => j !== i)
                })}
                className="text-red-400 hover:text-red-300 text-sm"
              >
                Remove
              </button>
            </div>
          ))}
          <button
            onClick={() => {
              const name = prompt('Process name to allowlist:');
              if (name) setConfig({
                ...config,
                process_allowlist: [...config.process_allowlist, name]
              });
            }}
            className="text-sm text-blue-400 hover:text-blue-300"
          >
            + Add process
          </button>
        </div>
      </Section>

      {/* Version info */}
      <div className="text-xs text-gray-600 pt-2">
        SecurAIty EDR · MIT License · No warranties · For defensive use only
      </div>
    </div>
  );
}

function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <div className="bg-gray-800 rounded-lg border border-gray-700 overflow-hidden">
      <div className="px-4 py-2.5 bg-gray-750 border-b border-gray-700">
        <h3 className="text-sm font-semibold text-gray-300">{title}</h3>
      </div>
      <div className="p-4 space-y-4">{children}</div>
    </div>
  );
}

function Slider({ label, value, onChange, min, max, step, description }: {
  label: string; value: number; onChange: (v: number) => void;
  min: number; max: number; step: number; description?: string;
}) {
  return (
    <div>
      <div className="flex justify-between items-center mb-1.5">
        <label className="text-sm text-gray-300">{label}</label>
        <span className="text-sm font-mono text-blue-400">{(value * 100).toFixed(0)}%</span>
      </div>
      <input
        type="range"
        min={min} max={max} step={step}
        value={value}
        onChange={e => onChange(parseFloat(e.target.value))}
        className="w-full accent-blue-500"
      />
      {description && <div className="text-xs text-gray-500 mt-1">{description}</div>}
    </div>
  );
}

function Toggle({ label, value, onChange }: { label: string; value: boolean; onChange: (v: boolean) => void }) {
  return (
    <div className="flex items-center justify-between">
      <span className="text-sm text-gray-300">{label}</span>
      <button
        onClick={() => onChange(!value)}
        className={`w-10 h-5 rounded-full transition-colors relative
          ${value ? 'bg-blue-600' : 'bg-gray-600'}`}
      >
        <div className={`absolute top-0.5 w-4 h-4 rounded-full bg-white transition-all
          ${value ? 'left-5' : 'left-0.5'}`} />
      </button>
    </div>
  );
}

function TextInput({ label, value, onChange, placeholder }: {
  label: string; value: string; onChange: (v: string) => void; placeholder?: string;
}) {
  return (
    <div>
      <label className="block text-sm text-gray-400 mb-1">{label}</label>
      <input
        type="text"
        value={value}
        onChange={e => onChange(e.target.value)}
        placeholder={placeholder}
        className="w-full bg-gray-700 border border-gray-600 rounded px-3 py-1.5 text-sm text-gray-200 placeholder-gray-500 focus:outline-none focus:border-blue-500 font-mono"
      />
    </div>
  );
}
