import React, { useState } from 'react';
import { Play, Plus, Trash2 } from 'lucide-react';
import type {
  CustomLensAnomalyRule,
  CustomLensColumn,
  CustomLensDelimiter,
  CustomLensParserKind,
  CustomLensRule,
  CustomLensTestResult,
} from '../types';
import type { I18nKey } from '../lib/i18n';
import { testCustomLens } from '../lib/ipc';
import { Switch } from './ui/Controls';

interface CustomLensesSettingsPanelProps {
  rules: CustomLensRule[];
  t: (key: I18nKey) => string;
  onSaveRules: (next: CustomLensRule[]) => Promise<void>;
}

function makeEmptyRule(): CustomLensRule {
  return {
    id: `lens-${Date.now().toString(36)}`,
    name: '',
    enabled: true,
    overrideBuiltin: false,
    commandPattern: '',
    parserKind: 'regex_rows',
    rowRegex: '^(\\S+)\\s+(\\d+)\\s+(\\S+)$',
    delimiter: 'whitespace',
    customDelimiter: null,
    hasHeader: true,
    maxColumns: 6,
    rootPath: '',
    columns: [
      { label: 'Name', group: 1, path: 'name', numeric: false },
      { label: 'Count', group: 2, path: 'count', numeric: true },
      { label: 'Status', group: 3, path: 'status', numeric: false },
    ],
    anomalyRules: [],
  };
}

export const CustomLensesSettingsPanel: React.FC<CustomLensesSettingsPanelProps> = ({
  rules,
  t,
  onSaveRules,
}) => {
  const [editing, setEditing] = useState<CustomLensRule | null>(null);
  const [isNew, setIsNew] = useState(false);
  const [sampleCmd, setSampleCmd] = useState('mycli status');
  const [sampleOut, setSampleOut] = useState('api 12 OK\nworker 0 FAILED');
  const [testResult, setTestResult] = useState<CustomLensTestResult | null>(null);
  const [errMsg, setErrMsg] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const startCreate = () => {
    setEditing(makeEmptyRule());
    setIsNew(true);
    setTestResult(null);
    setErrMsg(null);
  };

  const startEdit = (rule: CustomLensRule) => {
    setEditing(JSON.parse(JSON.stringify(rule)) as CustomLensRule);
    setIsNew(false);
    setTestResult(null);
    setErrMsg(null);
  };

  const handleToggleRule = async (id: string, enabled: boolean) => {
    setErrMsg(null);
    try {
      await onSaveRules(rules.map((r) => (r.id === id ? { ...r, enabled } : r)));
    } catch (err) {
      setErrMsg((err as { detail?: string })?.detail || String(err));
    }
  };

  const handleDeleteRule = async (id: string) => {
    setErrMsg(null);
    try {
      await onSaveRules(rules.filter((r) => r.id !== id));
      if (editing?.id === id) setEditing(null);
    } catch (err) {
      setErrMsg((err as { detail?: string })?.detail || String(err));
    }
  };

  const handleRunTest = async () => {
    if (!editing) return;
    setBusy(true);
    setErrMsg(null);
    setTestResult(null);
    try {
      const res = await testCustomLens(editing, sampleCmd, sampleOut);
      setTestResult(res);
    } catch (err) {
      setErrMsg((err as { detail?: string })?.detail || String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleSaveEditing = async () => {
    if (!editing) return;
    setBusy(true);
    setErrMsg(null);
    try {
      const next = isNew
        ? [...rules, editing]
        : rules.map((r) => (r.id === editing.id ? editing : r));
      await onSaveRules(next);
      setEditing(null);
      setTestResult(null);
    } catch (err) {
      setErrMsg((err as { detail?: string })?.detail || String(err));
    } finally {
      setBusy(false);
    }
  };

  const updateCol = (idx: number, patch: Partial<CustomLensColumn>) => {
    if (!editing) return;
    const cols = editing.columns.map((c, i) => (i === idx ? { ...c, ...patch } : c));
    setEditing({ ...editing, columns: cols });
  };

  const updateAnomaly = (idx: number, patch: Partial<CustomLensAnomalyRule>) => {
    if (!editing) return;
    const next = editing.anomalyRules.map((a, i) => (i === idx ? { ...a, ...patch } : a));
    setEditing({ ...editing, anomalyRules: next });
  };

  return (
    <div className="settings-section">
      <div className="info-card">
        <div className="page-header-row" style={{ marginBottom: 6 }}>
          <strong>{t('lenses.title')}</strong>
          <button
            type="button"
            className="btn-primary btn-xs"
            disabled={rules.length >= 32}
            onClick={startCreate}
          >
            <Plus size={12} /> {t('lenses.addRule')}
          </button>
        </div>
        <p className="muted-text" style={{ margin: '0 0 6px', fontSize: 12 }}>
          {t('lenses.desc')}
        </p>
        <div className="mono-xs muted-text" style={{ fontSize: 11 }}>
          {t('lenses.builtinList')}
        </div>
      </div>

      {errMsg && <div className="err-box">{errMsg}</div>}

      <div className="info-card" style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
        {rules.length === 0 ? (
          <div className="muted-text" style={{ fontSize: 12, padding: '6px 0' }}>
            {t('lenses.empty')}
          </div>
        ) : (
          rules.map((r) => (
            <div
              key={r.id}
              className="info-kv"
              style={{
                padding: '6px 8px',
                borderRadius: 6,
                background: 'var(--ui-bg)',
                border: '1px solid var(--ui-border)',
              }}
            >
              <div style={{ minWidth: 0, flex: 1 }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                  <strong style={{ fontSize: 12.5 }}>{r.name}</strong>
                  <span className="mini-tag">{r.parserKind}</span>
                  {r.overrideBuiltin && <span className="mini-tag">override</span>}
                </div>
                <code className="mono-xs muted-text truncate" style={{ display: 'block', marginTop: 2 }}>
                  {r.commandPattern}
                </code>
              </div>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <Switch
                  checked={r.enabled}
                  onChange={(v) => void handleToggleRule(r.id, v)}
                />
                <button
                  type="button"
                  className="btn-ghost btn-xs"
                  onClick={() => startEdit(r)}
                >
                  Edit
                </button>
                <button
                  type="button"
                  className="btn-ghost btn-xs text-danger"
                  onClick={() => void handleDeleteRule(r.id)}
                >
                  <Trash2 size={12} />
                </button>
              </div>
            </div>
          ))
        )}
      </div>

      {editing && (
        <div className="info-card" style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
          <div className="form-split-2">
            <label className="form-row">
              <span>Name</span>
              <input
                value={editing.name}
                placeholder="e.g. Queue Depth"
                onChange={(e) => setEditing({ ...editing, name: e.target.value })}
              />
            </label>
            <label className="form-row">
              <span>Command Regex</span>
              <input
                value={editing.commandPattern}
                placeholder="^mycli\s+status"
                onChange={(e) => setEditing({ ...editing, commandPattern: e.target.value })}
              />
            </label>
          </div>

          <div className="form-split-2">
            <label className="form-row">
              <span>Parser Mode</span>
              <select
                value={editing.parserKind}
                onChange={(e) =>
                  setEditing({
                    ...editing,
                    parserKind: e.target.value as CustomLensParserKind,
                  })
                }
              >
                <option value="regex_rows">regex_rows</option>
                <option value="delimited_table">delimited_table</option>
                <option value="json_array">json_array</option>
              </select>
            </label>
            <div className="info-kv" style={{ alignSelf: 'end', paddingBottom: 4 }}>
              <span>{t('lenses.overrideBuiltin')}</span>
              <Switch
                checked={Boolean(editing.overrideBuiltin)}
                onChange={(overrideBuiltin) => setEditing({ ...editing, overrideBuiltin })}
              />
            </div>
          </div>

          {editing.parserKind === 'regex_rows' && (
            <label className="form-row">
              <span>Row Regex (linear-time Rust regex)</span>
              <input
                value={editing.rowRegex ?? ''}
                placeholder="^(\S+)\s+(\d+)\s+(\S+)$"
                onChange={(e) => setEditing({ ...editing, rowRegex: e.target.value })}
              />
            </label>
          )}

          {editing.parserKind === 'delimited_table' && (
            <div className="form-split-2">
              <label className="form-row">
                <span>Delimiter</span>
                <select
                  value={editing.delimiter ?? 'whitespace'}
                  onChange={(e) =>
                    setEditing({
                      ...editing,
                      delimiter: e.target.value as CustomLensDelimiter,
                    })
                  }
                >
                  <option value="whitespace">whitespace</option>
                  <option value="tab">tab</option>
                  <option value="comma">comma (,)</option>
                  <option value="custom">custom</option>
                </select>
              </label>
              <div style={{ display: 'flex', alignItems: 'center', gap: 10, paddingTop: 18 }}>
                <Switch
                  checked={Boolean(editing.hasHeader)}
                  onChange={(hasHeader) => setEditing({ ...editing, hasHeader })}
                />
                <span style={{ fontSize: 12 }}>First line is header</span>
                {editing.delimiter === 'custom' && (
                  <input
                    style={{ width: 64 }}
                    value={editing.customDelimiter ?? '|'}
                    onChange={(e) => setEditing({ ...editing, customDelimiter: e.target.value })}
                  />
                )}
              </div>
            </div>
          )}

          {editing.parserKind === 'json_array' && (
            <label className="form-row">
              <span>Root Path (optional dot path, e.g. items)</span>
              <input
                value={editing.rootPath ?? ''}
                placeholder="items"
                onChange={(e) => setEditing({ ...editing, rootPath: e.target.value })}
              />
            </label>
          )}

          {(editing.parserKind === 'regex_rows' || editing.parserKind === 'json_array') && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
              <div className="page-header-row">
                <span style={{ fontSize: 12, fontWeight: 600 }}>Columns</span>
                <button
                  type="button"
                  className="btn-ghost btn-xs"
                  onClick={() =>
                    setEditing({
                      ...editing,
                      columns: [
                        ...editing.columns,
                        {
                          label: `Col ${editing.columns.length + 1}`,
                          group: editing.columns.length + 1,
                          path: '',
                          numeric: false,
                        },
                      ],
                    })
                  }
                >
                  + Column
                </button>
              </div>
              {editing.columns.map((c, idx) => (
                <div key={idx} style={{ display: 'flex', gap: 6, alignItems: 'center' }}>
                  <input
                    style={{ flex: 1 }}
                    value={c.label}
                    placeholder="Label"
                    onChange={(e) => updateCol(idx, { label: e.target.value })}
                  />
                  {editing.parserKind === 'regex_rows' ? (
                    <input
                      type="number"
                      min={1}
                      max={16}
                      style={{ width: 72 }}
                      value={c.group ?? idx + 1}
                      onChange={(e) => updateCol(idx, { group: Number(e.target.value) || 1 })}
                    />
                  ) : (
                    <input
                      style={{ flex: 1 }}
                      value={c.path ?? ''}
                      placeholder="meta.name"
                      onChange={(e) => updateCol(idx, { path: e.target.value })}
                    />
                  )}
                  <label style={{ display: 'flex', alignItems: 'center', gap: 4, fontSize: 11 }}>
                    <input
                      type="checkbox"
                      checked={Boolean(c.numeric)}
                      onChange={(e) => updateCol(idx, { numeric: e.target.checked })}
                    />
                    Num
                  </label>
                  <button
                    type="button"
                    className="btn-ghost btn-xs text-danger"
                    onClick={() =>
                      setEditing({
                        ...editing,
                        columns: editing.columns.filter((_, i) => i !== idx),
                      })
                    }
                  >
                    <Trash2 size={11} />
                  </button>
                </div>
              ))}
            </div>
          )}

          <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
            <div className="page-header-row">
              <span style={{ fontSize: 12, fontWeight: 600 }}>Anomaly Highlight Rules</span>
              <button
                type="button"
                className="btn-ghost btn-xs"
                onClick={() =>
                  setEditing({
                    ...editing,
                    anomalyRules: [
                      ...editing.anomalyRules,
                      { columnIndex: 0, matchRegex: 'FAILED|ERROR', severity: 'danger', reason: '' },
                    ],
                  })
                }
              >
                + Anomaly Rule
              </button>
            </div>
            {editing.anomalyRules.map((ar, idx) => (
              <div key={idx} style={{ display: 'flex', gap: 6, alignItems: 'center' }}>
                <input
                  type="number"
                  min={0}
                  max={15}
                  style={{ width: 58 }}
                  title="0-based column index"
                  value={ar.columnIndex}
                  onChange={(e) => updateAnomaly(idx, { columnIndex: Number(e.target.value) || 0 })}
                />
                <input
                  style={{ flex: 1 }}
                  value={ar.matchRegex}
                  placeholder="FAILED|ERROR"
                  onChange={(e) => updateAnomaly(idx, { matchRegex: e.target.value })}
                />
                <select
                  value={ar.severity}
                  onChange={(e) =>
                    updateAnomaly(idx, { severity: e.target.value as 'warn' | 'danger' })
                  }
                >
                  <option value="warn">warn</option>
                  <option value="danger">danger</option>
                </select>
                <input
                  style={{ flex: 1 }}
                  value={ar.reason ?? ''}
                  placeholder="Reason"
                  onChange={(e) => updateAnomaly(idx, { reason: e.target.value })}
                />
                <button
                  type="button"
                  className="btn-ghost btn-xs text-danger"
                  onClick={() =>
                    setEditing({
                      ...editing,
                      anomalyRules: editing.anomalyRules.filter((_, i) => i !== idx),
                    })
                  }
                >
                  <Trash2 size={11} />
                </button>
              </div>
            ))}
          </div>

          <div
            style={{
              borderTop: '1px solid var(--ui-border)',
              paddingTop: 8,
              display: 'flex',
              flexDirection: 'column',
              gap: 6,
            }}
          >
            <label className="form-row">
              <span>{t('lenses.sampleCmd')}</span>
              <input value={sampleCmd} onChange={(e) => setSampleCmd(e.target.value)} />
            </label>
            <label className="form-row">
              <span>{t('lenses.sampleOut')}</span>
              <textarea
                rows={4}
                className="mono-xs"
                value={sampleOut}
                onChange={(e) => setSampleOut(e.target.value)}
              />
            </label>
            <div className="page-header-actions">
              <button
                type="button"
                className="btn-secondary btn-xs"
                disabled={busy}
                onClick={() => void handleRunTest()}
              >
                <Play size={11} /> {t('lenses.testRule')}
              </button>
              <button
                type="button"
                className="btn-primary btn-xs"
                disabled={busy || !editing.name.trim() || !editing.commandPattern.trim()}
                onClick={() => void handleSaveEditing()}
              >
                {t('lenses.saveRule')}
              </button>
              <button
                type="button"
                className="btn-ghost btn-xs"
                onClick={() => {
                  setEditing(null);
                  setTestResult(null);
                }}
              >
                {t('lenses.cancelEdit')}
              </button>
            </div>
          </div>

          {testResult && (
            <div className="info-card" style={{ background: 'var(--ui-bg)', padding: 8 }}>
              <div style={{ display: 'flex', gap: 8, alignItems: 'center', fontSize: 11.5, marginBottom: 6 }}>
                <span className="mini-tag">
                  Command: {testResult.commandMatched ? 'Matched' : 'Not matched'}
                </span>
                <span className="mini-tag">Status: {testResult.parseStatus}</span>
                {testResult.table && (
                  <span className="mini-tag">
                    {testResult.table.rows.length} rows · {testResult.table.anomalyRowCount} anomaly
                  </span>
                )}
              </div>
              {testResult.message && (
                <div className="muted-text" style={{ fontSize: 11.5, marginBottom: 6 }}>
                  {testResult.message}
                </div>
              )}
              {testResult.table && (
                <div style={{ overflowX: 'auto' }}>
                  <table className="cluster-table" style={{ width: '100%', fontSize: 11.5 }}>
                    <thead>
                      <tr>
                        {testResult.table.columns.map((c) => (
                          <th key={c.key}>{c.label}</th>
                        ))}
                      </tr>
                    </thead>
                    <tbody>
                      {testResult.table.rows.slice(0, 12).map((row, rIdx) => (
                        <tr key={rIdx} className={`severity-${row.severity}`}>
                          {row.cells.map((cell, cIdx) => (
                            <td key={cIdx}>{cell}</td>
                          ))}
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}
        </div>
      )}
    </div>
  );
};
