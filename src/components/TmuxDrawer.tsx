import React, { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  ChevronDown,
  ChevronRight,
  Copy,
  Edit3,
  Eye,
  ExternalLink,
  Layers,
  Lock,
  Play,
  Plus,
  RefreshCw,
  ShieldAlert,
  Terminal,
  Trash2,
  Unlink,
  Users,
  X,
} from 'lucide-react';
import type {
  FlipErrorPayload,
  TmuxAttachConfig,
  TmuxHostInventory,
  TmuxSessionInfo,
} from '../types';
import type { I18nKey } from '../lib/i18n';
import { Dialog, Drawer } from './ui/Dialog';
import { IconButton, InlineBanner } from './ui/Controls';
import {
  clipboardWriteText,
  tmuxCreateSession,
  tmuxCreateWindow,
  tmuxDetachClient,
  tmuxDiscover,
  tmuxKillSession,
  tmuxRenameSession,
} from '../lib/ipc';
import {
  formatTmuxRelativeTime,
  isTmuxAttachAllowed,
  isTmuxKillAllowed,
  isTmuxMutationAllowed,
  requiresTypedTmuxKillConfirm,
  summarizeSessionCommands,
  validateClientTmuxSessionName,
  validateClientTmuxStartDir,
  validateClientTmuxWindowName,
} from '../lib/tmuxHelpers';
import type { AnimationPhase } from '../lib/useAnimatedPresence';

export interface TmuxDrawerProps {
  mode: 'drawer' | 'modal';
  hostId: string;
  hostLabel?: string;
  sourceSessionId?: string | null;
  sourcePrivateMode?: boolean;
  initialOpenCreate?: boolean;
  socketName?: string | null;
  phase?: AnimationPhase;
  t: (key: I18nKey) => string;
  isZh: boolean;
  onAttachSession: (
    hostId: string,
    attach: TmuxAttachConfig,
    opts?: { privateMode?: boolean; controlMode?: boolean; sourceSessionId?: string | null },
  ) => void;
  onFocusExistingSession?: (sessionId: string) => void;
  onNotify?: (text: string, tone?: 'ok' | 'info' | 'warn' | 'danger') => void;
  onClose: () => void;
}

function extractErrText(err: unknown): { code?: string; message: string } {
  if (err && typeof err === 'object') {
    const p = err as Partial<FlipErrorPayload> & { message?: string };
    return {
      code: p.code,
      message: p.detail || p.message || String(err),
    };
  }
  return { message: String(err) };
}

export const TmuxDrawer: React.FC<TmuxDrawerProps> = ({
  mode,
  hostId,
  hostLabel,
  sourceSessionId,
  sourcePrivateMode = false,
  initialOpenCreate = false,
  socketName,
  phase = 'open',
  t,
  isZh,
  onAttachSession,
  onFocusExistingSession,
  onNotify,
  onClose,
}) => {
  const [inventory, setInventory] = useState<TmuxHostInventory | null>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [noActiveSsh, setNoActiveSsh] = useState(false);
  const [usedOnDemand, setUsedOnDemand] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [expandedSessions, setExpandedSessions] = useState<Record<string, boolean>>({});

  // Create session form state
  const [createOpen, setCreateOpen] = useState(initialOpenCreate);
  const [newName, setNewName] = useState('');
  const [newWindowName, setNewWindowName] = useState('');
  const [newStartDir, setNewStartDir] = useState('');
  const [attachAfterCreate, setAttachAfterCreate] = useState(true);

  // Inline rename / new-window / kill confirmation state
  const [renamingSession, setRenamingSession] = useState<TmuxSessionInfo | null>(null);
  const [renameInput, setRenameInput] = useState('');
  const [newWinTarget, setNewWinTarget] = useState<TmuxSessionInfo | null>(null);
  const [newWinName, setNewWinName] = useState('');
  const [newWinDir, setNewWinDir] = useState('');
  const [killTarget, setKillTarget] = useState<TmuxSessionInfo | null>(null);
  const [killTypedName, setKillTypedName] = useState('');

  const loadInventory = useCallback(
    async (onDemand: boolean) => {
      setLoading(true);
      setError(null);
      setNoActiveSsh(false);
      try {
        const inv = await tmuxDiscover({
          hostId,
          sourceSessionId: sourceSessionId ?? null,
          socketName: socketName ?? null,
          onDemandConnect: onDemand,
          acceptNewHostKeys: false,
        });
        setInventory(inv);
        if (onDemand) setUsedOnDemand(true);
        if (inv.sessions.length > 0) {
          setExpandedSessions((prev) =>
            Object.keys(prev).length > 0 ? prev : { [inv.sessions[0].id]: true },
          );
        }
      } catch (err) {
        const parsed = extractErrText(err);
        if (parsed.code === 'TMUX_NO_ACTIVE_SSH_SESSION') {
          setNoActiveSsh(true);
          setInventory(null);
        } else {
          setError(parsed.message);
        }
      } finally {
        setLoading(false);
      }
    },
    [hostId, sourceSessionId, socketName],
  );

  useEffect(() => {
    void loadInventory(false);
  }, [loadInventory]);

  const canAttach = inventory ? isTmuxAttachAllowed(inventory) : false;
  const canMutate = inventory ? isTmuxMutationAllowed(inventory) : false;
  const canKill = inventory ? isTmuxKillAllowed(inventory) : false;
  const supportsStartDir = inventory ? inventory.capabilities.supportsStartDir : true;

  const handleAttach = (
    sess: TmuxSessionInfo,
    readOnly: boolean,
    windowId?: string,
    controlMode = false,
  ) => {
    if (!inventory || !canAttach) return;
    onAttachSession(
      hostId,
      {
        sessionName: sess.name,
        sessionId: sess.id,
        windowId: readOnly ? null : windowId ?? null,
        socketName: inventory.socketName ?? socketName ?? null,
        readOnly,
        createIfMissing: false,
        expectedIdentity: sess.identity,
        tmuxVersion: inventory.versionMajorMinor ?? null,
        intent: 'manual_initial',
      },
      {
        privateMode: sourcePrivateMode,
        controlMode,
        sourceSessionId: controlMode ? (sourceSessionId ?? null) : null,
      },
    );
    if (mode === 'modal') onClose();
  };

  const handleCreateSession = async () => {
    const nameErr = validateClientTmuxSessionName(newName);
    if (nameErr) {
      setError(t('tmux.invalidName'));
      return;
    }
    if (validateClientTmuxWindowName(newWindowName)) {
      setError(t('tmux.invalidFormatChars'));
      return;
    }
    if (validateClientTmuxStartDir(newStartDir)) {
      setError(t('tmux.invalidFormatChars'));
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const res = await tmuxCreateSession({
        hostId,
        sourceSessionId: sourceSessionId ?? null,
        name: newName.trim(),
        windowName: newWindowName.trim() || null,
        startDir: supportsStartDir ? newStartDir.trim() || null : null,
        socketName: inventory?.socketName ?? socketName ?? null,
        onDemandConnect: usedOnDemand,
        acceptNewHostKeys: false,
      });
      if (res.outcomeUnknown) {
        onNotify?.(t('tmux.outcomeUnknownWarn'), 'warn');
        await loadInventory(usedOnDemand);
        return;
      }
      if (res.status !== 'succeeded') {
        setError(res.message || 'tmux new-session failed');
        return;
      }
      const createdName = newName.trim();
      setNewName('');
      setNewWindowName('');
      setNewStartDir('');
      setCreateOpen(false);
      onNotify?.(res.message || `tmux: ${createdName}`, 'ok');
      if (attachAfterCreate && canAttach && res.createdIdentity) {
        onAttachSession(
          hostId,
          {
            sessionName: res.createdIdentity.sessionName,
            sessionId: res.createdIdentity.sessionId,
            socketName: res.createdIdentity.socketName ?? null,
            readOnly: false,
            createIfMissing: false,
            expectedIdentity: res.createdIdentity,
            tmuxVersion: inventory?.versionMajorMinor ?? null,
            intent: 'manual_initial',
          },
          { privateMode: sourcePrivateMode },
        );
        if (mode === 'modal') {
          onClose();
          return;
        }
      }
      await loadInventory(usedOnDemand);
    } catch (err) {
      setError(extractErrText(err).message);
    } finally {
      setBusy(false);
    }
  };

  const handleRenameSubmit = async () => {
    if (!renamingSession) return;
    if (validateClientTmuxSessionName(renameInput)) {
      setError(t('tmux.invalidName'));
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const res = await tmuxRenameSession({
        hostId,
        sourceSessionId: sourceSessionId ?? null,
        expectedIdentity: renamingSession.identity,
        newName: renameInput.trim(),
        onDemandConnect: usedOnDemand,
      });
      if (res.outcomeUnknown) {
        onNotify?.(t('tmux.outcomeUnknownWarn'), 'warn');
      } else if (res.status !== 'succeeded') {
        setError(res.message || 'rename failed');
        return;
      } else {
        onNotify?.(res.message || 'Renamed', 'ok');
      }
      setRenamingSession(null);
      setRenameInput('');
      await loadInventory(usedOnDemand);
    } catch (err) {
      setError(extractErrText(err).message);
    } finally {
      setBusy(false);
    }
  };

  const handleCreateWindowSubmit = async () => {
    if (!newWinTarget) return;
    if (validateClientTmuxWindowName(newWinName) || validateClientTmuxStartDir(newWinDir)) {
      setError(t('tmux.invalidFormatChars'));
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const res = await tmuxCreateWindow({
        hostId,
        sourceSessionId: sourceSessionId ?? null,
        expectedIdentity: newWinTarget.identity,
        windowName: newWinName.trim() || null,
        startDir: supportsStartDir ? newWinDir.trim() || null : null,
        onDemandConnect: usedOnDemand,
      });
      if (res.outcomeUnknown) {
        onNotify?.(t('tmux.outcomeUnknownWarn'), 'warn');
      } else if (res.status !== 'succeeded') {
        setError(res.message || 'new-window failed');
        return;
      } else {
        onNotify?.(res.message || 'Window created', 'ok');
      }
      setNewWinTarget(null);
      setNewWinName('');
      setNewWinDir('');
      await loadInventory(usedOnDemand);
    } catch (err) {
      setError(extractErrText(err).message);
    } finally {
      setBusy(false);
    }
  };

  const handleDetachRemoteClient = async (tty: string) => {
    setBusy(true);
    setError(null);
    try {
      const res = await tmuxDetachClient({
        hostId,
        sourceSessionId: sourceSessionId ?? null,
        clientTty: tty,
        socketName: inventory?.socketName ?? socketName ?? null,
        socketFrozen: Boolean(inventory),
        expectedConnectionIdentityHash: inventory?.connectionIdentityHash ?? null,
        onDemandConnect: usedOnDemand,
      });
      if (res.outcomeUnknown) {
        onNotify?.(t('tmux.outcomeUnknownWarn'), 'warn');
      } else if (res.status !== 'succeeded') {
        setError(res.message || 'detach-client failed');
        return;
      } else {
        onNotify?.(res.message || `Detached ${tty}`, 'ok');
      }
      await loadInventory(usedOnDemand);
    } catch (err) {
      setError(extractErrText(err).message);
    } finally {
      setBusy(false);
    }
  };

  const handleKillSessionSubmit = async () => {
    if (!killTarget || !inventory) return;
    const typedRequired = requiresTypedTmuxKillConfirm(inventory);
    const confirmName = typedRequired ? killTypedName.trim() : killTarget.name;
    if (confirmName !== killTarget.name) return;
    setBusy(true);
    setError(null);
    try {
      const res = await tmuxKillSession({
        hostId,
        sourceSessionId: sourceSessionId ?? null,
        expectedIdentity: killTarget.identity,
        confirmSessionName: confirmName,
        onDemandConnect: usedOnDemand,
      });
      if (res.outcomeUnknown) {
        onNotify?.(t('tmux.outcomeUnknownWarn'), 'warn');
      } else if (res.status !== 'succeeded') {
        setError(res.message || 'kill-session failed');
        return;
      } else {
        onNotify?.(res.message || 'Session killed', 'ok');
      }
      setKillTarget(null);
      setKillTypedName('');
      await loadInventory(usedOnDemand);
    } catch (err) {
      setError(extractErrText(err).message);
    } finally {
      setBusy(false);
    }
  };

  const nowMs = Date.now();
  const titleLabel = inventory?.hostLabel || hostLabel || hostId;
  const typedKillRequired = inventory ? requiresTypedTmuxKillConfirm(inventory) : true;

  const body = (
    <div
      style={{
        display: 'flex',
        flexDirection: 'column',
        height: '100%',
        minHeight: 0,
        gap: 10,
      }}
    >
      {/* Header */}
      <div
        className="page-header-row"
        style={{
          padding: mode === 'drawer' ? '10px 12px 8px' : '0 0 8px',
          borderBottom: '1px solid var(--ui-border)',
          flexShrink: 0,
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: 6, minWidth: 0, flexWrap: 'wrap' }}>
          <Layers size={14} />
          <strong style={{ fontSize: 13 }}>{t('tmux.title')}</strong>
          <span className="mini-tag">{titleLabel}</span>
          {inventory?.environment === 'prod' && (
            <span className="mini-tag" style={{ color: 'var(--ui-danger, #ef4444)' }}>
              PROD
            </span>
          )}
          {inventory?.protectionMode && inventory.protectionMode !== 'standard' && (
            <span className="mini-tag" style={{ color: 'var(--ui-warn, #d97706)' }}>
              <Lock size={10} /> {inventory.protectionMode}
            </span>
          )}
          {inventory?.versionRaw && <span className="mini-tag mono-xs">{inventory.versionRaw}</span>}
          {inventory?.socketName && (
            <span className="mini-tag mono-xs">-L {inventory.socketName}</span>
          )}
        </div>
        <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexShrink: 0 }}>
          {inventory?.installed && canMutate && (
            <button
              type="button"
              className="btn-primary btn-xs"
              disabled={busy || loading}
              onClick={() => setCreateOpen((v) => !v)}
            >
              <Plus size={12} /> {t('tmux.newSession')}
            </button>
          )}
          <IconButton
            label={t('tmux.refresh')}
            className="btn-ghost btn-xs"
            disabled={loading || busy}
            onClick={() => void loadInventory(usedOnDemand)}
            title={t('tmux.refresh')}
          >
            <RefreshCw size={12} className={loading ? 'spin' : undefined} />
          </IconButton>
          <IconButton
            label={t('pane.close')}
            title={t('pane.close')}
            className="btn-ghost btn-xs"
            onClick={onClose}
          >
            <X size={13} />
          </IconButton>
        </div>
      </div>

      <div
        style={{
          flex: 1,
          minHeight: 0,
          overflowY: 'auto',
          display: 'flex',
          flexDirection: 'column',
          gap: 8,
          padding: mode === 'drawer' ? '0 12px 12px' : '0 2px 4px',
        }}
      >
        {sourcePrivateMode && (
          <InlineBanner tone="warn" className="warn-box" style={{ fontSize: 11.5 }}>
            {t('tmux.privateInheritHint')}
          </InlineBanner>
        )}

        {inventory?.protectionMode === 'strict_readonly' && (
          <InlineBanner
            tone="warn"
            className="warn-box"
            style={{ fontSize: 11.5, display: 'flex', gap: 6, alignItems: 'flex-start' }}
            icon={<ShieldAlert size={14} style={{ flexShrink: 0, marginTop: 1 }} />}
          >
            <span>{t('tmux.strictReadonlyBanner')}</span>
          </InlineBanner>
        )}

        {inventory?.incomplete && (
          <InlineBanner
            tone="error"
            className="err-box"
            style={{ fontSize: 11.5, display: 'flex', gap: 6, alignItems: 'flex-start' }}
            icon={<AlertTriangle size={14} style={{ flexShrink: 0, marginTop: 1 }} />}
          >
            <span>{t('tmux.incompleteBanner')}</span>
          </InlineBanner>
        )}

        {inventory?.installed &&
          inventory.versionMajorMinor &&
          !inventory.capabilities.supportsStrongIdentity && (
            <InlineBanner tone="warn" className="warn-box" style={{ fontSize: 11.5 }}>
              {t('tmux.legacyBanner')}
            </InlineBanner>
          )}

        {error && <InlineBanner tone="error" className="err-box">{error}</InlineBanner>}

        {/* Create Session Inline Panel */}
        {createOpen && canMutate && (
          <div className="info-card" style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
            <strong style={{ fontSize: 12.5 }}>{t('tmux.newSession')}</strong>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
              <label style={{ fontSize: 11.5 }}>
                <span className="muted-text">{t('tmux.sessionNameLabel')}</span>
                <input
                  type="text"
                  className="ui-input"
                  value={newName}
                  placeholder={t('tmux.sessionNamePlaceholder')}
                  onChange={(e) => setNewName(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter') void handleCreateSession();
                  }}
                />
              </label>
              <label style={{ fontSize: 11.5 }}>
                <span className="muted-text">{t('tmux.windowNameLabel')}</span>
                <input
                  type="text"
                  className="ui-input"
                  value={newWindowName}
                  placeholder="main"
                  onChange={(e) => setNewWindowName(e.target.value)}
                />
              </label>
              <label style={{ fontSize: 11.5 }}>
                <span className="muted-text">{t('tmux.startDirLabel')}</span>
                <input
                  type="text"
                  className="ui-input"
                  value={newStartDir}
                  disabled={!supportsStartDir}
                  placeholder={supportsStartDir ? '/opt/app' : t('tmux.startDirUnsupported')}
                  onChange={(e) => setNewStartDir(e.target.value)}
                />
              </label>
              {canAttach && (
                <label style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: 11.5 }}>
                  <input
                    type="checkbox"
                    checked={attachAfterCreate}
                    onChange={(e) => setAttachAfterCreate(e.target.checked)}
                  />
                  <span>{t('tmux.attachAfterCreate')}</span>
                </label>
              )}
            </div>
            <div style={{ display: 'flex', gap: 6, justifyContent: 'flex-end' }}>
              <button
                type="button"
                className="btn-ghost btn-xs"
                onClick={() => setCreateOpen(false)}
              >
                {t('auth.cancel')}
              </button>
              <button
                type="button"
                className="btn-primary btn-xs"
                disabled={busy || !newName.trim()}
                onClick={() => void handleCreateSession()}
              >
                <Plus size={12} /> {t('tmux.newSession')}
              </button>
            </div>
          </div>
        )}

        {/* Kill Confirmation Box */}
        {killTarget && inventory && (
          <div
            className="info-card"
            style={{
              borderColor: 'var(--ui-danger, #ef4444)',
              display: 'flex',
              flexDirection: 'column',
              gap: 8,
            }}
          >
            <strong style={{ fontSize: 12.5, color: 'var(--ui-danger, #ef4444)' }}>
              {t('tmux.killConfirmTitle')}: {killTarget.name} ({killTarget.id})
            </strong>
            <div style={{ fontSize: 11.5 }}>{t('tmux.killConfirmWarn')}</div>
            <div className="mono-xs muted-text" style={{ fontSize: 11 }}>
              {t('tmux.windows')}: {killTarget.windowsCount} · {t('tmux.clients')}:{' '}
              {killTarget.attachedClients}
              {summarizeSessionCommands(killTarget).length > 0
                ? ` · ${summarizeSessionCommands(killTarget).join(', ')}`
                : ''}
            </div>
            {typedKillRequired && (
              <label style={{ fontSize: 11.5 }}>
                <span className="muted-text">
                  {t('tmux.killTypeNamePrompt')}: <code>{killTarget.name}</code>
                </span>
                <input
                  type="text"
                  className="ui-input"
                  value={killTypedName}
                  placeholder={killTarget.name}
                  onChange={(e) => setKillTypedName(e.target.value)}
                />
              </label>
            )}
            <div style={{ display: 'flex', gap: 6, justifyContent: 'flex-end' }}>
              <button
                type="button"
                className="btn-ghost btn-xs"
                onClick={() => {
                  setKillTarget(null);
                  setKillTypedName('');
                }}
              >
                {t('auth.cancel')}
              </button>
              <button
                type="button"
                className="btn-danger btn-xs"
                disabled={busy || (typedKillRequired && killTypedName.trim() !== killTarget.name)}
                onClick={() => void handleKillSessionSubmit()}
              >
                <Trash2 size={12} /> {t('tmux.killSession')}
              </button>
            </div>
          </div>
        )}

        {/* No active SSH session state */}
        {!loading && noActiveSsh && (
          <div className="info-card" style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
            <strong style={{ fontSize: 12.5 }}>{t('tmux.noActiveSshTitle')}</strong>
            <p className="muted-text" style={{ margin: 0, fontSize: 12 }}>
              {t('tmux.noActiveSshDesc')}
            </p>
            <div>
              <button
                type="button"
                className="btn-primary btn-xs"
                disabled={busy}
                onClick={() => void loadInventory(true)}
              >
                <Play size={12} /> {t('tmux.probeOnDemand')}
              </button>
            </div>
          </div>
        )}

        {/* Not installed state */}
        {!loading && inventory && !inventory.installed && (
          <div className="info-card" style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
            <strong style={{ fontSize: 12.5 }}>{t('tmux.notInstalledTitle')}</strong>
            <p className="muted-text" style={{ margin: 0, fontSize: 12 }}>
              {t('tmux.notInstalledDesc')}
            </p>
            <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
              <code className="mono-xs" style={{ padding: '4px 6px', borderRadius: 4, background: 'var(--ui-bg)' }}>
                sudo apt install -y tmux || sudo dnf install -y tmux || brew install tmux
              </code>
              <button
                type="button"
                className="btn-ghost btn-xs"
                onClick={() => {
                  void clipboardWriteText('sudo apt install -y tmux || sudo dnf install -y tmux || brew install tmux');
                  onNotify?.('Copied install command', 'ok');
                }}
              >
                <Copy size={11} />
              </button>
            </div>
          </div>
        )}

        {/* No running tmux server */}
        {!loading && inventory && inventory.installed && inventory.sessions.length === 0 && (
          <div className="info-card" style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
            <strong style={{ fontSize: 12.5 }}>{t('tmux.noServerTitle')}</strong>
            <p className="muted-text" style={{ margin: 0, fontSize: 12 }}>
              {t('tmux.noServerDesc')}
            </p>
            {canMutate && (
              <div>
                <button
                  type="button"
                  className="btn-primary btn-xs"
                  onClick={() => setCreateOpen(true)}
                >
                  <Plus size={12} /> {t('tmux.newSession')}
                </button>
              </div>
            )}
          </div>
        )}

        {/* Session List */}
        {!loading &&
          inventory &&
          inventory.sessions.map((sess) => {
            const expanded = Boolean(expandedSessions[sess.id]);
            const localTabId = sess.flipAttachedSessionIds[0] ?? null;
            return (
              <div
                key={sess.id}
                className="info-card"
                style={{ display: 'flex', flexDirection: 'column', gap: 6, padding: '8px 10px' }}
              >
                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, flexWrap: 'wrap' }}>
                  <button
                    type="button"
                    className="btn-ghost btn-xs"
                    style={{ padding: '2px 4px', display: 'flex', alignItems: 'center', gap: 5 }}
                    onClick={() =>
                      setExpandedSessions((prev) => ({ ...prev, [sess.id]: !prev[sess.id] }))
                    }
                  >
                    {expanded ? <ChevronDown size={13} /> : <ChevronRight size={13} />}
                    <Terminal size={12} />
                    <strong style={{ fontSize: 12.5 }}>{sess.name}</strong>
                    <span className="mini-tag mono-xs">{sess.id}</span>
                  </button>

                  <div style={{ display: 'flex', alignItems: 'center', gap: 4, flexWrap: 'wrap' }}>
                    {localTabId && onFocusExistingSession ? (
                      <button
                        type="button"
                        className="btn-primary btn-xs"
                        onClick={() => {
                          onFocusExistingSession(localTabId);
                          if (mode === 'modal') onClose();
                        }}
                      >
                        <ExternalLink size={11} /> {t('tmux.focusLocalTab')}
                      </button>
                    ) : (
                      <button
                        type="button"
                        className="btn-primary btn-xs"
                        disabled={!canAttach || busy}
                        onClick={() => handleAttach(sess, false)}
                      >
                        <Play size={11} /> {t('tmux.attach')}
                      </button>
                    )}
                    {inventory.capabilities.supportsStrongIdentity && (
                      <button
                        type="button"
                        className="btn-secondary btn-xs"
                        disabled={!canAttach || busy}
                        title={t('tmux.ccAttachTooltip')}
                        onClick={() => handleAttach(sess, false, undefined, true)}
                      >
                        <Layers size={11} /> {t('tmux.ccAttachBtn')}
                      </button>
                    )}
                    <button
                      type="button"
                      className="btn-secondary btn-xs"
                      disabled={!canAttach || busy}
                      title={t('tmux.attachReadOnly')}
                      onClick={() => handleAttach(sess, true)}
                    >
                      <Eye size={11} /> {t('tmux.readOnlyBadge')}
                    </button>
                    {localTabId && (
                      <button
                        type="button"
                        className="btn-ghost btn-xs"
                        disabled={!canAttach || busy}
                        title={t('tmux.openNewTab')}
                        onClick={() => handleAttach(sess, false)}
                      >
                        <Plus size={11} />
                      </button>
                    )}
                    <button
                      type="button"
                      className="btn-ghost btn-xs"
                      disabled={!canMutate || busy}
                      title={t('tmux.rename')}
                      onClick={() => {
                        setRenamingSession(sess);
                        setRenameInput(sess.name);
                      }}
                    >
                      <Edit3 size={11} />
                    </button>
                    <button
                      type="button"
                      className="btn-ghost btn-xs"
                      disabled={!canMutate || busy}
                      title={t('tmux.newWindow')}
                      onClick={() => {
                        setNewWinTarget(sess);
                        setNewWinName('');
                        setNewWinDir('');
                      }}
                    >
                      <Plus size={11} />
                    </button>
                    <button
                      type="button"
                      className="btn-ghost btn-xs"
                      disabled={!canKill || busy}
                      title={t('tmux.killSession')}
                      style={{ color: canKill ? 'var(--ui-danger, #ef4444)' : undefined }}
                      onClick={() => {
                        setKillTarget(sess);
                        setKillTypedName('');
                      }}
                    >
                      <Trash2 size={11} />
                    </button>
                  </div>
                </div>

                {/* Metadata row */}
                <div
                  className="muted-text"
                  style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 11, flexWrap: 'wrap' }}
                >
                  <span>
                    {t('tmux.windows')}: {sess.windowsCount}
                  </span>
                  <span>
                    <Users size={10} style={{ verticalAlign: 'middle', marginRight: 2 }} />
                    {sess.attachedClients > 0
                      ? `${sess.attachedClients}`
                      : t('tmux.noClients')}
                  </span>
                  <span>
                    {formatTmuxRelativeTime(sess.activityEpochSecs ?? sess.createdEpochSecs, nowMs, isZh)}
                  </span>
                  <span className="mini-tag" style={{ fontSize: 10 }}>
                    {sess.identity.identityStrength === 'strong'
                      ? t('tmux.strongIdentity')
                      : t('tmux.weakIdentity')}
                  </span>
                  {localTabId && (
                    <span className="mini-tag" style={{ color: 'var(--ui-ok, #16a34a)', fontSize: 10 }}>
                      {t('tmux.localAttachedBadge')}
                    </span>
                  )}
                </div>

                {/* Inline Rename Row */}
                {renamingSession?.id === sess.id && (
                  <div style={{ display: 'flex', gap: 6, alignItems: 'center', marginTop: 4 }}>
                    <input
                      type="text"
                      className="ui-input"
                      value={renameInput}
                      onChange={(e) => setRenameInput(e.target.value)}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter') void handleRenameSubmit();
                      }}
                    />
                    <button
                      type="button"
                      className="btn-primary btn-xs"
                      disabled={busy}
                      onClick={() => void handleRenameSubmit()}
                    >
                      {t('settings.save')}
                    </button>
                    <button
                      type="button"
                      className="btn-ghost btn-xs"
                      onClick={() => setRenamingSession(null)}
                    >
                      {t('auth.cancel')}
                    </button>
                  </div>
                )}

                {/* Inline New Window Row */}
                {newWinTarget?.id === sess.id && (
                  <div style={{ display: 'flex', gap: 6, alignItems: 'center', flexWrap: 'wrap', marginTop: 4 }}>
                    <input
                      type="text"
                      className="ui-input"
                      style={{ flex: 1, minWidth: 110 }}
                      value={newWinName}
                      placeholder={t('tmux.windowNameLabel')}
                      onChange={(e) => setNewWinName(e.target.value)}
                    />
                    {supportsStartDir && (
                      <input
                        type="text"
                        className="ui-input"
                        style={{ flex: 1, minWidth: 110 }}
                        value={newWinDir}
                        placeholder="/opt/app"
                        onChange={(e) => setNewWinDir(e.target.value)}
                      />
                    )}
                    <button
                      type="button"
                      className="btn-primary btn-xs"
                      disabled={busy}
                      onClick={() => void handleCreateWindowSubmit()}
                    >
                      {t('tmux.newWindow')}
                    </button>
                    <button
                      type="button"
                      className="btn-ghost btn-xs"
                      onClick={() => setNewWinTarget(null)}
                    >
                      {t('auth.cancel')}
                    </button>
                  </div>
                )}

                {/* Expanded Windows, Panes & Clients */}
                {expanded && (
                  <div
                    style={{
                      display: 'flex',
                      flexDirection: 'column',
                      gap: 6,
                      marginTop: 4,
                      paddingTop: 6,
                      borderTop: '1px solid var(--ui-border)',
                    }}
                  >
                    {sess.windows.map((win) => (
                      <div
                        key={win.id}
                        style={{
                          padding: '5px 7px',
                          borderRadius: 6,
                          background: 'var(--ui-bg)',
                          border: '1px solid var(--ui-border)',
                          display: 'flex',
                          flexDirection: 'column',
                          gap: 3,
                        }}
                      >
                        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 6 }}>
                          <div style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: 11.5 }}>
                            <span className="mono-xs">
                              #{win.index} {win.name}
                              {win.active ? '*' : ''}
                            </span>
                            <span className="mini-tag mono-xs">{win.id}</span>
                          </div>
                          <div style={{ display: 'flex', gap: 4 }}>
                            <button
                              type="button"
                              className="btn-ghost btn-xs"
                              disabled={!canAttach || busy}
                              onClick={() => handleAttach(sess, false, win.id)}
                            >
                              <Play size={10} /> {t('tmux.attachWindow')}
                            </button>
                          </div>
                        </div>
                        {win.panes.map((pane) => (
                          <div
                            key={pane.id}
                            className="mono-xs muted-text"
                            style={{ fontSize: 10.5, paddingLeft: 10, display: 'flex', gap: 6, flexWrap: 'wrap' }}
                          >
                            <span>{pane.id}</span>
                            <strong>{pane.currentCommand || 'shell'}</strong>
                            <span className="truncate" style={{ maxWidth: 220 }}>
                              {pane.currentPath}
                            </span>
                            <span>
                              {pane.width}×{pane.height}
                            </span>
                            {pane.dead && (
                              <span style={{ color: 'var(--ui-danger, #ef4444)' }}>[dead]</span>
                            )}
                          </div>
                        ))}
                      </div>
                    ))}

                    {sess.clients.length > 0 && (
                      <div style={{ display: 'flex', flexDirection: 'column', gap: 3 }}>
                        <span className="muted-text" style={{ fontSize: 11 }}>
                          {t('tmux.clients')} ({sess.clients.length})
                        </span>
                        {sess.clients.map((cl) => (
                          <div
                            key={cl.tty}
                            className="mono-xs"
                            style={{
                              display: 'flex',
                              alignItems: 'center',
                              justifyContent: 'space-between',
                              gap: 6,
                              padding: '3px 6px',
                              borderRadius: 5,
                              background: 'var(--ui-bg)',
                              fontSize: 11,
                            }}
                          >
                            <span>
                              {cl.tty} · {cl.width}×{cl.height}
                              {cl.readOnly ? ' (ro)' : ''}
                            </span>
                            <button
                              type="button"
                              className="btn-ghost btn-xs"
                              disabled={!canMutate || busy}
                              onClick={() => void handleDetachRemoteClient(cl.tty)}
                            >
                              <Unlink size={10} /> {t('tmux.detachClient')}
                            </button>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                )}
              </div>
            );
          })}
      </div>
    </div>
  );

  if (mode === 'modal') {
    return (
      <Dialog
        open
        onClose={onClose}
        ariaLabel={t('tmux.title')}
        cardStyle={{ width: 640, maxWidth: '92vw', maxHeight: '82vh', display: 'flex', flexDirection: 'column', padding: 16 }}
      >
        {body}
      </Dialog>
    );
  }

  const isExiting = phase === 'exiting';
  return (
    <Drawer
      open={!isExiting && phase !== 'closed'}
      externalPhase={phase}
      onClose={onClose}
      modal={false}
      ariaLabel={t('tmux.title')}
      className={`pane-blocks-drawer inline-sftp-drawer anim-drawer is-${phase}`}
      style={{
        width: 390,
        maxWidth: '50%',
        display: 'flex',
        flexDirection: 'column',
      }}
    >
      {body}
    </Drawer>
  );
};
