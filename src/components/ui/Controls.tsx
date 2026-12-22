import React, { useCallback, useEffect, useRef, useState } from 'react';
import { Check, Copy, X } from 'lucide-react';
import { isReducedMotionActive } from '../../lib/useAnimatedPresence';
import { getToastTimeoutMs } from '../../lib/toastLifecycle';

interface SwitchProps {
  checked: boolean;
  disabled?: boolean;
  onChange: (next: boolean) => void;
  ariaLabel?: string;
}

export const Switch: React.FC<SwitchProps> = ({
  checked,
  disabled = false,
  onChange,
  ariaLabel,
}) => (
  <button
    type="button"
    role="switch"
    aria-checked={checked}
    aria-label={ariaLabel}
    disabled={disabled}
    className={`ui-switch ${checked ? 'is-on' : ''}`}
    onClick={() => !disabled && onChange(!checked)}
  />
);

export interface SegmentedOption<T extends string> {
  value: T;
  label: string;
}

interface SegmentedProps<T extends string> {
  options: Array<SegmentedOption<T>>;
  value: T;
  onChange: (next: T) => void;
  disabled?: boolean;
}

export function Segmented<T extends string>({
  options,
  value,
  onChange,
  disabled = false,
}: SegmentedProps<T>) {
  return (
    <div className="ui-segmented" role="radiogroup">
      {options.map((opt) => (
        <button
          key={opt.value}
          type="button"
          role="radio"
          aria-checked={value === opt.value}
          disabled={disabled}
          className={`ui-seg-opt ${value === opt.value ? 'active' : ''}`}
          onClick={() => !disabled && onChange(opt.value)}
        >
          {opt.label}
        </button>
      ))}
    </div>
  );
}

export interface ToastMessage {
  id: string;
  text: string;
  tone?: 'ok' | 'info' | 'warn' | 'danger';
}

interface RenderedToast extends ToastMessage {
  exiting: boolean;
}

interface ToastItemProps {
  item: RenderedToast;
  onDismiss: (id: string) => void;
  copyLabel?: string;
  copiedLabel?: string;
  closeLabel?: string;
}

const ToastItem: React.FC<ToastItemProps> = ({
  item,
  onDismiss,
  copyLabel = 'Copy',
  copiedLabel = 'Copied',
  closeLabel = 'Close',
}) => {
  const tone = item.tone ?? 'info';
  const initialTimeoutMs = getToastTimeoutMs(tone);
  const [hovered, setHovered] = useState(false);
  const [focused, setFocused] = useState(false);
  const [copied, setCopied] = useState(false);
  const remainingRef = useRef<number | null>(initialTimeoutMs);
  const startedAtRef = useRef<number | null>(null);
  const copyTimerRef = useRef<number | null>(null);

  const paused = hovered || focused;

  useEffect(() => {
    if (item.exiting || remainingRef.current === null || paused) {
      return;
    }
    const delay = Math.max(0, remainingRef.current);
    startedAtRef.current = Date.now();
    const timer = window.setTimeout(() => {
      remainingRef.current = 0;
      onDismiss(item.id);
    }, delay);
    return () => {
      window.clearTimeout(timer);
      if (startedAtRef.current !== null && remainingRef.current !== null) {
        const elapsed = Date.now() - startedAtRef.current;
        remainingRef.current = Math.max(0, remainingRef.current - elapsed);
        startedAtRef.current = null;
      }
    };
  }, [item.id, item.exiting, paused, onDismiss]);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
    };
  }, []);

  const handleCopy = useCallback(() => {
    if (item.exiting) return;
    void navigator.clipboard?.writeText(item.text).catch(() => {});
    setCopied(true);
    if (copyTimerRef.current !== null) {
      window.clearTimeout(copyTimerRef.current);
    }
    copyTimerRef.current = window.setTimeout(() => {
      setCopied(false);
      copyTimerRef.current = null;
    }, 1500);
  }, [item.exiting, item.text]);

  return (
    <div
      className={`ui-toast anim-toast tone-${tone} ${item.exiting ? 'is-exiting' : 'is-open'}`}
      aria-hidden={item.exiting ? 'true' : undefined}
      onMouseEnter={() => setHovered(true)}
      onMouseLeave={() => setHovered(false)}
      onFocus={() => setFocused(true)}
      onBlur={(e) => {
        if (!e.currentTarget.contains(e.relatedTarget as Node | null)) {
          setFocused(false);
        }
      }}
    >
      <span className={`toast-dot tone-${tone}`} />
      <span className="toast-text">{item.text}</span>
      <div className="toast-actions">
        <button
          type="button"
          className="toast-action-btn"
          aria-label={copied ? copiedLabel : copyLabel}
          title={copied ? copiedLabel : copyLabel}
          disabled={item.exiting}
          onClick={handleCopy}
        >
          {copied ? <Check size={13} /> : <Copy size={13} />}
        </button>
        <button
          type="button"
          className="toast-action-btn"
          aria-label={closeLabel}
          title={closeLabel}
          disabled={item.exiting}
          onClick={() => onDismiss(item.id)}
        >
          <X size={13} />
        </button>
      </div>
    </div>
  );
};

export interface ToastStackProps {
  toasts: ToastMessage[];
  onDismiss: (id: string) => void;
  copyLabel?: string;
  copiedLabel?: string;
  closeLabel?: string;
}

export const ToastStack: React.FC<ToastStackProps> = ({
  toasts,
  onDismiss,
  copyLabel,
  copiedLabel,
  closeLabel,
}) => {
  const [rendered, setRendered] = useState<RenderedToast[]>(() =>
    toasts.map((t) => ({ ...t, exiting: false })),
  );

  useEffect(() => {
    const reduced = isReducedMotionActive();
    if (reduced) {
      setRendered(toasts.map((t) => ({ ...t, exiting: false })));
      return;
    }

    const activeIds = new Set(toasts.map((t) => t.id));
    setRendered((prev) => {
      const next: RenderedToast[] = [];
      const seen = new Set<string>();
      for (const item of prev) {
        if (activeIds.has(item.id)) {
          const fresh = toasts.find((t) => t.id === item.id)!;
          next.push({ ...fresh, exiting: false });
          seen.add(item.id);
        } else {
          next.push({ ...item, exiting: true });
          seen.add(item.id);
        }
      }
      for (const t of toasts) {
        if (!seen.has(t.id)) {
          next.push({ ...t, exiting: false });
        }
      }
      return next;
    });

    const timer = window.setTimeout(() => {
      setRendered((prev) => (prev.some((item) => item.exiting) ? prev.filter((item) => !item.exiting) : prev));
    }, 150);
    return () => window.clearTimeout(timer);
  }, [toasts]);

  if (rendered.length === 0) return null;

  const statusToasts = rendered.filter((item) => (item.tone ?? 'info') !== 'danger');
  const alertToasts = rendered.filter((item) => item.tone === 'danger');

  return (
    <div className="toast-stack">
      {statusToasts.length > 0 && (
        <div className="toast-group" role="status" aria-live="polite" aria-atomic="false">
          {statusToasts.map((item) => (
            <ToastItem
              key={item.id}
              item={item}
              onDismiss={onDismiss}
              copyLabel={copyLabel}
              copiedLabel={copiedLabel}
              closeLabel={closeLabel}
            />
          ))}
        </div>
      )}
      {alertToasts.length > 0 && (
        <div className="toast-group" role="alert" aria-live="assertive" aria-atomic="false">
          {alertToasts.map((item) => (
            <ToastItem
              key={item.id}
              item={item}
              onDismiss={onDismiss}
              copyLabel={copyLabel}
              copiedLabel={copiedLabel}
              closeLabel={closeLabel}
            />
          ))}
        </div>
      )}
    </div>
  );
};
