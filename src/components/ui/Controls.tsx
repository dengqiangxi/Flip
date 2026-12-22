import React, { useEffect, useState } from 'react';
import { Check, Copy, X } from 'lucide-react';
import { isReducedMotionActive } from '../../lib/useAnimatedPresence';
import { copyTextToClipboard } from '../../lib/notificationCenter';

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
  source?: string;
}

interface RenderedToast extends ToastMessage {
  exiting: boolean;
}

export interface ToastStackProps {
  toasts: ToastMessage[];
  onDismiss?: (id: string) => void;
  onPause?: (id: string) => void;
  onResume?: (id: string) => void;
  copyLabel?: string;
  copiedLabel?: string;
  dismissLabel?: string;
}

export const ToastStack: React.FC<ToastStackProps> = ({
  toasts,
  onDismiss,
  onPause,
  onResume,
  copyLabel = 'Copy',
  copiedLabel = 'Copied',
  dismissLabel = 'Dismiss',
}) => {
  const [rendered, setRendered] = useState<RenderedToast[]>(() =>
    toasts.map((t) => ({ ...t, exiting: false })),
  );
  const [copiedId, setCopiedId] = useState<string | null>(null);

  useEffect(() => {
    if (!copiedId) return;
    const timer = window.setTimeout(() => setCopiedId(null), 1200);
    return () => window.clearTimeout(timer);
  }, [copiedId]);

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
  return (
    <div className="toast-stack">
      {rendered.map((item) => {
        const tone = item.tone ?? 'info';
        const isDanger = tone === 'danger';
        const isCopied = copiedId === item.id;
        return (
          <div
            key={item.id}
            role={isDanger ? 'alert' : 'status'}
            aria-live={isDanger ? 'assertive' : 'polite'}
            aria-atomic="true"
            className={`ui-toast anim-toast tone-${tone} ${item.exiting ? 'is-exiting' : 'is-open'}`}
            aria-hidden={item.exiting ? 'true' : undefined}
            onMouseEnter={() => onPause?.(item.id)}
            onMouseLeave={() => onResume?.(item.id)}
            onFocus={() => onPause?.(item.id)}
            onBlur={(e) => {
              if (!e.currentTarget.contains(e.relatedTarget as Node | null)) {
                onResume?.(item.id);
              }
            }}
          >
            <span className={`toast-dot tone-${tone}`} />
            <span className="ui-toast-text">{item.text}</span>
            <div className="ui-toast-actions">
              <button
                type="button"
                className="ui-toast-btn"
                title={isCopied ? copiedLabel : copyLabel}
                aria-label={isCopied ? copiedLabel : copyLabel}
                onClick={() => {
                  void copyTextToClipboard(item.text).then((ok) => {
                    if (ok) setCopiedId(item.id);
                  });
                }}
              >
                {isCopied ? <Check size={12} /> : <Copy size={12} />}
              </button>
              {onDismiss && (
                <button
                  type="button"
                  className="ui-toast-btn"
                  title={dismissLabel}
                  aria-label={dismissLabel}
                  onClick={() => onDismiss(item.id)}
                >
                  <X size={12} />
                </button>
              )}
            </div>
          </div>
        );
      })}
    </div>
  );
};
