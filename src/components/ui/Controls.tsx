import React, { useEffect, useId, useRef, useState } from 'react';
import { Check, Copy, X } from 'lucide-react';
import type { I18nKey } from '../../lib/i18n';
import { isReducedMotionActive } from '../../lib/useAnimatedPresence';
import { copyTextToClipboard } from '../../lib/notificationCenter';

export function EnvironmentBadge({ env, t }: { env: string; t: (key: I18nKey) => string }) {
  return (
    <span className="host-env-label" data-env={env}>
      {env === 'unknown' ? t('hosts.rowUnknown') : env.toUpperCase()}
    </span>
  );
}

type SwitchAccessibleName =
  | { ariaLabel: string; ariaLabelledBy?: never }
  | { ariaLabel?: never; ariaLabelledBy: string };

export type SwitchProps = {
  checked: boolean;
  disabled?: boolean;
  onChange: (next: boolean) => void;
  id?: string;
  title?: string;
} & SwitchAccessibleName;

export const Switch: React.FC<SwitchProps> = ({
  checked,
  disabled = false,
  onChange,
  ariaLabel,
  ariaLabelledBy,
  id,
  title,
}) => (
  <button
    id={id}
    type="button"
    role="switch"
    aria-checked={checked}
    aria-label={ariaLabel}
    aria-labelledby={ariaLabelledBy}
    title={title}
    disabled={disabled}
    className={`ui-switch ${checked ? 'is-on' : ''}`}
    onClick={() => !disabled && onChange(!checked)}
  />
);

export interface SegmentedOption<T extends string> {
  value: T;
  label: string;
}

export interface SegmentedProps<T extends string> {
  role?: 'radiogroup' | 'tablist';
  options: Array<SegmentedOption<T>>;
  value: T;
  onChange: (next: T) => void;
  disabled?: boolean;
  ariaLabel?: string;
  ariaLabelledBy?: string;
}

export function Segmented<T extends string>({
  role = 'radiogroup',
  options,
  value,
  onChange,
  disabled = false,
  ariaLabel,
  ariaLabelledBy,
}: SegmentedProps<T>) {
  const btnRefs = useRef<Array<HTMLButtonElement | null>>([]);
  const activeIdx = options.findIndex((opt) => opt.value === value);
  const tabStopIdx = activeIdx >= 0 ? activeIdx : 0;

  const handleKeyDown = (e: React.KeyboardEvent<HTMLButtonElement>, idx: number) => {
    if (disabled || options.length === 0) return;
    let nextIdx: number | null = null;
    if (e.key === 'ArrowRight' || e.key === 'ArrowDown') {
      nextIdx = (idx + 1) % options.length;
    } else if (e.key === 'ArrowLeft' || e.key === 'ArrowUp') {
      nextIdx = (idx - 1 + options.length) % options.length;
    } else if (e.key === 'Home') {
      nextIdx = 0;
    } else if (e.key === 'End') {
      nextIdx = options.length - 1;
    }
    if (nextIdx === null) return;
    e.preventDefault();
    onChange(options[nextIdx].value);
    btnRefs.current[nextIdx]?.focus();
  };

  return (
    <div
      className="ui-segmented"
      role={role}
      aria-label={ariaLabel}
      aria-labelledby={ariaLabelledBy}
    >
      {options.map((opt, idx) => (
        <button
          key={opt.value}
          ref={(el) => {
            btnRefs.current[idx] = el;
          }}
          type="button"
          role={role === 'tablist' ? 'tab' : 'radio'}
          aria-selected={role === 'tablist' ? value === opt.value : undefined}
          aria-checked={role === 'radiogroup' ? value === opt.value : undefined}
          tabIndex={disabled ? -1 : idx === tabStopIdx ? 0 : -1}
          disabled={disabled}
          className={`ui-seg-opt ${value === opt.value ? 'active' : ''}`}
          onClick={() => !disabled && onChange(opt.value)}
          onKeyDown={(e) => handleKeyDown(e, idx)}
        >
          {opt.label}
        </button>
      ))}
    </div>
  );
}

export interface SettingRowProps {
  label: React.ReactNode;
  description?: React.ReactNode;
  className?: string;
  style?: React.CSSProperties;
  id?: string;
  children: (labelId: string) => React.ReactNode;
}

export const SettingRow: React.FC<SettingRowProps> = ({
  label,
  description,
  className,
  style,
  id,
  children,
}) => {
  const generatedId = useId();
  const labelId = id ?? generatedId;

  return (
    <div className={className ? `info-kv ${className}` : 'info-kv'} style={style}>
      {description ? (
        <div className="setting-row-text">
          <span id={labelId}>{label}</span>
          {description}
        </div>
      ) : (
        <span id={labelId}>{label}</span>
      )}
      {children(labelId)}
    </div>
  );
};

export interface FormFieldProps {
  label: React.ReactNode;
  id?: string;
  className?: string;
  style?: React.CSSProperties;
  footer?: React.ReactNode;
  children: (id: string) => React.ReactNode;
}

export const FormField: React.FC<FormFieldProps> = ({
  label,
  id,
  className,
  style,
  footer,
  children,
}) => {
  const generatedId = useId();
  const fieldId = id ?? generatedId;

  return (
    <div className={className ? `form-row ${className}` : 'form-row'} style={style}>
      <label htmlFor={fieldId}>{label}</label>
      {children(fieldId)}
      {footer}
    </div>
  );
};

export interface IconButtonProps
  extends Omit<React.ButtonHTMLAttributes<HTMLButtonElement>, 'aria-label'> {
  label: string;
  title?: string;
  children: React.ReactNode;
}

function markDecorativeIcons(children: React.ReactNode): React.ReactNode {
  return React.Children.map(children, (child) => {
    if (React.isValidElement<Record<string, unknown>>(child)) {
      return React.cloneElement(child, { 'aria-hidden': 'true' });
    }
    return child;
  });
}

export const IconButton: React.FC<IconButtonProps> = ({
  label,
  title,
  type = 'button',
  className = 'icon-btn',
  children,
  ...rest
}) => (
  <button
    type={type}
    className={className}
    aria-label={label}
    title={title}
    {...rest}
  >
    {markDecorativeIcons(children)}
  </button>
);

export type InlineBannerTone = 'error' | 'warn' | 'info';

export interface InlineBannerProps extends React.HTMLAttributes<HTMLDivElement> {
  tone?: InlineBannerTone;
  /** Optional decorative icon rendered with aria-hidden="true". */
  icon?: React.ReactNode;
  /**
   * Suppresses live-region semantics when the same event is already announced
   * by a ToastStack alert.
   */
  silent?: boolean;
  children: React.ReactNode;
}

const DEFAULT_BANNER_CLASS: Record<InlineBannerTone, string> = {
  error: 'error-banner',
  warn: 'warn-box',
  info: 'info-banner',
};

export const InlineBanner: React.FC<InlineBannerProps> = ({
  tone = 'warn',
  icon,
  silent = false,
  className,
  children,
  role,
  'aria-live': ariaLive,
  'aria-atomic': ariaAtomic,
  ...rest
}) => {
  const resolvedRole = silent ? role : (role ?? (tone === 'error' ? 'alert' : 'status'));
  const resolvedLive = silent
    ? ariaLive
    : (ariaLive ?? (tone === 'error' ? 'assertive' : 'polite'));
  const resolvedAtomic = silent ? ariaAtomic : (ariaAtomic ?? 'true');

  return (
    <div
      role={resolvedRole}
      aria-live={resolvedLive}
      aria-atomic={resolvedAtomic}
      className={className ?? DEFAULT_BANNER_CLASS[tone]}
      {...rest}
    >
      {icon ? markDecorativeIcons(icon) : null}
      {children}
    </div>
  );
};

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
