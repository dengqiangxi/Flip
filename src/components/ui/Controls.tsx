import React, { useEffect, useState } from 'react';
import { isReducedMotionActive } from '../../lib/useAnimatedPresence';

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

export const ToastStack: React.FC<{ toasts: ToastMessage[] }> = ({ toasts }) => {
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
  return (
    <div className="toast-stack" aria-live="polite">
      {rendered.map((item) => (
        <div
          key={item.id}
          className={`ui-toast anim-toast tone-${item.tone ?? 'info'} ${item.exiting ? 'is-exiting' : 'is-open'}`}
          aria-hidden={item.exiting ? 'true' : undefined}
        >
          <span className={`toast-dot tone-${item.tone ?? 'info'}`} />
          <span>{item.text}</span>
        </div>
      ))}
    </div>
  );
};
