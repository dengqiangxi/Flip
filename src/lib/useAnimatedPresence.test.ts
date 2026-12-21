import { describe, expect, it } from 'vitest';
import { computeNextPresencePhase, isReducedMotionActive } from './useAnimatedPresence';

describe('useAnimatedPresence state machine (M3)', () => {
  it('transitions closed -> entering -> open -> exiting -> closed normally', () => {
    expect(computeNextPresencePhase('closed', true, false)).toBe('entering');
    expect(computeNextPresencePhase('entering', true, false)).toBe('entering');
    expect(computeNextPresencePhase('open', true, false)).toBe('open');
    expect(computeNextPresencePhase('open', false, false)).toBe('exiting');
    expect(computeNextPresencePhase('entering', false, false)).toBe('exiting');
    expect(computeNextPresencePhase('closed', false, false)).toBe('closed');
  });

  it('reverses cleanly when reopened mid-exit without getting stuck', () => {
    expect(computeNextPresencePhase('exiting', true, false)).toBe('entering');
    expect(computeNextPresencePhase('exiting', false, false)).toBe('exiting');
  });

  it('bypasses enter/exit phases synchronously when reduceMotion is active', () => {
    expect(computeNextPresencePhase('closed', true, true)).toBe('open');
    expect(computeNextPresencePhase('open', false, true)).toBe('closed');
    expect(computeNextPresencePhase('exiting', true, true)).toBe('open');
    expect(computeNextPresencePhase('entering', false, true)).toBe('closed');
    expect(isReducedMotionActive(true)).toBe(true);
    expect(isReducedMotionActive(false)).toBe(false);
  });
});
