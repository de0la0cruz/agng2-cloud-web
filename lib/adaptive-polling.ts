"use client";

import { useEffect, useRef } from "react";

export interface AdaptivePollingPolicy {
  readonly baseDelayMs: number;
  readonly maximumDelayMs: number;
}

export function adaptivePollingDelay(input: {
  policy: AdaptivePollingPolicy;
  consecutiveFailures: number;
  visible: boolean;
}): number {
  if (!input.visible) return input.policy.maximumDelayMs;
  const exponent = Math.min(Math.max(input.consecutiveFailures, 0), 16);
  return Math.min(input.policy.baseDelayMs * 2 ** exponent, input.policy.maximumDelayMs);
}

export function useAdaptivePolling(input: {
  readonly enabled: boolean;
  readonly poll: () => Promise<boolean>;
  readonly baseDelayMs?: number;
  readonly maximumDelayMs?: number;
  readonly immediate?: boolean;
}): void {
  const pollRef = useRef(input.poll);

  useEffect(() => {
    pollRef.current = input.poll;
  }, [input.poll]);

  useEffect(() => {
    if (!input.enabled) return;
    const policy = {
      baseDelayMs: input.baseDelayMs ?? 8_000,
      maximumDelayMs: input.maximumDelayMs ?? 60_000,
    };
    let active = true;
    let consecutiveFailures = 0;
    let timer: number | undefined;

    const schedule = (delayMs: number): void => {
      if (!active) return;
      if (timer !== undefined) window.clearTimeout(timer);
      timer = window.setTimeout(() => void tick(), delayMs);
    };
    const tick = async (): Promise<void> => {
      if (!active) return;
      const visible = document.visibilityState === "visible";
      if (!visible) {
        schedule(adaptivePollingDelay({ policy, consecutiveFailures, visible: false }));
        return;
      }
      const succeeded = await pollRef.current().catch(() => false);
      consecutiveFailures = succeeded ? 0 : Math.min(consecutiveFailures + 1, 16);
      schedule(adaptivePollingDelay({ policy, consecutiveFailures, visible: true }));
    };
    const visibilityChanged = (): void => {
      schedule(document.visibilityState === "visible" ? 0 : policy.maximumDelayMs);
    };

    document.addEventListener("visibilitychange", visibilityChanged);
    schedule(input.immediate ? 0 : policy.baseDelayMs);
    return () => {
      active = false;
      document.removeEventListener("visibilitychange", visibilityChanged);
      if (timer !== undefined) window.clearTimeout(timer);
    };
  }, [input.baseDelayMs, input.enabled, input.immediate, input.maximumDelayMs]);
}
