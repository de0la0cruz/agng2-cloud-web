"use client";

import { useCallback, useEffect, useState } from "react";

import { isConspicuousMock } from "./portal-mode";

export function initialMemberResourceValue<T>(
  mockMode: boolean,
  mockValue: T,
  liveEmptyValue: T,
): T {
  return mockMode ? mockValue : liveEmptyValue;
}

export function useMemberResource<T>(load: () => Promise<T>, mockValue: T, liveEmptyValue: T) {
  const [value, setValue] = useState<T>(() =>
    initialMemberResourceValue(isConspicuousMock, mockValue, liveEmptyValue),
  );
  const [loading, setLoading] = useState(!isConspicuousMock);
  const [error, setError] = useState<string | null>(null);

  const refresh = useCallback(async (): Promise<boolean> => {
    if (isConspicuousMock) return true;
    try {
      setValue(await load());
      setError(null);
      setLoading(false);
      return true;
    } catch (cause) {
      setError(
        cause instanceof Error ? cause.message : "The member projection could not be loaded.",
      );
      setLoading(false);
      return false;
    }
  }, [load]);

  useEffect(() => {
    if (isConspicuousMock) return;
    let active = true;
    void load()
      .then((nextValue) => {
        if (!active) return;
        setValue(nextValue);
        setError(null);
        setLoading(false);
      })
      .catch((cause: unknown) => {
        if (!active) return;
        setError(
          cause instanceof Error ? cause.message : "The member projection could not be loaded.",
        );
        setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [load]);

  return { value, loading, error, refresh, setValue };
}
