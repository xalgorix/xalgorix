// The few things CSS can't do alone. The rest of the motion is in motion.css.

import { useLayoutEffect, useState, type RefObject } from "react";

/** The arriving curve from motion.css, for element.animate(). */
export const EASE_ENTER = "cubic-bezier(0.22, 1, 0.36, 1)";

export function prefersReducedMotion(): boolean {
  return (
    typeof window !== "undefined" &&
    typeof window.matchMedia === "function" &&
    window.matchMedia("(prefers-reduced-motion: reduce)").matches
  );
}

/**
 * Settles an element into place on mount and whenever `key` changes, without
 * remounting it. Starting again halfway simply restarts from the beginning, and
 * the content can be used from the first frame.
 */
export function useEnterOn(ref: RefObject<HTMLElement | null>, key: unknown) {
  useLayoutEffect(() => {
    const el = ref.current;
    if (!el || typeof el.animate !== "function" || prefersReducedMotion()) return;
    const animation = el.animate(
      { opacity: [0, 1], translate: ["0 8px", "0 0"] },
      { duration: 300, easing: EASE_ENTER },
    );
    return () => animation.cancel();
  }, [ref, key]);
}

/**
 * Tells which rows of a live list came in while it was open, so only those get
 * the arriving motion and not the whole list on its first draw.
 */
export function useArrivals(keys: string[], ready = true): (key: string) => boolean {
  const [first, setFirst] = useState<ReadonlySet<string> | null>(() =>
    ready ? new Set(keys) : null,
  );
  if (ready && !first) setFirst(new Set(keys));
  return (key) => first !== null && !first.has(key);
}
