import type { KeyboardEvent } from "react";

// isImeComposing reports whether a keydown belongs to an input method editor
// composition (Pinyin, Japanese, Korean and similar). The Enter that commits
// a candidate must not submit the field. keyCode 229 covers Safari, which ends
// the composition before it fires the committing keydown.
export function isImeComposing(event: KeyboardEvent): boolean {
  return event.nativeEvent.isComposing || event.keyCode === 229;
}
