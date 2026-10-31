import type { KeyboardEvent } from "react";

const STEPS: Record<string, number> = { ArrowRight: 1, ArrowDown: 1, ArrowLeft: -1, ArrowUp: -1 };

/** Keyboard behaviour of a role="radiogroup" made of buttons (WAI-ARIA radio pattern): arrow keys select and
 *  focus the next/previous option (wrapping), Home/End the first/last. Spread the result on the group. */
export function radioGroupKeys<T>(values: readonly T[], current: T, select: (value: T) => void) {
  return {
    onKeyDown(event: KeyboardEvent<HTMLElement>) {
      const index = Math.max(values.indexOf(current), 0);
      let next: number;
      if (event.key in STEPS) next = (index + STEPS[event.key] + values.length) % values.length;
      else if (event.key === "Home") next = 0;
      else if (event.key === "End") next = values.length - 1;
      else return;
      event.preventDefault();
      select(values[next]);
      event.currentTarget.querySelectorAll<HTMLElement>('[role="radio"]')[next]?.focus();
    },
  };
}

/** Roving tab stop: only the checked option (or the first, when none is checked) is reachable with Tab. */
export function radioTabIndex<T>(values: readonly T[], current: T, value: T): 0 | -1 {
  const stop = values.includes(current) ? current : values[0];
  return value === stop ? 0 : -1;
}
