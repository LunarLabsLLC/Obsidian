export const SETTLE_MS = 500;
export const SETTLE_WATCH_MS = 100;
export const SHOWN_FRACTION = 0.99;
export const SHOWN_THRESHOLDS = Array.from({ length: 101 }, (_, step) => step / 100);
const MENU_GAP = 4;
const SUBPIXEL = 1;
const MAX_SAMPLE_GAP_MS = 2.5 * SETTLE_WATCH_MS;

export interface Box {
  readonly left: number;
  readonly top: number;
  readonly right: number;
  readonly bottom: number;
  readonly width: number;
  readonly height: number;
}

export class Settle {
  #box = "";
  #since: number;
  #lastSample: number;

  constructor(now: number) {
    this.#since = now;
    this.#lastSample = now;
  }

  restart(now: number): void {
    this.#since = now;
  }

  sample(now: number): void {
    if (now - this.#lastSample > MAX_SAMPLE_GAP_MS) this.restart(now);
    this.#lastSample = now;
  }

  moved(box: Box, now: number): boolean {
    const key = `${box.left},${box.top},${box.width},${box.height}`;
    if (key === this.#box) return false;
    this.#box = key;
    this.#since = now;
    return true;
  }

  settled(now: number): boolean {
    return now - this.#since >= SETTLE_MS && now - this.#lastSample <= MAX_SAMPLE_GAP_MS;
  }
}

export function insideViewport(box: Box, width: number, height: number): boolean {
  return (
    box.width > 0 &&
    box.height > 0 &&
    box.left >= -SUBPIXEL &&
    box.top >= -SUBPIXEL &&
    box.right <= width + SUBPIXEL &&
    box.bottom <= height + SUBPIXEL
  );
}

export function menuTop(field: Pick<Box, "top" | "bottom">, menuHeight: number, viewportHeight: number): number {
  const fits = (top: number) => top >= 0 && top + menuHeight <= viewportHeight;
  const below = field.bottom + MENU_GAP;
  if (fits(below)) return below;
  const above = field.top - MENU_GAP - menuHeight;
  if (fits(above)) return above;
  return Math.max(0, Math.min(below, viewportHeight - menuHeight));
}

export function shownFraction(target: Box, visible: Pick<Box, "width" | "height">, width: number, height: number): number {
  const inFrameWidth = Math.min(target.right, width) - Math.max(target.left, 0);
  const inFrameHeight = Math.min(target.bottom, height) - Math.max(target.top, 0);
  if (inFrameWidth <= 0 || inFrameHeight <= 0) return 0;
  return (visible.width * visible.height) / (inFrameWidth * inFrameHeight);
}

export interface Sighting {
  readonly boundingClientRect: Box;
  readonly intersectionRect: Pick<Box, "width" | "height">;
  readonly isVisible?: boolean;
}

export function shownSince(since: number, sightings: readonly Sighting[], now: number, width: number, height: number): number {
  let shownAt = since;
  for (const { boundingClientRect, intersectionRect, isVisible } of sightings) {
    const seen = shownFraction(boundingClientRect, intersectionRect, width, height) >= SHOWN_FRACTION && isVisible !== false;
    shownAt = seen ? shownAt || now : 0;
  }
  return shownAt;
}
