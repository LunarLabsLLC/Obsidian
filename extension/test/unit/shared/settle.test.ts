import { describe, expect, test } from "bun:test";
import {
  type Box,
  insideViewport,
  menuTop,
  SETTLE_MS,
  SETTLE_WATCH_MS,
  Settle,
  SHOWN_FRACTION,
  SHOWN_THRESHOLDS,
  shownFraction,
  shownSince,
} from "../../../src/shared/settle.ts";

const box = (left: number, top: number, width: number, height: number): Box => ({
  left,
  top,
  width,
  height,
  right: left + width,
  bottom: top + height,
});

describe("settle", () => {
  test("a press right after the control appears is refused and one after the settle time counts", () => {
    const settle = new Settle(1000);
    settle.moved(box(948, 12, 320, 400), 1000);
    expect(settle.settled(1000)).toBe(false);
    for (let now = 1100; now < 1500; now += SETTLE_WATCH_MS) settle.sample(now);
    expect(settle.settled(1000 + SETTLE_MS - 1)).toBe(false);
    expect(settle.settled(1000 + SETTLE_MS)).toBe(true);
  });

  test("an unchanged box keeps the settle and a moved box restarts it", () => {
    const settle = new Settle(0);
    expect(settle.moved(box(948, 12, 320, 400), 0)).toBe(true);
    for (let now = 100; now <= 600; now += SETTLE_WATCH_MS) settle.sample(now);
    expect(settle.moved(box(948, 12, 320, 400), 600)).toBe(false);
    expect(settle.settled(600)).toBe(true);
    expect(settle.moved(box(948, 182, 320, 400), 650)).toBe(true);
    expect(settle.settled(700)).toBe(false);
    for (let now = 750; now <= 1150; now += SETTLE_WATCH_MS) settle.sample(now);
    expect(settle.settled(650 + SETTLE_MS)).toBe(true);
  });

  test("a resized box restarts the settle", () => {
    const settle = new Settle(0);
    settle.moved(box(10, 10, 320, 100), 0);
    for (let now = 100; now <= 800; now += SETTLE_WATCH_MS) settle.sample(now);
    expect(settle.settled(800)).toBe(true);
    expect(settle.moved(box(10, 10, 320, 120), 900)).toBe(true);
    settle.sample(1000);
    expect(settle.settled(1000)).toBe(false);
  });

  test("a restart while hidden delays the next press by the settle time", () => {
    const settle = new Settle(0);
    settle.moved(box(948, 12, 320, 400), 0);
    for (let now = 100; now <= 700; now += SETTLE_WATCH_MS) settle.sample(now);
    settle.restart(800);
    settle.sample(900);
    settle.sample(1000);
    expect(settle.settled(1000)).toBe(false);
    for (let now = 1100; now <= 1300; now += SETTLE_WATCH_MS) settle.sample(now);
    expect(settle.settled(800 + SETTLE_MS)).toBe(true);
  });

  test("a sample after an unobserved gap starts a full new settle window", () => {
    const settle = new Settle(0);
    const unchanged = box(948, 12, 320, 400);
    settle.moved(unchanged, 0);
    settle.sample(250);
    settle.sample(500);
    expect(settle.settled(500)).toBe(true);
    settle.moved(unchanged, 730);
    expect(settle.settled(750)).toBe(true);
    expect(settle.settled(751)).toBe(false);
    settle.sample(751);
    for (let now = 851; now <= 1151; now += SETTLE_WATCH_MS) settle.sample(now);
    expect(settle.settled(751 + SETTLE_MS - 1)).toBe(false);
    expect(settle.settled(751 + SETTLE_MS)).toBe(true);
  });

  test("the first sample after a long gap cannot settle a newly opened control", () => {
    const settle = new Settle(0);
    settle.sample(600);
    expect(settle.settled(600)).toBe(false);
  });
});

describe("viewport", () => {
  test("a menu fully inside the viewport counts", () => {
    expect(insideViewport(box(40, 136, 320, 88), 1280, 700)).toBe(true);
    expect(insideViewport(box(0, 0, 1280, 700), 1280, 700)).toBe(true);
  });

  test("a menu with only a thin strip in view does not count", () => {
    expect(insideViewport(box(40, 699, 320, 88), 1280, 700)).toBe(false);
    expect(insideViewport(box(40, -87, 320, 88), 1280, 700)).toBe(false);
    expect(insideViewport(box(1270, 100, 320, 88), 1280, 700)).toBe(false);
    expect(insideViewport(box(-300, 100, 320, 88), 1280, 700)).toBe(false);
  });

  test("an empty box does not count", () => {
    expect(insideViewport(box(40, 100, 320, 0), 1280, 700)).toBe(false);
  });
});

describe("menu placement", () => {
  const field = (top: number, height = 20) => ({ top, bottom: top + height });

  test("the menu opens below a field when it fits", () => {
    expect(menuTop(field(100), 88, 700)).toBe(124);
  });

  test("the menu flips above a field at the bottom of the viewport", () => {
    expect(menuTop(field(675), 88, 700)).toBe(675 - 4 - 88);
  });

  test("a field just below the fold gets a menu inside the viewport", () => {
    const top = menuTop(field(795), 88, 700);
    expect(insideViewport(box(40, top, 320, 88), 1280, 700)).toBe(true);
  });

  test("a field above the viewport gets a menu inside the viewport", () => {
    const top = menuTop(field(-200), 88, 700);
    expect(insideViewport(box(40, top, 320, 88), 1280, 700)).toBe(true);
  });

  test("the menu is clamped into a short viewport when it fits neither above nor below", () => {
    const top = menuTop(field(90), 150, 200);
    expect(top).toBe(50);
    expect(insideViewport(box(40, top, 320, 150), 1280, 200)).toBe(true);
  });

  test("a menu taller than the viewport starts at its top", () => {
    expect(menuTop(field(90), 300, 200)).toBe(0);
  });
});

describe("shown fraction", () => {
  test("the frame's own viewport fully on screen counts as shown", () => {
    expect(shownFraction(box(0, 0, 320, 88), box(40, 136, 320, 88), 320, 88)).toBeGreaterThanOrEqual(SHOWN_FRACTION);
  });

  test("one pixel row of the menu on screen is far from shown", () => {
    expect(shownFraction(box(0, 0, 320, 88), box(40, 699, 320, 1), 320, 88)).toBeLessThan(SHOWN_FRACTION);
  });

  test("a body taller than its frame counts only the part inside the frame", () => {
    expect(shownFraction(box(0, 0, 320, 900), box(40, 50, 320, 600), 320, 600)).toBeGreaterThanOrEqual(SHOWN_FRACTION);
    expect(shownFraction(box(0, 0, 320, 900), box(40, 650, 320, 50), 320, 600)).toBeLessThan(SHOWN_FRACTION);
  });

  test("a frame with no size is not shown", () => {
    expect(shownFraction(box(0, 0, 320, 88), box(0, 0, 0, 0), 320, 0)).toBe(0);
  });

  test("the observer thresholds include the shown fraction", () => {
    expect(SHOWN_THRESHOLDS).toContain(SHOWN_FRACTION);
    expect(SHOWN_THRESHOLDS).toContain(0);
    expect(SHOWN_THRESHOLDS).toContain(1);
  });
});

describe("shown since", () => {
  const sighting = (height: number, isVisible?: boolean) => ({
    boundingClientRect: box(0, 0, 320, 87),
    intersectionRect: box(0, 0, 320, height),
    isVisible,
  });
  const since = (before: number, ...sightings: ReturnType<typeof sighting>[]) => shownSince(before, sightings, 900, 320, 87);

  test("a frame that grew into view while its sightings were queued counts as shown from now", () => {
    expect(since(0, sighting(2), sighting(87))).toBe(900);
  });

  test("a frame that left view while its sightings were queued does not count", () => {
    expect(since(0, sighting(87), sighting(2))).toBe(0);
    expect(since(100, sighting(87), sighting(87, false))).toBe(0);
  });

  test("a frame hidden between two full sightings starts over", () => {
    expect(since(100, sighting(87), sighting(2), sighting(87))).toBe(900);
  });

  test("a frame that stays in view keeps its first time", () => {
    expect(since(100, sighting(87), sighting(87, true))).toBe(100);
  });
});
