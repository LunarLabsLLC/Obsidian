import { describe, expect, test } from "bun:test";
import { type Box, insideViewport, menuTop, SHOWN_FRACTION, SHOWN_THRESHOLDS, shownFraction } from "../../../src/shared/settle.ts";

const box = (left: number, top: number, width: number, height: number): Box => ({
  left,
  top,
  width,
  height,
  right: left + width,
  bottom: top + height,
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
