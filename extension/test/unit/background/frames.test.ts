import { expect, test } from "bun:test";
import { chooseFillFrame, type FrameProbe } from "../../../src/background/frames.ts";

const ORIGIN = "https://bank.example";
const probe = (frameId: number, fields: Partial<FrameProbe> = {}): FrameProbe => ({
  frameId,
  doc: `doc-${frameId}`,
  origin: ORIGIN,
  chain: true,
  password: true,
  ...fields,
});

const top = probe(0, { password: false });

test("one frame of the tab's origin with a password field is the fill target", () => {
  expect(chooseFillFrame(ORIGIN, top, [probe(7)])?.frameId).toBe(7);
});

test("a password field in the top document keeps the fill there", () => {
  expect(chooseFillFrame(ORIGIN, probe(0), [probe(7)])).toBeNull();
});

test("a missing top document answer refuses the frame", () => {
  expect(chooseFillFrame(ORIGIN, null, [probe(7)])).toBeNull();
});

test("a frame of another origin is refused, same site or not", () => {
  expect(chooseFillFrame(ORIGIN, top, [probe(7, { origin: "https://login.bank.example" })])).toBeNull();
  expect(chooseFillFrame(ORIGIN, top, [probe(7, { origin: "https://evil.test" })])).toBeNull();
});

test("a frame with an ancestor of another origin is refused", () => {
  expect(chooseFillFrame(ORIGIN, top, [probe(7, { chain: false })])).toBeNull();
});

test("an opaque origin is refused on both sides", () => {
  expect(chooseFillFrame("null", probe(0, { origin: "null", password: false }), [probe(7, { origin: "null" })])).toBeNull();
});

test("two candidate frames fill nothing", () => {
  expect(chooseFillFrame(ORIGIN, top, [probe(7), probe(9)])).toBeNull();
});

test("no frame with a password field fills nothing", () => {
  expect(chooseFillFrame(ORIGIN, top, [])).toBeNull();
  expect(chooseFillFrame(ORIGIN, top, [probe(7, { password: false })])).toBeNull();
});

test("one candidate beside frames that do not qualify is still the target", () => {
  const frames = [probe(7, { password: false }), probe(9, { origin: "https://evil.test" }), probe(11, { chain: false }), probe(13)];
  expect(chooseFillFrame(ORIGIN, top, frames)?.doc).toBe("doc-13");
});
