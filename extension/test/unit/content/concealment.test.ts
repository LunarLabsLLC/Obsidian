import { describe, expect, test } from "bun:test";
import { type ComputedLook, concealedStyle } from "../../../src/content/concealment.ts";

const plain: ComputedLook = {
  opacity: "1",
  filter: "none",
  clipPath: "none",
  maskImage: "none",
  transform: "none",
  translate: "none",
  scale: "none",
  rotate: "none",
  perspective: "none",
  zoom: "1",
  mixBlendMode: "normal",
  visibility: "visible",
  contentVisibility: "visible",
  display: "block",
  willChange: "auto",
  contain: "none",
  containerType: "normal",
  backdropFilter: "none",
  transformStyle: "flat",
};

describe("concealment", () => {
  test("a plain element is not concealed", () => {
    expect(concealedStyle(plain)).toBe(false);
  });

  test("effects that hide or alter the element count as concealed", () => {
    expect(concealedStyle({ ...plain, opacity: "0.5" })).toBe(true);
    expect(concealedStyle({ ...plain, transform: "matrix(1, 0, 0, 1, 0, 10)" })).toBe(true);
    expect(concealedStyle({ ...plain, visibility: "hidden" })).toBe(true);
  });

  test("will-change that makes html the containing block of fixed elements counts as concealed", () => {
    for (const willChange of [
      "transform",
      "translate",
      "scale",
      "rotate",
      "perspective",
      "filter",
      "backdrop-filter",
      "contain",
      "scroll-position, transform",
    ])
      expect({ willChange, concealed: concealedStyle({ ...plain, willChange }) }).toEqual({ willChange, concealed: true });
  });

  test("will-change that leaves the containing block alone is not concealed", () => {
    for (const willChange of ["scroll-position", "contents", "opacity"])
      expect({ willChange, concealed: concealedStyle({ ...plain, willChange }) }).toEqual({ willChange, concealed: false });
  });

  test("layout or paint containment counts as concealed", () => {
    for (const contain of ["layout", "paint", "strict", "content", "size layout"])
      expect({ contain, concealed: concealedStyle({ ...plain, contain }) }).toEqual({ contain, concealed: true });
    expect(concealedStyle({ ...plain, contain: "style" })).toBe(false);
    expect(concealedStyle({ ...plain, contain: "inline-size" })).toBe(false);
  });

  test("a size container, a backdrop filter or preserve-3d counts as concealed", () => {
    expect(concealedStyle({ ...plain, containerType: "size" })).toBe(true);
    expect(concealedStyle({ ...plain, containerType: "inline-size" })).toBe(true);
    expect(concealedStyle({ ...plain, backdropFilter: "blur(2px)" })).toBe(true);
    expect(concealedStyle({ ...plain, transformStyle: "preserve-3d" })).toBe(true);
  });
});
