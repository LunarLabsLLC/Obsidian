export type ComputedLook = Pick<
  CSSStyleDeclaration,
  | "opacity"
  | "filter"
  | "clipPath"
  | "maskImage"
  | "transform"
  | "translate"
  | "scale"
  | "rotate"
  | "perspective"
  | "zoom"
  | "mixBlendMode"
  | "visibility"
  | "contentVisibility"
  | "display"
  | "willChange"
  | "contain"
  | "containerType"
  | "backdropFilter"
  | "transformStyle"
>;

const CONTAINING_BLOCK_HINT = /\b(transform|translate|scale|rotate|perspective|filter|contain)\b/;
const CONTAINING_BLOCK_CONTAINMENT = /\b(layout|paint|strict|content)\b/;

function containingBlockForFixed(style: ComputedLook): boolean {
  return (
    CONTAINING_BLOCK_HINT.test(style.willChange) ||
    CONTAINING_BLOCK_CONTAINMENT.test(style.contain) ||
    /\bsize\b/.test(style.containerType) ||
    (style.backdropFilter || "none") !== "none" ||
    style.transformStyle === "preserve-3d"
  );
}

export function concealedStyle(style: ComputedLook): boolean {
  const effects = [
    style.filter,
    style.clipPath,
    style.maskImage || "none",
    style.transform,
    style.translate,
    style.scale,
    style.rotate,
    style.perspective,
  ].some((value) => value !== "none");
  return (
    Number(style.opacity) < 1 ||
    effects ||
    !["", "1", "normal"].includes(style.zoom) ||
    style.mixBlendMode !== "normal" ||
    style.visibility !== "visible" ||
    style.contentVisibility === "hidden" ||
    style.display === "none" ||
    containingBlockForFixed(style)
  );
}
