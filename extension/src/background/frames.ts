export interface FrameProbe {
  frameId: number;
  doc: string;
  origin: string;
  chain: boolean;
  password: boolean;
}

export function chooseFillFrame(origin: string, top: FrameProbe | null, frames: FrameProbe[]): FrameProbe | null {
  if (!top || top.password) return null;
  const candidates = frames.filter(
    (frame) => frame.frameId !== 0 && frame.password && frame.chain && frame.origin === origin && origin !== "null",
  );
  return candidates.length === 1 ? candidates[0] : null;
}
