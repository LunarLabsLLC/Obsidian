import init, { WasmServer } from "./pkg/opaque.js";

await init({ module_or_path: await Bun.file(`${import.meta.dir}/pkg/opaque_bg.wasm`).arrayBuffer() });
const state = new WasmServer();

const server = Bun.serve({
  hostname: "127.0.0.1",
  port: Number(process.env.PORT ?? 0),
  async fetch(request) {
    const path = new URL(request.url).pathname;
    try {
      const body = state.handle(path, new Uint8Array(await request.arrayBuffer()));
      return new Response(body, { headers: { "content-type": "application/cbor" } });
    } catch (error) {
      console.error(path, String(error));
      return new Response(String(error), { status: 400 });
    }
  },
});
console.log(`wasm server ${server.url}`);
