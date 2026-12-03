const root = import.meta.dir;
const upstream = process.env.UPSTREAM;
const results = process.env.RESULTS ?? `${root}/target/results.jsonl`;

const server = Bun.serve({
  hostname: "127.0.0.1",
  port: Number(process.env.PORT ?? 0),
  async fetch(request) {
    const url = new URL(request.url);
    if (url.pathname === "/result" && request.method === "POST") {
      const line = JSON.stringify({ at: new Date().toISOString(), agent: request.headers.get("user-agent"), ...(await request.json()) });
      await Bun.write(results, `${(await Bun.file(results).text().catch(() => ""))}${line}\n`);
      console.log(line);
      return new Response("ok", { headers: { "access-control-allow-origin": "*" } });
    }
    if (url.pathname === "/result" && request.method === "OPTIONS") {
      return new Response(null, { headers: { "access-control-allow-origin": "*", "access-control-allow-headers": "content-type", "access-control-allow-methods": "POST" } });
    }
    if (upstream && url.pathname.startsWith("/v1/")) {
      return fetch(`${upstream}${url.pathname}`, { method: request.method, headers: { "content-type": request.headers.get("content-type") ?? "application/cbor" }, body: request.method === "GET" ? undefined : await request.arrayBuffer() });
    }
    const path = `${root}${url.pathname}`;
    if (path.includes("..") || !(await Bun.file(path).exists())) return new Response("not found", { status: 404 });
    return new Response(Bun.file(path));
  },
});
console.log(`listening ${server.url}`);
