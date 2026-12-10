import { expect, test } from "bun:test";
import { latestOnly } from "../../../src/settings/latest.ts";

function deferred<T>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((done) => {
    resolve = done;
  });
  return { promise, resolve };
}

test("an older reply that arrives after a newer one is not applied", async () => {
  const older = deferred<string>();
  const newer = deferred<string>();
  const replies = [older.promise, newer.promise];
  const applied: string[] = [];
  const render = latestOnly(
    () => replies.shift() as Promise<string>,
    (value) => applied.push(value),
  );
  const first = render();
  const second = render();
  newer.resolve("no vault");
  await second;
  older.resolve("locked");
  await first;
  expect(applied).toEqual(["no vault"]);
});

test("replies that arrive in order are applied only for the newest call", async () => {
  const older = deferred<string>();
  const newer = deferred<string>();
  const replies = [older.promise, newer.promise];
  const applied: string[] = [];
  const render = latestOnly(
    () => replies.shift() as Promise<string>,
    (value) => applied.push(value),
  );
  const first = render();
  const second = render();
  older.resolve("locked");
  await first;
  newer.resolve("no vault");
  await second;
  expect(applied).toEqual(["no vault"]);
});

test("a lone call is applied", async () => {
  const applied: string[] = [];
  const render = latestOnly(
    async () => "unlocked",
    (value) => applied.push(value),
  );
  await render();
  expect(applied).toEqual(["unlocked"]);
});

test("a failed older call does not stop a newer one from being applied", async () => {
  const replies = [Promise.reject(new Error("worker asleep")), Promise.resolve("no vault")];
  const applied: string[] = [];
  const render = latestOnly(
    () => replies.shift() as Promise<string>,
    (value) => applied.push(value),
  );
  const first = render().catch(() => undefined);
  await render();
  await first;
  expect(applied).toEqual(["no vault"]);
});
