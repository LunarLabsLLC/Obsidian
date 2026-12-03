export const MASTER_PASSWORD = ['lantern', 'quartz', 'meadow', 'otter', '41'].join('-');

export function installFakeBackend(masterPassword: string) {
  type Field = { name: string; kind: string; value: string };
  type Item = {
    handle: number;
    vault: string;
    kind: string;
    title: string;
    fields: Field[];
    favourite: boolean;
    trashed: boolean;
    created: number;
    updated: number;
    versions: number;
  };
  type Fail = { code: string; message?: string };

  const concealed = new Set(['hidden', 'totp']);
  const listeners = new Map<string, number[]>();
  const callbacks = new Map<number, (data: unknown) => void>();
  const calls: { cmd: string; args: Record<string, unknown> }[] = [];
  const items: Item[] = [];
  let unlocked = false;
  let next = 1;

  const now = () => Math.floor(Date.now() / 1000);
  const fail = (code: string, message?: string): Promise<never> => Promise.reject({ code, message } as Fail);
  const find = (handle: unknown) => items.find(item => item.handle === handle);
  const host = (item: Item) => {
    const url = item.fields.find(field => field.kind === 'url')?.value;
    try {
      return url ? new URL(url).host : null;
    } catch {
      return null;
    }
  };
  const summary = (item: Item) => ({
    handle: item.handle,
    vault: item.vault,
    kind: item.kind,
    title: item.title,
    sub: item.fields.find(field => field.name === 'username' || field.name === 'email')?.value ?? '',
    host: host(item),
    favourite: item.favourite,
    copyable: item.fields.filter(field => field.value).map(field => field.name),
    tags: [],
    created: item.created,
    updated: item.updated,
    trashed: item.trashed
  });
  const emit = (event: string) => {
    for (const id of listeners.get(event) ?? []) callbacks.get(id)?.({ event, id, payload: null });
  };

  const commands: Record<string, (args: Record<string, unknown>) => unknown> = {
    status: () => ({
      exists: true,
      unlocked,
      email: null,
      server: null,
      protection: 'keystore',
      autoLockMinutes: 5
    }),
    unlock: args => {
      if (args.password !== masterPassword) return fail('wrong-password');
      unlocked = true;
      return null;
    },
    lock: () => {
      unlocked = false;
      emit('locked');
      return null;
    },
    touch: () => null,
    snapshot: () =>
      unlocked
        ? {
            vaults: [{ id: 'personal', name: 'Personal', personal: true }],
            items: items.map(summary),
            linked: false
          }
        : fail('locked'),
    item_detail: args => {
      const item = find(args.handle);
      if (!item) return fail('failed', 'item not found');
      return {
        ...summary(item),
        versions: item.versions,
        fields: item.fields.map(field => ({
          name: field.name,
          kind: field.kind,
          concealed: concealed.has(field.kind),
          value: concealed.has(field.kind) ? null : field.value,
          section: null
        }))
      };
    },
    reveal: args => find(args.handle)?.fields.find(field => field.name === args.field)?.value ?? fail('failed'),
    copy_field: () => 30,
    copy_text: () => 30,
    totp: () => ({ code: '123456', remaining: 20, period: 30 }),
    generate: () => ({ value: 'Tidal-Gravel-Orbit-52', score: 4 }),
    strength: args => {
      const length = String(args.password ?? '').length;
      return { score: length >= 16 ? 4 : 1, tooShort: length < 12, meetsPolicy: length >= 16 };
    },
    save_item: args => {
      const input = args.item as {
        handle: number | null;
        vault: string;
        kind: string;
        title: string;
        fields: { name: string; kind: string; value: string | null }[];
      };
      const previous = input.handle === null ? undefined : find(input.handle);
      const fields = input.fields
        .map(field => ({
          name: field.name,
          kind: field.kind,
          value: field.value ?? previous?.fields.find(old => old.name === field.name)?.value ?? ''
        }))
        .filter(field => field.value !== '');
      if (previous) {
        Object.assign(previous, {
          vault: input.vault,
          title: input.title,
          fields,
          updated: now(),
          versions: previous.versions + 1
        });
        return previous.handle;
      }
      const item: Item = {
        handle: next++,
        vault: input.vault,
        kind: input.kind,
        title: input.title,
        fields,
        favourite: false,
        trashed: false,
        created: now(),
        updated: now(),
        versions: 1
      };
      items.push(item);
      return item.handle;
    },
    set_favourite: args => {
      const item = find(args.handle);
      if (item) item.favourite = Boolean(args.favourite);
      return null;
    },
    trash_items: args => {
      for (const handle of args.handles as number[]) {
        const item = find(handle);
        if (item) item.trashed = true;
      }
      return null;
    },
    'plugin:event|listen': args => {
      const event = String(args.event);
      listeners.set(event, [...(listeners.get(event) ?? []), args.handler as number]);
      return args.handler;
    },
    'plugin:event|unlisten': () => null
  };

  const internals = {
    invoke: async (cmd: string, args: Record<string, unknown> = {}) => {
      calls.push({ cmd, args });
      const command = commands[cmd];
      return command ? command(args) : fail('failed', `${cmd} is not in the fake backend`);
    },
    transformCallback: (callback: (data: unknown) => void, once = false) => {
      const id = callbacks.size + 1;
      callbacks.set(id, data => {
        if (once) callbacks.delete(id);
        callback?.(data);
      });
      return id;
    },
    unregisterCallback: (id: number) => callbacks.delete(id),
    convertFileSrc: (path: string) => path
  };

  Object.assign(window, {
    __TAURI_INTERNALS__: internals,
    __TAURI_EVENT_PLUGIN_INTERNALS__: { unregisterListener: () => undefined },
    __fakeCalls: calls
  });
}
