import { mock } from "bun:test";

const unused = () => {
  throw new Error("not mocked");
};

export function mockWasm(parts: Record<string, unknown>): void {
  mock.module("obsidian-vault", () => ({
    default: async () => undefined,
    Vault: class {},
    generatePassword: () => "",
    generatePassphrase: () => "",
    passwordEntropy: () => 0,
    passphraseEntropy: () => 0,
    randomDeletionId: unused,
    decodeDeletionStatus: unused,
    classifyDeletionIssue: unused,
    classifyDeletionLookup: unused,
    classifyDeletionExecute: unused,
    classifyLegacyDeletionSchedule: unused,
    classifyLegacyDeletionCancel: unused,
    ...parts,
  }));
}
