import source from "../../../../design/prototypes/shared/icons-open.js" with { type: "text" };

type IconNode = [string, Record<string, string>];

interface Mark {
  viewBox: string;
  d: string;
}

function assigned<T>(name: string): T {
  const line = source.split("\n").find((entry) => entry.startsWith(`window.${name} = `));
  if (!line) throw new Error(`missing ${name}`);
  return JSON.parse(line.slice(`window.${name} = `.length).replace(/;\s*$/, ""));
}

export const icons = assigned<Record<string, IconNode[]>>("OBSIDIAN_ICONS");
export const marks = assigned<Record<"standard" | "micro", Mark>>("OBSIDIAN_MARKS");
