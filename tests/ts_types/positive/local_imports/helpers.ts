import meta from "./meta.json";

export const PUBLISHER = "Imported Co" as const;

export function buildMeta() {
  return {
    name: meta.product,
    version: meta.ver,
  };
}

export function buildFile(rel: string) {
  return {
    inlineBytes: [72, 105],
    dest: `$INSTDIR\\${rel}`,
  };
}
