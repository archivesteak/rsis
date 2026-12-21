// Verifies standard ES2022 library features continue to work cleanly alongside `rsis.d.ts`
// under `"lib": ["ES2022"]`, `"strict": true`, `"skipLibCheck": false`.
import { defineInstaller } from "./rsis";

const mixed: (string | number)[] = ["bin", 42, "docs"];
const onlyStrings: string[] = mixed.filter((x): x is string => typeof x === "string");
const firstStr: string | undefined = mixed.find((x): x is string => typeof x === "string");
const flattened: number[] = [[1, 2], [3]].flat();
const deepFlattened: number[] = [[[1]]].flat(2);
const map = new Map<string, string>([["k", "v"]]);
const set = new Set<string>(onlyStrings);
const customIter: Iterable<number> = {
  [Symbol.iterator]() {
    let i = 0;
    return {
      next() {
        return i < 2 ? { done: false, value: i++ } : { done: true, value: undefined };
      },
    };
  },
};
const entriesObj: Record<string, string> = Object.fromEntries(map);
const fromSet: string[] = [...set];
const fromCustom: number[] = [...customIter];

export default defineInstaller({
  name: `${firstStr ?? "app"}-${flattened.length}-${deepFlattened.length}-${fromCustom.length}`,
  version: "1.0.0",
  variables: {
    EXTRA: entriesObj.k ?? "default",
  },
  files: fromSet.map((dir) => ({
    inlineText: dir,
    dest: `$INSTDIR\\${dir}\\marker.txt`,
  })),
});
