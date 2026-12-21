import meta from "./meta.json";
import { PUBLISHER, buildFile } from "./helpers.ts";
import { buildMeta } from "./helpers.js";
import { EXTRA_TAG } from "./extra.js";

const info = buildMeta();

export default defineInstaller({
  ...info,
  name: `${meta.product}-${EXTRA_TAG}`,
  publisher: PUBLISHER,
  arch: "x64",
  files: [buildFile("hello.txt")],
});
