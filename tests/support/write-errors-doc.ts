/** `npm run errors-doc`: rewrites ERRORS.md from src/errors.ts. */
import { writeFileSync } from "node:fs"
import path from "node:path"
import { fileURLToPath } from "node:url"
import { renderErrorsDoc } from "../../src/errors.js"

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "..")
writeFileSync(path.join(root, "ERRORS.md"), renderErrorsDoc())
