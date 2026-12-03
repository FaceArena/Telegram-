// Cloudflare's native node:crypto is loaded statically, avoiding CommonJS dynamic require.
import * as nodeCrypto from "node:crypto";

export * from "node:crypto";
export default nodeCrypto;
