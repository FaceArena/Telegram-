// The native crypto module is exposed as a static import for Workers' module validator.
import * as nativeCrypto from "crypto";

export * from "crypto";
export default nativeCrypto;
