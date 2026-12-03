// Load Workers' native Buffer implementation through a static import.
import * as nodeBuffer from "node:buffer";

export * from "node:buffer";
export default nodeBuffer;
