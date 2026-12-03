// Keep Node Buffer on the Workers-native static import path.
import * as nativeBuffer from "buffer";

export * from "buffer";
export default nativeBuffer;
