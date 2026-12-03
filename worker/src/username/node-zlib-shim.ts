// Keep zlib on the Workers-native static import path.
import * as nativeZlib from "zlib";

export * from "zlib";
export default nativeZlib;
