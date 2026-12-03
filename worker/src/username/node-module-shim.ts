// Static Node module import supports createRequire in the Worker's new module registry.
import * as nativeModule from "module";

export * from "module";
export default nativeModule;
