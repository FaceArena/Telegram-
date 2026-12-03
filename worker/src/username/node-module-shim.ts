// Static Node module import supports createRequire in the Worker's new module registry.
import nativeModule from "module";

export const createRequire = nativeModule.createRequire;
export const builtinModules = nativeModule.builtinModules;
export const isBuiltin = nativeModule.isBuiltin;
export default nativeModule;
