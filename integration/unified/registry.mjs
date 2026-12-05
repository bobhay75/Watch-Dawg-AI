// Private orchestration prototype; not an upstream Agentic Web manifest.
const modules = Object.freeze(["watch-dawg","proof","gods-eye","unveiled","grow-vault","recovery-shield","me-u","prosper","commerce"]);
export function createGateway({authorize, adapters = {}} = {}) {
  if (typeof authorize !== "function") throw new TypeError("Authorization required");
  return Object.freeze({
    async dispatch({principal, module, action, input, approval} = {}) {
      if (!principal || !modules.includes(module) || typeof action !== "string") throw new Error("Denied");
      if (await authorize({principal,module,action}) !== true) throw new Error("Denied");
      const adapter = Object.hasOwn(adapters,module) && adapters[module];
      if (!adapter || !Object.hasOwn(adapter,action)) throw new Error("Unavailable");
      const capability = adapter[action];
      if (capability.effect !== "read") throw new Error("Writes disabled in prototype");
      if (typeof capability.run !== "function") throw new Error("Unavailable");
      return capability.run(input,{principal});
    }
  });
}
export {modules};
