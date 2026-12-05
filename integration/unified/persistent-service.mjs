import { openIdentityStore } from "./identity-store.mjs";
import { createGateway } from "./registry.mjs";

export function openPersistentService({ adapters, ...options }) {
  const identities = openIdentityStore(options);
  const gateway = createGateway({
    adapters,
    authorize: ({ principal, module, action }) => identities.isAllowed(principal, `${module}:${action}`)
  });
  return Object.freeze({
    ...identities,
    async dispatch(session, { module, action, input }) {
      const actor = identities.principal(session);
      if (!actor) throw new Error("Unauthorized");
      return gateway.dispatch({ principal: actor.name, module, action, input });
    }
  });
}
