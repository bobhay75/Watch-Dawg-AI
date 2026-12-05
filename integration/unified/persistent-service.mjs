import { openIdentityStore } from "./identity-store.mjs";
import { createGateway } from "./registry.mjs";

export function openPersistentService({ adapters, configureAdapters, ...options }) {
  const identities = openIdentityStore(options);
  let gateway;
  try {
    gateway = createGateway({
      adapters: { ...adapters, ...configureAdapters?.(identities.receiptWriter) },
      authorize: ({ principal, module, action }) => identities.isAllowed(principal, `${module}:${action}`)
    });
  } catch (error) {
    identities.close();
    throw error;
  }
  return Object.freeze({
    ...identities,
    async dispatch(session, { module, action, input }) {
      const actor = identities.principal(session);
      if (!actor) throw new Error("Unauthorized");
      return gateway.dispatch({ principal: actor.name, module, action, input });
    }
  });
}
