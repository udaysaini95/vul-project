// Intentionally vulnerable multi-file Express fixture for ProofGate Phase 1 testing.
export function createApp() {
  const routes: Array<{ path: string; protected: boolean; handler: unknown }> = [];
  let authEnabled = false;

  return {
    useAuthMiddleware() {
      authEnabled = true;
    },
    get(path: string, handler: unknown) {
      routes.push({ path, protected: authEnabled, handler });
    },
    routes,
  };
}
