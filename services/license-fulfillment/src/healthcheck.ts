const response = await fetch(`http://127.0.0.1:${process.env.PORT?.trim() || 8080}/healthz`, {
  signal: AbortSignal.timeout(4000),
}).catch(() => undefined);
process.exit(response?.ok ? 0 : 1);
