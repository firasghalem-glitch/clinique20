import { createCentralApp } from './app.mjs';

const port = Number(process.env.PORT || 4100);

try {
  const { app } = createCentralApp();
  app.listen(port, '0.0.0.0', () => {
    console.log(
      JSON.stringify({
        ts: new Date().toISOString(),
        event: 'CENTRAL_SERVER_STARTED',
        port,
      })
    );
  });
} catch (err) {
  console.error(
    JSON.stringify({
      ts: new Date().toISOString(),
      event: 'CENTRAL_SERVER_START_FAILED',
      reason: err instanceof Error ? err.message : String(err),
    })
  );
  process.exit(1);
}
