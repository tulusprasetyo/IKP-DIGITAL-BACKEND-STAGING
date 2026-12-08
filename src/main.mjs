import {readFile} from 'node:fs/promises';
import {createServer} from 'node:https';
import {PooledDatabase} from './pooled-database.mjs';
import {createService} from './service.mjs';

async function start() {
  if (process.env.NODE_ENV === 'production' || process.env.NODE_TLS_REJECT_UNAUTHORIZED === '0' ||
      !process.env.IKP_BACKEND02_CONFIG) throw Error('STAGING_CONFIGURATION_REQUIRED');
  const config = JSON.parse(await readFile(process.env.IKP_BACKEND02_CONFIG, 'utf8'));
  const {origin, sessionKey, gatewayKey, listen} = config;
  const secret = (value) => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
  if (!secret(sessionKey) || !secret(gatewayKey) || sessionKey === gatewayKey ||
      !listen || !['127.0.0.1','0.0.0.0'].includes(listen.host) ||
      !Number.isInteger(listen.port) || listen.port < 1024 || listen.port > 65535 ||
      (config.disposable === true && listen.host !== '127.0.0.1'))
    throw Error('STAGING_LISTENER_REJECTED');
  const [cert,key] = await Promise.all([readFile(listen.certificateFile),readFile(listen.keyFile)]);
  const db = await PooledDatabase.open(config);
  try {
    const handler = createService({db, origin, sessionKey, gatewayKey});
    const server = createServer({cert,key,minVersion:'TLSv1.2',maxHeaderSize:24576,
      requestTimeout:12000,headersTimeout:6000}, (req,res) => {
      handler(req,res).catch(() => res.destroy());
    });
    server.maxConnections = 80;
    server.setTimeout(15000, socket => socket.destroy());
    await new Promise((resolve,reject) => {
      server.once('error',reject);
      server.listen(listen.port, listen.host, resolve);
    });
    console.log('IKP_BACKEND02_STAGING_LISTENING');
    const close = () => {
      const deadline = setTimeout(() => server.closeAllConnections(), 12000);
      deadline.unref();
      server.close(() => {
        clearTimeout(deadline);
        db.close().catch(() => {process.exitCode = 1;});
      });
    };
    process.once('SIGINT',close);
    process.once('SIGTERM',close);
  } catch (error) {
    await db.close();
    throw error;
  }
}

start().catch(() => {
  console.error('IKP_BACKEND02_STARTUP_REJECTED');
  process.exitCode = 1;
});
