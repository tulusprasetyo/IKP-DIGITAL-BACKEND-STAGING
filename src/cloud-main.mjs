import {readFile} from 'node:fs/promises';
import {createServer} from 'node:http';
import {PooledDatabase} from './pooled-database.mjs';
import {createService} from './service.mjs';

async function start() {
    if (
        process.env.RENDER !== 'true' ||
        process.env.IKP_CLOUD_STAGING !== '1' ||
        process.env.NODE_TLS_REJECT_UNAUTHORIZED === '0'
    ) {
        throw Error('CLOUD_ENVIRONMENT_REJECTED');
    }

    const port = Number(process.env.PORT);

    if (
        !Number.isInteger(port) ||
        port < 1024 ||
        port > 65535 ||
        [18012,18333,19099].includes(port)
    ) {
        throw Error('PORT_REJECTED');
    }

    const config = JSON.parse(await readFile(
        '/etc/secrets/ikp-staging.json',
        'utf8'
    ));

    const secret = value =>
        typeof value === 'string' &&
        /^[a-f0-9]{64}$/.test(value);

    if (
        config.environment !== 'staging' ||
        config.disposable === true ||
        config.projectRef !== 'vxleewjgnwkidlukuetw' ||
        config.deploymentId !== 'b8f07f1b-e52b-4f02-a47e-0d1c33a5411c' ||
        !secret(config.sessionKey) ||
        !secret(config.gatewayKey) ||
        config.sessionKey === config.gatewayKey ||
        config.origin !== process.env.IKP_CLOUD_ORIGIN ||
        !/^https:\/\/[a-z0-9-]+\.netlify\.app$/.test(config.origin)
    ) {
        throw Error('CLOUD_CONFIGURATION_REJECTED');
    }

    const db = await PooledDatabase.open(config);

    try {
        await db.probe();

        const handler = createService({
            db,
            origin:config.origin,
            sessionKey:config.sessionKey,
            gatewayKey:config.gatewayKey
        });

        const server = createServer({
            maxHeaderSize:24576,
            requestTimeout:12000,
            headersTimeout:6000
        }, (req,res) => {
            handler(req,res).catch(() => res.destroy());
        });

        server.maxConnections = 80;

        server.setTimeout(15000, socket => socket.destroy());

        await new Promise((resolve,reject) => {
            server.once('error',reject);
            server.listen(port,'0.0.0.0',resolve);
        });

        console.log('IKP_CLOUD_STAGING_LISTENING');

        let closing = false;

        const close = () => {
            if (closing) return;
            closing = true;

            const deadline = setTimeout(
                () => server.closeAllConnections(),
                12000
            );

            deadline.unref();

            server.close(() => {
                clearTimeout(deadline);

                db.close().catch(() => {
                    process.exitCode = 1;
                });
            });
        };

        process.once('SIGINT',close);
        process.once('SIGTERM',close);

    } catch(e) {
        await db.close();
        throw e;
    }
}

start().catch(() => {
    console.error('IKP_CLOUD_STARTUP_REJECTED');
    process.exitCode = 1;
});