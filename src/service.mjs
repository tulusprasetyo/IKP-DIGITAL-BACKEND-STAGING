import {Readable} from 'node:stream';
import {isIP} from 'node:net';
import {createHandler} from '../runtime/server/app.js';
import {localIdentity} from '../runtime/server/repository.js';
import {verifyEnvelope, privateHeaders} from './gateway.mjs';
import {sharedSecurity} from './shared-security.mjs';

const signedHeaders = new Set(['cookie','origin','referer','sec-fetch-site','content-type','x-csrf-token']);
const methods = new Set(['GET','POST','PUT','PATCH','DELETE']);
const maxBody = 32768;

function reply(res, status, body) {
  res.writeHead(status, {...privateHeaders, 'content-type': 'application/json; charset=utf-8'});
  res.end(JSON.stringify(body));
}

async function readBody(req) {
  if (req.headers['content-encoding'] || Number(req.headers['content-length'] ?? 0) > maxBody)
    throw Error('BODY_REJECTED');
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > maxBody) throw Error('BODY_REJECTED');
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

// Only the HTTPS entrypoint calls this service outside tests.
export function createService({db, origin, sessionKey, gatewayKey}) {
  const security = sharedSecurity(db, sessionKey);
  const app = createHandler({mode:'cloud-staging', origin, key:sessionKey}, {
    db, identity:localIdentity(db), security,
  });
  let readiness;
  return async (req, res) => {
    for (const [name, value] of Object.entries(privateHeaders)) res.setHeader(name, value);
    if (req.method === 'GET' && req.url === '/healthz') return reply(res, 200, {status:'alive'});
    if (req.method === 'GET' && req.url === '/readyz') {
      try {
        // Limit database probes on the public health listener. Never expose DB errors.
        if (!readiness || readiness.expires < Date.now()) {
          readiness = {expires: Date.now() + 5000, pending: db.probe().then(() => true, () => false)};
        }
        const ready = await readiness.pending;
        return reply(res, ready ? 200 : 503, {status: ready ? 'ready' : 'unavailable'});
      } catch { return reply(res, 503, {status:'unavailable'}); }
    }
    try {
      if (!methods.has(req.method) || !req.url?.startsWith('/api/v1/') ||
          typeof req.headers['x-ikp-envelope'] !== 'string' ||
          typeof req.headers['x-ikp-signature'] !== 'string')
        return reply(res, 403, {error:'gateway_required'});
      const body = await readBody(req);
      const proof = await verifyEnvelope({
        payload:req.headers['x-ikp-envelope'], signature:req.headers['x-ikp-signature'],
      }, {method:req.method, path:req.url, body}, {
        origin, secret:gatewayKey, consumeNonce: security.claimNonce,
      });
      if (!isIP(proof.ip) || !proof.headers || Object.entries(proof.headers).some(
        ([name,value]) => !signedHeaders.has(name) || typeof value !== 'string' || /[\r\n]/.test(value)
      )) throw Error('INVALID_INGRESS');
      const wrapped = Readable.from(body.length ? [body] : []);
      wrapped.headers = proof.headers;
      wrapped.method = req.method;
      wrapped.url = req.url;
      await app(wrapped, res, proof.ip);
    } catch {
      if (!res.headersSent && !res.destroyed) reply(res, 403, {error:'gateway_required'});
      else if (!res.writableEnded) res.destroy();
    }
  };
}
