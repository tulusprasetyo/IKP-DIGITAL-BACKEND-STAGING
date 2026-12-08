import {createHmac} from 'node:crypto';
import {ApiError} from '../runtime/server/security.js';

export const securityQuery = 'select ikp_cloud_v1.take_security_slot($1::text,$2::text)';

export function sharedSecurity(db, key) {
  const take = async (scope, value) => {
    const digest = createHmac('sha256', Buffer.from(key, 'hex'))
      .update(JSON.stringify([scope, value])).digest('hex');
    return (await db.query('api', securityQuery, [scope, digest])) === true;
  };
  return {
    claimNonce: (value) => take('gateway-nonce', value),
    claimBinding: (value) => take('pre-login', value),
    async take(scope, value) {
      if (!await take(scope, value)) throw new ApiError(429, 'rate_limited');
    },
  };
}
