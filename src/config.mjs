import {isIP} from 'node:net';
import {provider} from './provider.mjs';

export const caps=Object.freeze({
  auth:'ikp_cms_v1_auth_service',
  api:'ikp_cms_v1_api',
  reader:'ikp_cms_v1_public_reader',
});
const fail=()=>{throw Error('STAGING_CONFIGURATION_REJECTED');};

export function validateConfig(c) {
  if (c?.schema!=='ikp-cloud-staging/1'||c.environment!=='staging'||c.pgMajor!==17||
      c.disposable===true||c.database!==provider.database||c.projectRef!==provider.projectRef||
      !/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(c.deploymentId??'')) fail();
  let origin;
  try { origin=new URL(c.origin); } catch { fail(); }
  if (origin.protocol!=='https:'||origin.origin!==c.origin||origin.username||origin.password||
      origin.port||!origin.hostname.includes('.')||origin.hostname.endsWith('.localhost')||isIP(origin.hostname)) fail();

  const files=['001_identity_sessions.sql','002_content_versions_workflow.sql','003_media_metadata.sql','004_public_projections_permissions.sql'];
  if (!Array.isArray(c.ledger)||c.ledger.length!==files.length||
      c.ledger.some((v,i)=>v?.version!==files[i]||!/^[a-f0-9]{64}$/.test(v.sha256??'')||
        !/^[a-f0-9]{64}$/.test(v.sourceSha256??''))) fail();

  if (!c.logins||Object.keys(c.logins).length!==3) fail();
  const mode=c.logins.auth?.poolMode;
  if (!['direct','session'].includes(mode)) fail();
  const host=mode==='direct'?provider.directHost:provider.sessionHost;
  for (const cap of Object.keys(caps)) {
    const login=c.logins[cap];
    const role='ikp_cms_v1_svc_'+cap;
    const user=mode==='direct'?role:role+'.'+provider.projectRef;
    if (!login||login.poolMode!==mode||login.host!==host||login.port!==provider.port||
        login.role!==role||login.user!==user||typeof login.password!=='string'||login.password.length<24||
        typeof login.caPem!=='string'||!login.caPem.includes('-----BEGIN CERTIFICATE-----')) fail();
  }
  return structuredClone(c);
}
