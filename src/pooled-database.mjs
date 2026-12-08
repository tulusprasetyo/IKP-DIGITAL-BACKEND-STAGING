import {readFile} from 'node:fs/promises';
import {caps,validateConfig} from './config.mjs';
const releaseManifest = JSON.parse(await readFile(new URL('../migrations/manifest.json',import.meta.url),'utf8'));
const rules=JSON.parse(await readFile(new URL('./query-contract.json',import.meta.url),'utf8'));
// Logical identity is an explicit NEW contract, never a fake pg_control_system value.
export function identitySql(cap){if(!caps[cap])throw Error('CAPABILITY_REJECTED');const r=caps[cap];return `select (current_database()=$1 and current_setting('server_version_num')::int between 170000 and 179999 and session_user=$2 and ikp_cloud_v1.identity()=$3::jsonb
 and exists(select 1 from pg_stat_ssl where pid=pg_backend_pid() and ssl)
 and exists(select 1 from pg_roles where rolname=session_user and rolcanlogin and not rolsuper and not rolbypassrls and not rolcreatedb and not rolcreaterole and not rolinherit and not rolreplication)
 and exists(select 1 from pg_roles where rolname='${r}' and not rolcanlogin and not rolsuper and not rolbypassrls and not rolcreatedb and not rolcreaterole and not rolinherit and not rolreplication)
 and (select count(*) from pg_auth_members m join pg_roles u on u.oid=m.member where u.rolname=session_user)=1
 and exists(select 1 from pg_auth_members m join pg_roles u on u.oid=m.member join pg_roles r on r.oid=m.roleid join pg_roles g on g.oid=m.grantor where g.rolname='postgres' and u.rolname=session_user and r.rolname='${r}' and not m.admin_option and not m.inherit_option and m.set_option)
 and not exists(select 1 from pg_auth_members m join pg_roles r on r.oid=m.member where r.rolname='${r}')
 and not has_schema_privilege(session_user,'ikp_cms_v1','CREATE') and not has_schema_privilege('${r}','ikp_cms_v1','CREATE')
 and not exists(select 1 from pg_catalog.pg_class t join pg_catalog.pg_namespace n on n.oid=t.relnamespace where n.nspname='ikp_cms_v1' and t.relkind in ('r','p') and (has_table_privilege(session_user,t.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN') or has_table_privilege('${r}',t.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN')))
 and (select jsonb_agg(jsonb_build_object('version',version,'sha256',sha256,'sourceSha256',source_sha256) order by version) from ikp_cloud_v1.schema_migrations)=$4::jsonb) as ok`}
export class PooledDatabase {
 kind='postgres';
 constructor(config,pools){this.config=validateConfig(config);this.pools=pools;if(new Set(Object.values(pools)).size!==3||Object.keys(caps).some(x=>!pools[x]?.connect))throw Error('ISOLATED_POOLS_REQUIRED')}
 static async open(config){if(Object.keys(process.env).some(k=>k.startsWith('PG'))||process.env.NODE_TLS_REJECT_UNAUTHORIZED==='0')throw Error('AMBIENT_DATABASE_CONFIGURATION_REJECTED');const c=validateConfig(config);if(!releaseManifest.migrations.every((m,i)=>c.ledger[i].version===m.version&&c.ledger[i].sha256===m.providerBodySha256&&c.ledger[i].sourceSha256===m.sourceSha256))throw Error('RELEASE_LEDGER_MISMATCH');const {Pool}=await import('pg');const pools={};for(const [cap,x] of Object.entries(c.logins)){const p=new Pool({host:x.host,port:x.port,database:c.database,user:x.user,password:x.password,ssl:{ca:x.caPem,rejectUnauthorized:true,servername:x.host},max:2,min:0,connectionTimeoutMillis:3000,idleTimeoutMillis:10000});p.on('error',()=>{});pools[cap]=p}return new PooledDatabase(c,pools)}
 async query(cap,sql,values){
  if(!rules.some(r=>r.cap===cap&&r.sql===sql)||!Array.isArray(values)||values.some(v=>typeof v!=='string'))throw Error('QUERY_CONTRACT_REJECTED');
  const indices=[...sql.matchAll(/\$(\d+)/g)].map(m=>Number(m[1]));if(Math.max(0,...indices)!==values.length)throw Error('PARAMETERS_REJECTED');
  return this.#transaction(cap,sql,values);
 }
 async probe(){
  const results=await Promise.allSettled(Object.keys(caps).map(cap=>this.#transaction(cap,null,[])));
  if(results.some(result=>result.status==='rejected'))throw Error('DATABASE_NOT_READY');
 }
 async #transaction(cap,sql,values){
  const client=await this.pools[cap].connect();let begun=false,destroy=false;
  try{await client.query('BEGIN');begun=true;await client.query("SET LOCAL search_path=pg_catalog; SET LOCAL statement_timeout='5s'; SET LOCAL lock_timeout='2s'; SET LOCAL idle_in_transaction_session_timeout='5s'");
   const expected=JSON.stringify({schema:'ikp-cloud-identity/1',environment:'staging',deploymentId:this.config.deploymentId});
   const guard=await client.query({text:identitySql(cap),values:[this.config.database,this.config.logins[cap].role,expected,JSON.stringify(this.config.ledger)]});
   if(guard.rows.length!==1||guard.rows[0].ok!==true)throw Error('DATABASE_IDENTITY_REJECTED');
   await client.query('SET LOCAL ROLE '+caps[cap]);
   if(sql===null){await client.query('COMMIT');begun=false;return;}
   const result=await client.query({text:sql,values});
   if(result.rows.length!==1||Object.keys(result.rows[0]).length!==1)throw Error('RPC_SHAPE_REJECTED');
   const value=Object.values(result.rows[0])[0];await client.query('COMMIT');begun=false;return value;
  }catch(e){if(begun)try{await client.query('ROLLBACK')}catch{destroy=true}const err=Error('DATABASE_OPERATION_FAILED');if(/^[A-Z0-9]{5}$/.test(e?.code??''))err.code=e.code;throw err}finally{client.release(destroy)}
 }
 async close(){await Promise.all(Object.values(this.pools).map(p=>p.end()))}
}
