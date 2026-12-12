import {DatabaseSync,constants as K} from 'node:sqlite'
import {workerData as a,parentPort} from 'node:worker_threads'
const db=new DatabaseSync(a.path,{readOnly:true,allowExtension:false,enableDoubleQuotedStringLiterals:false})
try{
 db.exec('PRAGMA trusted_schema=OFF; PRAGMA query_only=ON; PRAGMA temp_store=MEMORY')
 const allowed=new Set([K.SQLITE_SELECT,K.SQLITE_READ,K.SQLITE_FUNCTION,K.SQLITE_RECURSIVE].filter(Number.isInteger))
 db.setAuthorizer((code,one,two)=>allowed.has(code)&&!['load_extension','writefile','readfile','fts3_tokenizer'].includes(String(two).toLowerCase())?K.SQLITE_OK:K.SQLITE_DENY)
 const sql=a.action==='query'?a.sql:a.action==='schema'?"SELECT type,name,tbl_name,sql FROM sqlite_master ORDER BY name":"SELECT type,name FROM sqlite_master WHERE type in ('table','view') ORDER BY name"
 if(typeof sql!=='string'||!/^\s*(select|with)\b/i.test(sql)||sql.length>20000)throw Error('仅允许只读 SELECT / WITH')
 const stmt=db.prepare('SELECT * FROM ('+sql.trim().replace(/;$/,'')+'\n) LIMIT ? OFFSET ?')
 stmt.setReadBigInts(true)
 const rows=[];let bytes=0
 for(const row of stmt.iterate(a.limit+1,a.offset)){
   const out=Object.fromEntries(Object.entries(row).map(([k,v])=>[k,v instanceof Uint8Array?{blobBytes:v.length,hexPrefix:Buffer.from(v.subarray(0,64)).toString('hex')}:typeof v==='bigint'?v.toString():v]))
   bytes+=Buffer.byteLength(JSON.stringify(out))
   if(bytes>4*1024*1024)throw Error('查询结果过大，请选择列或减少 limit')
   rows.push(out)
 }
 parentPort.postMessage({rows:rows.slice(0,a.limit),hasMore:rows.length>a.limit,offset:a.offset,sql})
}finally{db.close()}
