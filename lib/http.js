// All writable web actions share the host's authenticated, same-origin connection.
export function reply(data,status=200) {
  return Response.json(data,{status,headers:{
    'Cache-Control':'private, no-store','X-Content-Type-Options':'nosniff'
  }})
}
export async function readPost(connection,request,limit,bad,exception) {
  const ceiling=exception?.limit??limit
  if(typeof connection?.requestRejection!=='function')return bad('DENIED',403)
  const rejected=connection.requestRejection(request)
  if(rejected!==undefined)return bad('DENIED',rejected===401?401:403)
  if(request.method!=='POST')return bad('DENIED',405)
  if(request.headers.get('x-dsh-forensics')!=='1'||
     !/^application\/json(?:\s*;.*)?$/i.test(request.headers.get('content-type')||'')||
     ![null,'same-origin'].includes(request.headers.get('sec-fetch-site')))return bad('DENIED',403)
  if(Number(request.headers.get('content-length'))>ceiling)return bad('BAD_INPUT',413)
  const bytes=await request.arrayBuffer()
  if(bytes.byteLength>ceiling)return bad('BAD_INPUT',413)
  try{
    const data=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes))
    if(bytes.byteLength>limit&&data?.action!==exception?.action)return bad('BAD_INPUT',413)
    return data&&typeof data==='object'&&!Array.isArray(data)?data:bad('BAD_INPUT')
  }catch{return bad('BAD_INPUT')}
}
