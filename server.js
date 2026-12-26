import {createServer} from 'node:http';
import {pathToFileURL} from 'node:url';
import {AuthStore,RateLimit} from './auth.js';
const send=(res,status,data)=>{res.writeHead(status,{'content-type':'application/json','cache-control':'no-store','x-content-type-options':'nosniff'});res.end(data===undefined?undefined:JSON.stringify(data))};
async function read(req){let body='';for await(const chunk of req){body+=chunk;if(body.length>8192)throw Object.assign(Error('Payload too large'),{status:413})}try{return JSON.parse(body)}catch{throw Object.assign(Error('Invalid JSON'),{status:400})}}
const bearer=req=>req.headers.authorization?.match(/^Bearer ([-_a-zA-Z0-9]+)$/)?.[1];
export function app(store,{rate=new RateLimit()}={}){
 return createServer(async(req,res)=>{
   try{
    const url=new URL(req.url,'http://localhost'),p=url.pathname;
    if(req.method==='GET'&&p==='/health')return send(res,200,{status:'ok'});
    if(req.method==='POST'&&['/register','/login'].includes(p)){
      if(!rate.allow(req.socket.remoteAddress||'unknown'))return send(res,429,{error:'Too many attempts; try again later'});
      const body=await read(req);
      return p==='/register'?send(res,201,await store.register(body)):send(res,200,await store.login(body));
    }
    if(req.method==='GET'&&p==='/me')return send(res,200,store.verify(bearer(req)));
    if(req.method==='POST'&&p==='/logout'){store.logout(bearer(req));return send(res,204)}
    return send(res,404,{error:'Not found'});
   }catch(e){return send(res,e.status||500,{error:e.status?e.message:'Internal error'})}
 });
}
if(process.argv[1]&&pathToFileURL(process.argv[1]).href===import.meta.url){const store=new AuthStore(process.env.DB_PATH||'auth.sqlite');app(store).listen(Number(process.env.PORT||3002),'127.0.0.1',()=>console.log('AuthVault localhost:3002'))}
