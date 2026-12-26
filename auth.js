import {DatabaseSync} from 'node:sqlite';
import {createHash,randomBytes,scrypt,timingSafeEqual} from 'node:crypto';
import {promisify} from 'node:util';
const derive=promisify(scrypt);
const digest=text=>createHash('sha256').update(text).digest('hex');
const fail=(status,message)=>Object.assign(Error(message),{status});
function emailAddress(email){
  if(typeof email!=='string'||email.length>254||!/^\S+@\S+\.\S+$/.test(email.trim()))throw fail(422,'Valid email required');
  return email.trim().toLowerCase();
}
function passwordCheck(password){
  if(typeof password!=='string'||password.length<12||password.length>128)throw fail(422,'Password must contain 12–128 characters');
}
async function hash(password,salt){return (await derive(password,salt,64,{N:32768,r:8,p:1,maxmem:64*1024*1024})).toString('hex')}
export class AuthStore{
 constructor(path='auth.sqlite',{ttl=3600000,now=Date.now}={}){
  this.db=new DatabaseSync(path);this.ttl=ttl;this.now=now;
  this.db.exec(`PRAGMA foreign_keys=ON;PRAGMA busy_timeout=5000;
  CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,email TEXT NOT NULL UNIQUE,salt TEXT NOT NULL,password_hash TEXT NOT NULL,created_at INTEGER NOT NULL);
  CREATE TABLE IF NOT EXISTS sessions(token_hash TEXT PRIMARY KEY,user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,expires_at INTEGER NOT NULL);
  CREATE INDEX IF NOT EXISTS sessions_expiry ON sessions(expires_at);`);
 }
 async register(input){
   const email=emailAddress(input?.email);passwordCheck(input?.password);
   const salt=randomBytes(16).toString('hex'),password_hash=await hash(input.password,salt);
   try{const id=Number(this.db.prepare('INSERT INTO users(email,salt,password_hash,created_at) VALUES(?,?,?,?)').run(email,salt,password_hash,this.now()).lastInsertRowid);return {id,email}}
   catch(e){if(String(e.message).includes('UNIQUE'))throw fail(409,'Email unavailable');throw e}
 }
 async login(input){
   const email=emailAddress(input?.email);passwordCheck(input?.password);
   const user=this.db.prepare('SELECT * FROM users WHERE email=?').get(email);
   // Derive a hash even on a missing account to reduce simple timing differences.
   const candidate=await hash(input.password,user?.salt||'0'.repeat(32));
   if(!user||!timingSafeEqual(Buffer.from(candidate,'hex'),Buffer.from(user.password_hash,'hex')))throw fail(401,'Invalid credentials');
   const token=randomBytes(32).toString('base64url'),expiresAt=this.now()+this.ttl;
   this.db.prepare('DELETE FROM sessions WHERE expires_at<=?').run(this.now());
   this.db.prepare('INSERT INTO sessions VALUES(?,?,?)').run(digest(token),user.id,expiresAt);
   return {token,expiresAt,user:{id:user.id,email:user.email}};
 }
 verify(token){
   if(typeof token!=='string'||!/^[-_a-zA-Z0-9]{43}$/.test(token))throw fail(401,'Unauthorized');
   const user=this.db.prepare('SELECT u.id,u.email FROM sessions s JOIN users u ON s.user_id=u.id WHERE token_hash=? AND expires_at>?').get(digest(token),this.now());
   if(!user)throw fail(401,'Unauthorized');return user;
 }
 logout(token){this.verify(token);this.db.prepare('DELETE FROM sessions WHERE token_hash=?').run(digest(token))}
 close(){this.db.close()}
}
export class RateLimit{
 constructor({limit=8,windowMs=60000,now=Date.now,maxKeys=10000}={}){this.limit=limit;this.windowMs=windowMs;this.now=now;this.maxKeys=maxKeys;this.map=new Map()}
 allow(key){
   const now=this.now();
   for(const [k,v] of this.map)if(v.until<=now)this.map.delete(k);
   let entry=this.map.get(key);
   if(!entry){if(this.map.size>=this.maxKeys)return false;entry={count:0,until:now+this.windowMs};this.map.set(key,entry)}
   if(entry.count>=this.limit)return false;entry.count++;return true;
 }
}
