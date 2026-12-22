'use strict';
const http=require('node:http'),fs=require('node:fs'),path=require('node:path'),os=require('node:os'),crypto=require('node:crypto');
const {DatabaseSync}=require('node:sqlite');
const PORT=Number(process.env.PORT||8080),ROOT=__dirname;
const DATA=process.env.GUAYACO_DATA||process.env.RAILWAY_VOLUME_MOUNT_PATH;
const DOMAIN=process.env.GUAYACO_DOMAIN||process.env.RAILWAY_PUBLIC_DOMAIN;
const adminPassword=process.env.ADMIN_PASSWORD;
if(!DATA||!DOMAIN||typeof adminPassword!=='string'||adminPassword.length<14||adminPassword.length>128)throw Error('Configura volumen, dominio y ADMIN_PASSWORD (14-128 caracteres)');
if(!/^[a-zA-Z0-9.-]+$/.test(DOMAIN))throw Error('Dominio inválido');
const ORIGIN='https://'+DOMAIN;
if(process.env.RAILWAY_ENVIRONMENT_ID&&!process.env.RAILWAY_VOLUME_MOUNT_PATH)throw Error('Se requiere un volumen de datos persistente.');

fs.mkdirSync(DATA,{recursive:true,mode:0o700});const db=new DatabaseSync(path.join(DATA,'guayaco.sqlite'));db.exec(`PRAGMA journal_mode=WAL; CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY,value TEXT NOT NULL); CREATE TABLE IF NOT EXISTS devices (id TEXT PRIMARY KEY,token_hash TEXT UNIQUE NOT NULL,name TEXT NOT NULL,code TEXT,role TEXT NOT NULL,created INTEGER NOT NULL,last_seen INTEGER NOT NULL); CREATE TABLE IF NOT EXISTS state (id INTEGER PRIMARY KEY CHECK(id=1),version INTEGER NOT NULL,orders TEXT NOT NULL); INSERT OR IGNORE INTO state VALUES (1,0,'[]');`);
const html=fs.readFileSync(path.join(ROOT,'public/index.html'),'utf8');const catalog=JSON.parse(html.match(/const menu=(\[.*?\]);/s)[1]);const byName=new Map(catalog.map(p=>[p.n,p]));const byId=new Map(catalog.map(p=>[p.id,p]));const now=()=>Date.now(),hash=x=>crypto.createHash('sha256').update(x).digest('hex'),random=()=>crypto.randomBytes(32).toString('base64url'),getSetting=k=>db.prepare('SELECT value FROM settings WHERE key=?').get(k)?.value;
const setSetting=(k,v)=>db.prepare('INSERT INTO settings VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value').run(k,v);
const loopback=req=>['127.0.0.1','::1','::ffff:127.0.0.1'].includes(req.socket.remoteAddress);
function ips(){try{return Object.values(os.networkInterfaces()).flat().filter(x=>x&&x.family==='IPv4'&&!x.internal).map(x=>x.address)}catch{return []}}
function allowedHost(req){return req.headers.host===DOMAIN}
function sameOrigin(req){return req.headers.origin===ORIGIN}
function json(res,value,status=200,headers={}){res.writeHead(status,{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store','X-Content-Type-Options':'nosniff',...headers});res.end(JSON.stringify(value))}
function file(res,name,type){res.writeHead(200,{'Content-Type':type,'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer','X-Frame-Options':'DENY'});res.end(fs.readFileSync(path.join(ROOT,'public',name)))}
function cookie(req){return (req.headers.cookie||'').match(/(?:^|;\s*)guayaco=([A-Za-z0-9_-]{30,100})(?:;|$)/)?.[1]}
function session(req){const t=cookie(req);if(!t)return null;const d=db.prepare('SELECT * FROM devices WHERE token_hash=?').get(hash(t));if(!d||d.role==='revoked'||d.role==='admin'&&(now()-d.last_seen>12*3600000))return null;if(d.last_seen<now()-60000)db.prepare('UPDATE devices SET last_seen=? WHERE id=?').run(now(),d.id);return d}
function createDevice(name,role){const token=random(),id=crypto.randomUUID(),code=String(crypto.randomInt(100000,1000000));db.prepare('INSERT INTO devices VALUES (?,?,?,?,?,?,?)').run(id,hash(token),name,code,role,now(),now());return {id,token,code}}
const setCookie=(token,maxAge=31536000)=>'guayaco='+token+'; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age='+maxAge;
function passwordHash(password,salt){return crypto.scryptSync(password,salt,64).toString('hex')}
// Password is supplied privately through deployment variables, never through public setup.
const loginSalt=crypto.randomBytes(32);
const loginHash=Buffer.from(passwordHash(adminPassword,loginSalt),'hex');
function verify(password){return crypto.timingSafeEqual(Buffer.from(passwordHash(password,loginSalt),'hex'),loginHash)}
let loginFailures=0,blockedUntil=0;const pairLimits=new Map();
async function body(req){let chunks=[],n=0;for await(const c of req){n+=c.length;if(n>900000)throw new Error('Solicitud demasiado grande');chunks.push(c)}return JSON.parse(Buffer.concat(chunks).toString('utf8')||'{}')}
function current(){const row=db.prepare('SELECT version,orders FROM state WHERE id=1').get();return {version:row.version,orders:JSON.parse(row.orders)}}
function view(state,role){return {version:state.version,lastNumber:Math.max(0,...state.orders.map(o=>o.number||0)),orders:role==='worker'?state.orders.filter(o=>!o.paid):state.orders}}
const integer=(x,max=10000)=>Number.isInteger(x)&&x>=0&&x<=max;
const same=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
function validateBatch(b){
 if(!b||!['Para servir','Para llevar'].includes(b.service)||!Array.isArray(b.items)||b.items.length>200||!integer(b.fee,1000000)||!integer(b.total,10000000))return false;
 let subtotal=0,drinks=0,tarrinas=0,units=0;
 for(const i of b.items){let p=byName.get(i.name);if(!p||!integer(i.qty,100)||i.qty===0||i.service!==b.service||!integer(i.price,100000))return false;let price=p.p;if(p.id===1){const bol=byName.get(i.combo?.bolon),seco=byName.get(i.combo?.seco);if(!bol||bol.id<5||bol.id>9||!seco||seco.c!=='Secos')return false;price+=bol.p-250+seco.p-175}else if(i.combo)return false;if(i.price!==price)return false;subtotal+=price*i.qty;
 if(p.id===1){drinks+=i.qty;tarrinas+=i.qty;units+=i.qty}else if(p.c==='Bebidas')drinks+=i.qty;else if(p.c==='Secos'||p.n.startsWith('Bolón Guayaco'))tarrinas+=i.qty;else if(!p.n.startsWith('Bolón'))units+=i.qty}
 if(b.service==='Para servir')return b.items.length>0&&b.fee===0&&b.total===subtotal;
 const x=b.packing;if(!x||!integer(x.drinks,1000)||!integer(x.tarrinas,1000)||!integer(x.viandas,1000))return false;
 if(b.items.length&&(x.drinks!==drinks||x.tarrinas!==tarrinas||(units?x.viandas<1||x.viandas>units:x.viandas!==0)))return false;
 const cost=x.drinks*25+x.tarrinas*50+x.viandas*50;return cost===b.fee&&b.total===subtotal+cost&&(b.items.length>0||cost>0)
}
function validateUpdate(old,next,role){
 if(!Array.isArray(next)||next.length>10000)return null;
 const before=new Map(old.map(o=>[o.id,o])),seen=new Set(),created=[],updated=[];
 let last=Math.max(0,...old.map(o=>o.number));
 for(const o of next){
  if(!o||typeof o.id!=='string'||o.id.length>100||seen.has(o.id)||!Array.isArray(o.batches)||!o.batches.length||!Array.isArray(o.items)||!integer(o.total,10000000)||typeof o.paid!=='boolean'||typeof o.customer!=='string'||o.customer.length>200)return null;seen.add(o.id);
  const prev=before.get(o.id);
  if(prev){if(role==='worker'&&prev.paid)return null;if(o.number!==prev.number||o.customer!==prev.customer||o.time!==prev.time||o.batches.length<prev.batches.length||!prev.batches.every((b,i)=>same(b,o.batches[i])))return null;if(prev.paid&&(o.batches.length!==prev.batches.length||!o.paid))return null;if(role==='worker'&&(o.paid!==prev.paid||!same(o.invoice,prev.invoice)))return null;if(prev.invoice&&!same(prev.invoice,o.invoice))return null}
  else{if(o.paid||o.invoice)return null;o.number=++last;created.push(o)}
  if(!o.batches.slice(prev?.batches.length||0).every(validateBatch))return null;
  if(o.total!==o.batches.reduce((a,b)=>a+b.total,0)||o.fee!==o.batches.reduce((a,b)=>a+b.fee,0)||!same(o.items,o.batches.flatMap(b=>b.items)))return null;
  if(o.invoice&&(!o.paid||o.invoice.total!==o.total||o.invoice.tax!==0||o.invoice.rate!==0))return null;
  updated.push(o)
 }
 for(const o of old){if(role==='worker'&&o.paid){updated.push(o);continue}if(!seen.has(o.id))return null}
 return updated.sort((a,b)=>b.number-a.number)
}
const server=http.createServer(async(req,res)=>{try{
 res.setHeader('X-Content-Type-Options','nosniff');res.setHeader('Referrer-Policy','no-referrer');res.setHeader('X-Frame-Options','DENY');res.setHeader('Content-Security-Policy',"default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'");
 if(req.url==='/health'&&req.method==='GET')return json(res,{ok:true});
 if(!allowedHost(req))return json(res,{error:'Dirección no autorizada'},403);
 const url=new URL(req.url,'http://'+req.headers.host),route=url.pathname,method=req.method;
 const user=session(req),authorized=user&&['admin','cashier','worker'].includes(user.role),admin=user?.role==='admin';
 if(method!=='GET'&&method!=='HEAD'&&!sameOrigin(req))return json(res,{error:'Origen inválido'},403);
 if(route==='/api/session'&&method==='GET')return json(res,{role:user?.role||null,name:user?.name||null,code:user?.role==='pending'?user.code:null,local:true,needsSetup:false,addresses:admin?[ORIGIN]:[]});
 if(route==='/api/login'&&method==='POST'){if(blockedUntil>now())return json(res,{error:'Espera unos minutos antes de intentar de nuevo'},429);const {password}=await body(req);if(typeof password!=='string'||password.length>128||!verify(password)){if(++loginFailures>=5){blockedUntil=now()+5*60000;loginFailures=0}return json(res,{error:'Contraseña incorrecta'},401)}loginFailures=0;const d=createDevice('Administrador','admin');return json(res,{ok:true},200,{'Set-Cookie':setCookie(d.token,43200)})}
 if(route==='/api/pair'&&method==='POST'){if(user&&user.role!=='revoked')return json(res,{error:'Este dispositivo ya solicitó acceso'},409);const ip='global',record=pairLimits.get(ip)||{n:0,time:now()};if(now()-record.time>60000){record.n=0;record.time=now()}if(++record.n>5)return json(res,{error:'Demasiadas solicitudes'},429);pairLimits.set(ip,record);const {name}=await body(req);if(typeof name!=='string'||!name.trim()||name.length>60)return json(res,{error:'Nombre inválido'},400);if(db.prepare("SELECT COUNT(*) n FROM devices WHERE role='pending'").get().n>=100)return json(res,{error:'Hay demasiadas solicitudes pendientes'},429);const d=createDevice(name.trim(),'pending');return json(res,{ok:true,code:d.code},200,{'Set-Cookie':setCookie(d.token)})}
 if(route==='/api/logout'&&method==='POST'){if(user)db.prepare("UPDATE devices SET role='revoked' WHERE id=?").run(user.id);return json(res,{ok:true},200,{'Set-Cookie':setCookie('',0)})}
 if(route==='/api/devices'&&method==='GET'){if(!admin)return json(res,{error:'Solo administrador'},403);return json(res,db.prepare("SELECT id,name,code,role,created,last_seen FROM devices WHERE role!='admin' AND role!='revoked' ORDER BY created DESC").all())}
 if(route==='/api/devices'&&method==='POST'){if(!admin)return json(res,{error:'Solo administrador'},403);const {id,role}=await body(req);if(typeof id!=='string'||!['worker','cashier','revoked'].includes(role))return json(res,{error:'Permiso inválido'},400);const r=db.prepare("UPDATE devices SET role=? WHERE id=? AND role!='admin' AND role!='revoked'").run(role,id);return json(res,{ok:r.changes===1})}
 if(route==='/api/backup'&&method==='GET'){if(!admin)return json(res,{error:'Solo administrador'},403);return json(res,current(),200,{'Content-Disposition':'attachment; filename="ventas-guayaco.json"'})}
 if(route==='/api/orders'){if(!authorized)return json(res,{error:'Dispositivo no autorizado'},401);if(method==='GET')return json(res,view(current(),user.role));if(method==='PUT'){const b=await body(req),state=current();if(b.version!==state.version)return json(res,{error:'Conflicto',...view(state,user.role)},409);const revised=validateUpdate(state.orders,b.orders,user.role);if(!revised)return json(res,{error:'Cambio no autorizado o valores inválidos'},400);const r=db.prepare('UPDATE state SET version=version+1,orders=? WHERE id=1 AND version=?').run(JSON.stringify(revised),state.version);if(!r.changes)return json(res,{error:'Conflicto',...view(current(),user.role)},409);return json(res,view(current(),user.role))}}
 if(route==='/admin'){if(!admin)return json(res,{error:'Solo administrador'},403);return file(res,'admin.html','text/html; charset=utf-8')}
 if(route==='/'||route==='/index.html'){if(!authorized)return file(res,'access.html','text/html; charset=utf-8');res.writeHead(200,{'Content-Type':'text/html; charset=utf-8','Cache-Control':'no-store','X-Frame-Options':'DENY'});return res.end(html.replace('<script>','<script>window.LOCAL_ROLE='+JSON.stringify(user.role)+';\n'))}
 if(route==='/fonts/Nunito_400Regular.ttf'||route==='/fonts/Nunito_700Bold.ttf')return file(res,route.slice(1),'font/ttf');
 return json(res,{error:'No encontrado'},404)
 }catch(e){console.error('Solicitud fallida:',e.message);if(!res.headersSent)json(res,{error:'No se pudo procesar la solicitud'},400);else res.end()}});
server.listen(PORT,'0.0.0.0',()=>console.log('El Guayaco Internet iniciado. Puerto '+PORT));
