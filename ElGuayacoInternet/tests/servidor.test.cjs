'use strict';
const {spawn}=require('node:child_process'),fs=require('node:fs'),os=require('node:os'),path=require('node:path'),assert=require('node:assert/strict');
const data=fs.mkdtempSync(path.join(os.tmpdir(),'guayaco-test-')),port=18881,base='http://127.0.0.1:'+port,domain='test.example',origin='https://'+domain,password='prueba-segura-12345';
const proc=spawn(process.execPath,[path.join(__dirname,'../server.cjs')],{env:{...process.env,PORT:String(port),GUAYACO_DATA:data,GUAYACO_DOMAIN:domain,ADMIN_PASSWORD:password},stdio:['ignore','pipe','pipe']});
const pause=ms=>new Promise(r=>setTimeout(r,ms));
function request(route,method='GET',data=null,cookie='',headers={}){return new Promise((resolve,reject)=>{const req=require('node:http').request(base+route,{method,headers:{host:domain,origin,...(cookie?{cookie}:{}),...(data?{'content-type':'application/json'}:{}),...headers}},r=>{let chunks=[];r.on('data',x=>chunks.push(x));r.on('end',()=>resolve({status:r.statusCode,data:JSON.parse(Buffer.concat(chunks).toString()),cookie:r.headers['set-cookie']?.[0].split(';')[0],setCookie:r.headers['set-cookie']?.[0]}))});req.on('error',reject);req.end(data?JSON.stringify(data):undefined)})}

(async()=>{try{
 for(let i=0;i<50;i++){try{await request('/api/session');break}catch{await pause(100)}}
 assert.equal((await request('/api/orders')).status,401);
 assert.equal((await request('/api/setup','POST',{password})).status,404);
 const admin=await request('/api/login','POST',{password});assert.equal(admin.status,200);assert.match(admin.setCookie,/; Secure;/);assert.equal((await request('/api/login','POST',{password},'',{origin:'https://evil.example'})).status,403);assert.equal((await request('/api/session','GET',null,'',{host:'evil.example'})).status,403);
 const device=await request('/api/pair','POST',{name:'Trabajadora de prueba'});assert.equal(device.status,200);assert.equal((await request('/api/orders','GET',null,device.cookie)).status,401);
 const all=await request('/api/devices','GET',null,admin.cookie);const id=all.data[0].id;
 assert.equal((await request('/api/devices','POST',{id,role:'worker'},admin.cookie)).status,200);
 let state=(await request('/api/orders','GET',null,device.cookie)).data;
 const serving={name:'Bolón Guayaco',category:'Bolones',qty:1,price:450,service:'Para servir',extras:[],combo:null};
 const takeaway={...serving,service:'Para llevar'};
 let at=Date.now(),o={id:'test-1',number:1,customer:'Mesa 2',service:'Mixto',time:at,items:[serving,takeaway],fee:50,total:950,paid:false,batches:[{service:'Para servir',items:[serving],fee:0,total:450,packing:null,time:at},{service:'Para llevar',items:[takeaway],fee:50,total:500,packing:{drinks:0,tarrinas:1,viandas:0,mode:'separate',notes:''},time:at}]};
 let r=await request('/api/orders','PUT',{version:state.version,orders:[o]},device.cookie);assert.equal(r.status,200);assert.equal(r.data.orders[0].total,950);
 assert.equal((await request('/api/orders','PUT',{version:state.version,orders:[o]},device.cookie)).status,409);
 assert.equal((await request('/api/orders','PUT',{version:r.data.version,orders:[{...o,paid:true}]},device.cookie)).status,400);
 assert.equal((await request('/api/devices','GET',null,device.cookie)).status,403);
 assert.equal((await request('/api/devices','POST',{id,role:'cashier'},admin.cookie)).status,200);
 state=(await request('/api/orders','GET',null,device.cookie)).data;
 r=await request('/api/orders','PUT',{version:state.version,orders:[{...state.orders[0],paid:true}]},device.cookie);assert.equal(r.status,200);
 assert.equal((await request('/api/devices','POST',{id,role:'worker'},admin.cookie)).status,200);
 assert.equal((await request('/api/orders','GET',null,device.cookie)).data.orders.length,0);
 assert.equal((await request('/api/devices','POST',{id,role:'revoked'},admin.cookie)).status,200);
 assert.equal((await request('/api/orders','GET',null,device.cookie)).status,401);
 console.log('Pruebas correctas: acceso privado, emparejamiento, permisos, tarrinas, cuenta mixta, conflicto, cobro, revocación.');
 }finally{proc.kill();await pause(150);fs.rmSync(data,{recursive:true,force:true})}})().catch(e=>{console.error(e);process.exitCode=1});
