'use strict';
// Nebula server: zero dependencies, Node 18+. Accounts, sessions, saved progress, live chat (SSE).
const http=require('http'),fs=require('fs'),path=require('path'),crypto=require('crypto');
const PORT=+process.env.PORT||3000,ADMIN=(process.env.ADMIN||'').toLowerCase(),SECURE=!!process.env.SECURE;
const FILE=process.env.DATA_FILE||path.join(__dirname,'data.json');
let DB={users:{},sessions:{},chat:[],muted:{}};
try{Object.assign(DB,JSON.parse(fs.readFileSync(FILE,'utf8')))}catch{}
let dt;const persist=()=>{clearTimeout(dt);dt=setTimeout(()=>fs.writeFile(FILE+'.tmp',JSON.stringify(DB),e=>{if(!e)fs.rename(FILE+'.tmp',FILE,()=>{})}),400)};
const sha=t=>crypto.createHash('sha256').update(t).digest('hex');
const scrypt=(p,s)=>new Promise((ok,no)=>crypto.scrypt(p,s,64,(e,k)=>e?no(e):ok(k)));
const rl=new Map();setInterval(()=>rl.clear(),6e5).unref();
setInterval(()=>{const n=Date.now();for(const h in DB.sessions)if(DB.sessions[h].exp<n)delete DB.sessions[h]},36e5).unref();
const hit=(k,max,ms)=>{const n=Date.now(),a=(rl.get(k)||[]).filter(t=>n-t<ms);a.push(n);rl.set(k,a);return a.length>max};
const ip=r=>(r.headers['x-forwarded-for']||'').split(',')[0].trim()||r.socket.remoteAddress;
const J=(res,c,o,h={})=>{res.writeHead(c,{'Content-Type':'application/json','Cache-Control':'no-store',...h});res.end(JSON.stringify(o))};
const readBody=req=>new Promise(ok=>{let b='';req.on('data',d=>{b+=d;if(b.length>2e5){b='';req.destroy()}});req.on('end',()=>{try{ok(JSON.parse(b||'{}'))}catch{ok({})}})});
const cookies=req=>Object.fromEntries((req.headers.cookie||'').split(';').map(x=>x.trim().split('=')).filter(x=>x[0]&&x[1]));
const who=req=>{const t=cookies(req).sid,s=t&&DB.sessions[sha(t)];return s&&s.exp>Date.now()&&DB.users[s.u]?s.u:null};
const pub=k=>({user:DB.users[k].user,name:DB.users[k].name,col:DB.users[k].col});
const str=(v,n)=>typeof v=='string'?v.replace(/[\u0000-\u001f\u007f]/g,'').trim().slice(0,n):'';
const colOk=c=>typeof c=='string'&&/^[#0-9a-zA-Z(),.% -]{1,30}$/.test(c);
const idOk=v=>typeof v=='string'&&/^[a-z0-9_-]{0,24}$/i.test(v)?v:'';
const session=k=>{const t=crypto.randomBytes(32).toString('hex');DB.sessions[sha(t)]={u:k,exp:Date.now()+30*864e5};persist();return`sid=${t}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${30*86400}${SECURE?'; Secure':''}`};
const clients=new Map(),bc=o=>{const d='data: '+JSON.stringify(o)+'\n\n';for(const c of clients.keys())c.write(d)};
const CSP="default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; img-src 'self' data: https:; connect-src 'self'; frame-ancestors 'none'";

http.createServer(async(req,res)=>{
 const p=new URL(req.url,'http://x').pathname;
 res.setHeader('X-Content-Type-Options','nosniff');res.setHeader('Referrer-Policy','same-origin');res.setHeader('X-Frame-Options','DENY');
 try{
  if(p=='/'||p=='/index.html'){res.writeHead(200,{'Content-Type':'text/html; charset=utf-8','Cache-Control':'no-cache','Content-Security-Policy':CSP});return fs.createReadStream(path.join(__dirname,'public','index.html')).pipe(res)}
  if(!p.startsWith('/api/'))return J(res,404,{err:'Not found'});
  const k=who(req);
  if(p=='/api/me'&&req.method=='GET')return k?J(res,200,{u:pub(k),s:DB.users[k].s}):J(res,200,{});
  if(p=='/api/chat/stream'&&req.method=='GET'){
   if(!k)return J(res,401,{err:'Log in first'});
   res.writeHead(200,{'Content-Type':'text/event-stream','Cache-Control':'no-cache','X-Accel-Buffering':'no'});
   res.write('data: '+JSON.stringify({init:DB.chat.slice(-60)})+'\n\n');clients.set(res,k);
   const ka=setInterval(()=>res.write(': ka\n\n'),25000);req.on('close',()=>{clearInterval(ka);clients.delete(res)});return}
  if(p=='/api/players'&&req.method=='GET'){
   if(!k)return J(res,401,{err:'Log in first'});const on=new Set(clients.values());
   const l=Object.entries(DB.users).map(([u,x])=>{const q=x.s||{};return{u,name:x.name,col:x.col,c:Math.floor(+q.c||0),on:on.has(u),eq:q.eq||{},n:+q.nb||0,w:Math.floor(+q.wag||0)}}).sort((a,b)=>b.c-a.c).slice(0,50);
   return J(res,200,{l})}
  if(req.method!='POST')return J(res,405,{err:'Method not allowed'});
  const b=await readBody(req);
  if(p=='/api/signup'){
   if(hit('su'+ip(req),8,36e5))return J(res,429,{err:'Too many sign-ups from this network. Try later.'});
   const user=str(b.user,20),key=user.toLowerCase(),name=str(b.name,20),pass=typeof b.pass=='string'?b.pass:'';
   if(!/^[a-z0-9_]{3,20}$/i.test(user))return J(res,400,{err:'Username: 3–20 letters, numbers or _'});
   if(!name)return J(res,400,{err:'Pick a display name'});
   if(pass.length<6||pass.length>200)return J(res,400,{err:'Password needs at least 6 characters'});
   if(DB.users[key])return J(res,409,{err:'That username is taken'});
   const salt=crypto.randomBytes(16).toString('hex'),h=(await scrypt(pass,salt)).toString('hex');
   if(DB.users[key])return J(res,409,{err:'That username is taken'});
   DB.users[key]={user,name,col:colOk(b.col)?b.col:'#7c5cff',salt,hash:h,s:null,made:Date.now()};
   return J(res,200,{u:pub(key),s:null},{'Set-Cookie':session(key)})}
  if(p=='/api/login'){
   const key=str(b.user,20).toLowerCase(),a=DB.users[key];
   if(hit('li'+ip(req),15,3e5)||hit('lu'+key,8,3e5))return J(res,429,{err:'Too many attempts. Wait a few minutes.'});
   const h=await scrypt(typeof b.pass=='string'?b.pass.slice(0,200):'',a?a.salt:'x');
   if(!a||!crypto.timingSafeEqual(h,Buffer.from(a.hash,'hex')))return J(res,401,{err:'Wrong username or password'});
   return J(res,200,{u:pub(key),s:a.s},{'Set-Cookie':session(key)})}
  if(p=='/api/logout'){const t=cookies(req).sid;if(t)delete DB.sessions[sha(t)];persist();return J(res,200,{ok:1},{'Set-Cookie':'sid=; Max-Age=0; Path=/'})}
  if(!k)return J(res,401,{err:'Log in first'});
  if(p=='/api/save'){
   const s=b.s;if(s&&typeof s=='object'&&!Array.isArray(s)&&JSON.stringify(s).length<1e5)DB.users[k].s=s;
   if(str(b.name,20))DB.users[k].name=str(b.name,20);if(colOk(b.col))DB.users[k].col=b.col;persist();return J(res,200,{ok:1})}
  if(p=='/api/chat'){
   const t=str(b.t,200);if(!t)return J(res,400,{err:'Empty message'});
   if(DB.muted[k])return J(res,403,{err:'You are muted'});
   if(hit('ch'+k,5,6e3))return J(res,429,{err:'Slow down a little'});
   if(k==ADMIN&&t[0]=='/'){const[c,a]=t.split(/\s+/),n=(a||'').toLowerCase();
    if(c=='/mute'&&DB.users[n]){DB.muted[n]=1;persist();return J(res,200,{ok:1})}
    if(c=='/unmute'){delete DB.muted[n];persist();return J(res,200,{ok:1})}
    if(c=='/clear'){DB.chat=[];persist();bc({clear:1});return J(res,200,{ok:1})}}
   const e=b.eq||{},m={id:crypto.randomBytes(6).toString('hex'),u:k,name:DB.users[k].name,col:DB.users[k].col,eq:{frame:idOk(e.frame),color:idOk(e.color),badge:idOk(e.badge)},t,ts:Date.now()};
   DB.chat.push(m);if(DB.chat.length>300)DB.chat=DB.chat.slice(-200);persist();bc({m});return J(res,200,{ok:1})}
  J(res,404,{err:'Not found'});
 }catch(e){console.error(e);if(!res.headersSent)J(res,500,{err:'Server error'})}
}).listen(PORT,()=>console.log('Nebula running on http://localhost:'+PORT));
process.on('SIGTERM',()=>{try{fs.writeFileSync(FILE,JSON.stringify(DB))}catch{}process.exit()});
