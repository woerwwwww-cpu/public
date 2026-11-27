'use strict';
// Nebula server: zero dependencies, Node 18+.
// Accounts, sessions, saved progress, live chat (SSE), staff roles + moderation tools.
const http=require('http'),fs=require('fs'),path=require('path'),crypto=require('crypto');
const PORT=+process.env.PORT||3000,SECURE=!!process.env.SECURE;
const ROOT=new Set((process.env.ADMIN||'').toLowerCase().split(',').map(x=>x.trim()).filter(Boolean));
const FILE=process.env.DATA_FILE||path.join(__dirname,'data.json');
const START_COINS=10000,MOD_CODE=String(process.env.MOD_CODE||'9155');
let DB={users:{},sessions:{},chat:[],settings:{},audit:[]};
try{Object.assign(DB,JSON.parse(fs.readFileSync(FILE,'utf8')))}catch{}
const cleanCfg=s=>{s=s&&typeof s=='object'?s:{};return{announce:typeof s.announce=='string'?s.announce.slice(0,200):'',slow:Math.min(300,Math.max(0,Math.floor(+s.slow)||0)),lock:s.lock?1:0,words:Array.isArray(s.words)?s.words.filter(x=>typeof x=='string').slice(0,100):[],disabled:Array.isArray(s.disabled)?s.disabled.filter(x=>typeof x=='string'&&/^[a-z0-9_-]{1,24}$/i.test(x)).slice(0,60):[]}};
DB.settings=cleanCfg(DB.settings);
if(!Array.isArray(DB.audit))DB.audit=[];
if(DB.muted){for(const k in DB.muted)if(DB.users[k])DB.users[k].mute={until:0,by:'system',reason:''};delete DB.muted}
let dt;const persist=()=>{clearTimeout(dt);dt=setTimeout(()=>fs.writeFile(FILE+'.tmp',JSON.stringify(DB),e=>{if(!e)fs.rename(FILE+'.tmp',FILE,()=>{})}),400)};
const sha=t=>crypto.createHash('sha256').update(t).digest('hex');
const scrypt=(p,s)=>new Promise((ok,no)=>crypto.scrypt(p,s,64,(e,k)=>e?no(e):ok(k)));
const rl=new Map();setInterval(()=>rl.clear(),6e5).unref();
setInterval(()=>{const n=Date.now();for(const h in DB.sessions)if(DB.sessions[h].exp<n)delete DB.sessions[h]},36e5).unref();
const hit=(k,max,ms)=>{const n=Date.now(),a=(rl.get(k)||[]).filter(t=>n-t<ms);a.push(n);rl.set(k,a);return a.length>max};
const ip=r=>(r.headers['x-forwarded-for']||'').split(',')[0].trim()||r.socket.remoteAddress;
const J=(res,c,o,h={})=>{res.writeHead(c,{'Content-Type':'application/json','Cache-Control':'no-store',...h});res.end(JSON.stringify(o))};
const readBody=(req,max=2e5)=>new Promise(ok=>{let b='';req.on('data',d=>{b+=d;if(b.length>max){b='';req.destroy()}});req.on('end',()=>{try{ok(JSON.parse(b||'{}'))}catch{ok({})}})});
const cookies=req=>Object.fromEntries((req.headers.cookie||'').split(';').map(x=>x.trim().split('=')).filter(x=>x[0]&&x[1]));
const who=req=>{const t=cookies(req).sid,s=t&&DB.sessions[sha(t)];if(!(s&&s.exp>Date.now()))return null;const u=DB.users[s.u];return u&&!u.ban?s.u:null};
const str=(v,n)=>typeof v=='string'?v.replace(/[\u0000-\u001f\u007f]/g,'').trim().slice(0,n):'';
const colOk=c=>typeof c=='string'&&/^[#0-9a-zA-Z(),.% -]{1,30}$/.test(c);
const idOk=v=>typeof v=='string'&&/^[a-z0-9_-]{0,24}$/i.test(v)?v:'';
const session=k=>{const t=crypto.randomBytes(32).toString('hex');DB.sessions[sha(t)]={u:k,exp:Date.now()+30*864e5};persist();return`sid=${t}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${30*86400}${SECURE?'; Secure':''}`};

// ---- roles & tags. Level: 4 = ADMIN env (root), 3 owner, 2 admin, 1 moderator, 0 everyone else
const TAGS={owner:3,admin:2,mod:1,helper:0,dev:0,vip:0,verified:0,supporter:0,legend:0,booster:0,og:0};
const tagsOf=k=>{const u=DB.users[k];if(!u)return[];const t=(u.tags||[]).filter(x=>x in TAGS);if(ROOT.has(k)&&!t.includes('owner'))t.push('owner');return t.sort((a,b)=>TAGS[b]-TAGS[a])};
const unlocked=k=>{const u=DB.users[k];return !!(u&&u.unl>Date.now())};
const lvl=k=>{if(ROOT.has(k))return 4;const l=tagsOf(k).reduce((m,t)=>Math.max(m,TAGS[t]),0);return unlocked(k)?Math.max(l,3):l};
const meInfo=k=>({lvl:lvl(k),tg:tagsOf(k),ct:(DB.users[k]||{}).ct||null,unl:unlocked(k)?1:0});
const pub=k=>{const u=DB.users[k];return{user:u.user,name:u.name,col:u.col,...meInfo(k)}};
const muted=u=>{const m=u.mute;if(!m)return null;if(m.until&&m.until<=Date.now()){delete u.mute;return null}return m};
const pubCfg=()=>{const s=DB.settings;return{announce:s.announce,slow:s.slow,lock:!!s.lock,disabled:s.disabled}};
const dec=m=>m.u?{...m,tg:tagsOf(m.u),ct:(DB.users[m.u]||{}).ct||null}:m;
const log=(by,act,to,info)=>{DB.audit.unshift({ts:Date.now(),by,act,to:to||'',info:info||''});if(DB.audit.length>300)DB.audit.length=300;persist()};
const censor=t=>{for(const w of DB.settings.words){if(w)t=t.replace(new RegExp(w.replace(/[.*+?^${}()|[\]\\]/g,'\\$&'),'gi'),m=>'*'.repeat(m.length))}return t};
const dur=m=>m<60?m+' min':m<1440?Math.round(m/60)+' h':Math.round(m/1440)+' d';

// ---- live connections (SSE)
const clients=new Map(),lastMsg={};
const bc=o=>{const d='data: '+JSON.stringify(o)+'\n\n';for(const c of clients.keys())c.write(d)};
const sendTo=(k,o)=>{const d='data: '+JSON.stringify(o)+'\n\n';for(const[c,u]of clients)if(u==k)c.write(d)};
const online=()=>new Set(clients.values());
const dropUser=k=>{for(const h in DB.sessions)if(DB.sessions[h].u==k)delete DB.sessions[h];for(const[c,u]of clients)if(u==k){try{c.write('data: '+JSON.stringify({kicked:1})+'\n\n');c.end()}catch{}clients.delete(c)}};
const push=m=>{DB.chat.push(m);if(DB.chat.length>300)DB.chat=DB.chat.slice(-200);persist();bc({m:dec(m)})};
const sysmsg=t=>push({id:crypto.randomBytes(6).toString('hex'),sys:1,t,ts:Date.now()});

// ---- moderation actions. Returns [httpStatus, body]
const MIN={warn:1,mute:1,unmute:1,kick:1,delmsg:1,ban:2,unban:2,coins:2,rename:2,ctag:2,tag:2,clearchat:2,set:2,rain:2,sysmsg:2,resetp:3,delacct:3};
const TARGETED=['warn','mute','unmute','kick','ban','unban','coins','rename','ctag','tag','resetp','delacct'];
function act(k,b){
 const L=lvl(k),a=str(b.a,12);
 if(!(a in MIN))return[400,{err:'Unknown action'}];
 if(L<MIN[a])return[403,{err:'Your role can’t do that'}];
 const tk=str(b.u,20).toLowerCase(),T=DB.users[tk],ok=m=>[200,{ok:m}];
 if(TARGETED.includes(a)){
  if(!T)return[404,{err:'No such player'}];
  const selfOk=a=='tag'||a=='ctag'||(a=='coins'&&L>=3);
  if(tk==k){if(!selfOk)return[403,{err:'You can’t do that to yourself'}]}
  else if(lvl(tk)>=L)return[403,{err:'You can only moderate people below your role'}];
 }
 const nm=T?T.name:'';
 switch(a){
  case'tag':{const t=str(b.t,12);if(!(t in TAGS))return[400,{err:'Unknown tag'}];
   if(ROOT.has(tk)&&t=='owner')return[400,{err:'That owner tag comes from the server settings'}];
   if(!(L>TAGS[t]))return[403,{err:'Your role can’t give or remove that tag'}];
   const on=!!b.on;T.tags=(T.tags||[]).filter(x=>x!=t);if(on)T.tags.push(t);
   sendTo(tk,{me:meInfo(tk)});log(k,on?'tag added':'tag removed',tk,t);return ok((on?'Gave '+t+' to ':'Removed '+t+' from ')+nm)}
  case'ctag':{const t=str(b.t,12),c=typeof b.c=='string'&&/^#[0-9a-f]{6}$/i.test(b.c)?b.c:'#8b7bff';
   if(t)T.ct={t,c};else delete T.ct;sendTo(tk,{me:meInfo(tk)});log(k,'custom tag',tk,t||'removed');return ok(t?'Custom tag set':'Custom tag removed')}
  case'warn':{const t=str(b.t,200);if(!t)return[400,{err:'Write the warning first'}];
   (T.warns=T.warns||[]).push({by:k,t,ts:Date.now()});if(T.warns.length>30)T.warns.shift();
   sendTo(tk,{note:{kind:'warn',t}});log(k,'warn',tk,t);return ok('Warned '+nm)}
  case'mute':{const mins=Math.min(525600,Math.max(0,Math.floor(+b.mins)||0)),why=str(b.reason,80);
   T.mute={until:mins?Date.now()+mins*60000:0,by:k,reason:why};
   sendTo(tk,{note:{kind:'mute',t:'You were muted '+(mins?'for '+dur(mins):'until a staff member lifts it')+'.'+(why?' Reason: '+why:'')}});
   log(k,'mute',tk,(mins?dur(mins):'until lifted')+(why?' · '+why:''));return ok('Muted '+nm)}
  case'unmute':delete T.mute;log(k,'unmute',tk);return ok('Unmuted '+nm);
  case'kick':dropUser(tk);log(k,'logged out',tk);return ok(nm+' was logged out');
  case'ban':{const why=str(b.reason,80);T.ban={by:k,reason:why,ts:Date.now()};dropUser(tk);log(k,'ban',tk,why);return ok('Banned '+nm)}
  case'unban':delete T.ban;log(k,'unban',tk);return ok('Unbanned '+nm);
  case'coins':{const n=Math.floor(+b.n);if(!Number.isFinite(n)||Math.abs(n)>1e15)return[400,{err:'Enter a whole number of coins'}];
   T.s=T.s&&typeof T.s=='object'?T.s:{c:START_COINS};
   const old=Math.floor(+T.s.c||0),nw=Math.min(1e15,Math.max(0,b.mode=='set'?n:old+n)),d=nw-old;
   T.s.c=nw;if(d)sendTo(tk,{adj:d});log(k,'coins',tk,old+' → '+nw);return ok(nm+' now has '+nw.toLocaleString('en-US')+' coins')}
  case'rename':{const n=str(b.name,20);if(!n)return[400,{err:'Enter a name'}];const o=T.name;T.name=n;sendTo(tk,{prof:{name:n}});log(k,'rename',tk,o+' → '+n);return ok('Renamed to '+n)}
  case'resetp':T.s=null;sendTo(tk,{reset:1});log(k,'reset progress',tk);return ok('Reset '+nm+'’s progress');
  case'delacct':dropUser(tk);delete DB.users[tk];log(k,'delete account',tk,nm);return ok('Deleted '+nm);
  case'delmsg':{const id=str(b.id,20),i=DB.chat.findIndex(m=>m.id==id);if(i<0)return[404,{err:'Message not found'}];
   const m=DB.chat[i];if(m.u&&m.u!=k&&lvl(m.u)>=L)return[403,{err:'You can’t delete a message from someone at or above your role'}];
   DB.chat.splice(i,1);bc({del:id});log(k,'delete message',m.u||'system',(m.t||'').slice(0,60));return ok('Message deleted')}
  case'clearchat':DB.chat=[];bc({clear:1});log(k,'clear chat');return ok('Chat cleared');
  case'sysmsg':{const t=str(b.t,200);if(!t)return[400,{err:'Write a message first'}];sysmsg('📢 '+t);log(k,'chat announcement','',t);return ok('Sent to chat')}
  case'rain':{const n=Math.floor(+b.n);if(!(n>=1&&n<=1e9))return[400,{err:'Pick an amount from 1 to 1,000,000,000'}];
   let c=0;for(const u of online()){const x=DB.users[u];if(!x||x.ban)continue;x.s=x.s&&typeof x.s=='object'?x.s:{c:START_COINS};x.s.c=Math.min(1e15,(+x.s.c||0)+n);sendTo(u,{adj:n});c++}
   sysmsg('💰 '+DB.users[k].name+' made it rain: '+n.toLocaleString('en-US')+' coins for everyone online!');log(k,'coin rain','',n+' × '+c+' players');return ok('Sent '+n.toLocaleString('en-US')+' coins to '+c+' players')}
  case'set':{const key=str(b.k,12),s=DB.settings,v=b.v;
   if(key=='announce')s.announce=str(v,200);
   else if(key=='slow')s.slow=Math.min(300,Math.max(0,Math.floor(+v)||0));
   else if(key=='lock')s.lock=v?1:0;
   else if(key=='words')s.words=[...new Set((Array.isArray(v)?v:[]).map(x=>str(x,30).toLowerCase()).filter(Boolean))].slice(0,100);
   else if(key=='disabled')s.disabled=(Array.isArray(v)?v:[]).map(x=>str(x,24)).filter(x=>/^[a-z0-9_-]+$/i.test(x)).slice(0,60);
   else return[400,{err:'Unknown setting'}];
   bc({cfg:pubCfg()});log(k,'setting',key,key=='words'?s.words.length+' words':JSON.stringify(s[key]).slice(0,80));return ok('Saved')}
 }
 return[400,{err:'Unknown action'}];
}
const userRow=(u,x,on)=>{const q=x.s||{},m=muted(x);return{u,name:x.name,col:x.col,tg:tagsOf(u),ct:x.ct||null,lvl:lvl(u),c:Math.floor(+q.c||0),on:on.has(u),mu:m?(m.until||-1):0,mr:m?m.reason||'':'',ban:x.ban?{by:x.ban.by,reason:x.ban.reason||'',ts:x.ban.ts}:null,made:x.made||0,seen:x.seen||0,wn:(x.warns||[]).length,eq:q.eq||{}}};
const CSP="default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; img-src 'self' data: https:; connect-src 'self'; frame-ancestors 'none'";

http.createServer(async(req,res)=>{
 const p=new URL(req.url,'http://x').pathname;
 res.setHeader('X-Content-Type-Options','nosniff');res.setHeader('Referrer-Policy','same-origin');res.setHeader('X-Frame-Options','DENY');
 try{
  if(p=='/'||p=='/index.html'){res.writeHead(200,{'Content-Type':'text/html; charset=utf-8','Cache-Control':'no-cache','Content-Security-Policy':CSP});return fs.createReadStream(path.join(__dirname,'public','index.html')).pipe(res)}
  if(!p.startsWith('/api/'))return J(res,404,{err:'Not found'});
  const k=who(req);
  if(p=='/api/me'&&req.method=='GET'){if(!k)return J(res,200,{});DB.users[k].seen=Date.now();return J(res,200,{u:pub(k),s:DB.users[k].s,cfg:pubCfg()})}
  if(p=='/api/chat/stream'&&req.method=='GET'){
   if(!k)return J(res,401,{err:'Log in first'});
   res.writeHead(200,{'Content-Type':'text/event-stream','Cache-Control':'no-cache','X-Accel-Buffering':'no'});
   res.write('data: '+JSON.stringify({init:DB.chat.slice(-60).map(dec)})+'\n\n');clients.set(res,k);DB.users[k].seen=Date.now();
   const ka=setInterval(()=>res.write(': ka\n\n'),25000);req.on('close',()=>{clearInterval(ka);clients.delete(res);if(DB.users[k])DB.users[k].seen=Date.now()});return}
  if(p=='/api/players'&&req.method=='GET'){
   if(!k)return J(res,401,{err:'Log in first'});const on=online();
   const l=Object.entries(DB.users).filter(([u,x])=>!x.ban).map(([u,x])=>{const q=x.s||{};return{u,name:x.name,col:x.col,c:Math.floor(+q.c||0),on:on.has(u),eq:q.eq||{},n:+q.nb||0,w:Math.floor(+q.wag||0),tg:tagsOf(u),ct:x.ct||null}}).sort((a,b)=>b.c-a.c).filter((x,i)=>i<50||x.on);
   return J(res,200,{l})}
  if(p=='/api/mod/overview'&&req.method=='GET'){
   if(!k||lvl(k)<1)return J(res,403,{err:'Staff only'});const on=online(),us=Object.entries(DB.users);
   const rows=us.map(([u,x])=>userRow(u,x,on)).sort((a,b)=>b.c-a.c).slice(0,1000);
   return J(res,200,{me:meInfo(k),cfg:{...pubCfg(),words:DB.settings.words},users:rows,audit:DB.audit.slice(0,100),
    stats:{accounts:us.length,online:on.size,msgs:DB.chat.filter(m=>!m.sys).length,coins:rows.reduce((t,x)=>t+x.c,0),muted:rows.filter(x=>x.mu).length,banned:us.filter(([u,x])=>x.ban).length}})}
  if(p=='/api/mod/backup'&&req.method=='GET'){
   if(!k||lvl(k)<3)return J(res,403,{err:'Owner only'});
   res.writeHead(200,{'Content-Type':'application/json','Content-Disposition':'attachment; filename="nebula-backup.json"','Cache-Control':'no-store'});
   return res.end(JSON.stringify({v:1,ts:Date.now(),users:DB.users,chat:DB.chat,settings:DB.settings,audit:DB.audit}))}
  if(req.method!='POST')return J(res,405,{err:'Method not allowed'});
  const b=await readBody(req,p=='/api/mod/restore'?8e6:2e5);
  if(p=='/api/signup'){
   if(hit('su'+ip(req),8,36e5))return J(res,429,{err:'Too many sign-ups from this network. Try later.'});
   const user=str(b.user,20),key=user.toLowerCase(),name=str(b.name,20),pass=typeof b.pass=='string'?b.pass:'';
   if(!/^[a-z0-9_]{3,20}$/i.test(user))return J(res,400,{err:'Username: 3–20 letters, numbers or _'});
   if(!name)return J(res,400,{err:'Pick a display name'});
   if(pass.length<6||pass.length>200)return J(res,400,{err:'Password needs at least 6 characters'});
   if(DB.users[key])return J(res,409,{err:'That username is taken'});
   const salt=crypto.randomBytes(16).toString('hex'),h=(await scrypt(pass,salt)).toString('hex');
   if(DB.users[key])return J(res,409,{err:'That username is taken'});
   DB.users[key]={user,name,col:colOk(b.col)?b.col:'#7c5cff',salt,hash:h,s:null,made:Date.now(),seen:Date.now()};
   return J(res,200,{u:pub(key),s:null},{'Set-Cookie':session(key)})}
  if(p=='/api/login'){
   const key=str(b.user,20).toLowerCase(),a=DB.users[key];
   if(hit('li'+ip(req),15,3e5)||hit('lu'+key,8,3e5))return J(res,429,{err:'Too many attempts. Wait a few minutes.'});
   const h=await scrypt(typeof b.pass=='string'?b.pass.slice(0,200):'',a?a.salt:'x');
   if(!a||!crypto.timingSafeEqual(h,Buffer.from(a.hash,'hex')))return J(res,401,{err:'Wrong username or password'});
   if(a.ban)return J(res,403,{err:'This account is banned'+(a.ban.reason?': '+a.ban.reason:'')});
   a.seen=Date.now();return J(res,200,{u:pub(key),s:a.s},{'Set-Cookie':session(key)})}
  if(p=='/api/logout'){const t=cookies(req).sid;if(t)delete DB.sessions[sha(t)];persist();return J(res,200,{ok:1},{'Set-Cookie':'sid=; Max-Age=0; Path=/'})}
  if(!k)return J(res,401,{err:'Log in first'});
  if(p=='/api/save'){
   const s=b.s;if(s&&typeof s=='object'&&!Array.isArray(s)&&JSON.stringify(s).length<1e5)DB.users[k].s=s;
   if(str(b.name,20))DB.users[k].name=str(b.name,20);if(colOk(b.col))DB.users[k].col=b.col;DB.users[k].seen=Date.now();persist();return J(res,200,{ok:1})}
  if(p=='/api/chat'){
   const t=str(b.t,200);if(!t)return J(res,400,{err:'Empty message'});
   const U=DB.users[k],L=lvl(k),mu=muted(U);
   if(mu)return J(res,403,{err:'You are muted'+(mu.until?' for another '+Math.max(1,Math.ceil((mu.until-Date.now())/60000))+' min':'')+(mu.reason?'. Reason: '+mu.reason:'')});
   if(DB.settings.lock&&L<1)return J(res,403,{err:'Chat is locked right now'});
   const sl=DB.settings.slow;if(sl&&L<1){const w=lastMsg[k]?lastMsg[k]+sl*1000-Date.now():0;if(w>0)return J(res,429,{err:'Slow mode: wait '+Math.ceil(w/1000)+'s'})}
   if(hit('ch'+k,5,6e3))return J(res,429,{err:'Slow down a little'});
   lastMsg[k]=Date.now();U.seen=Date.now();
   const e=b.eq||{};push({id:crypto.randomBytes(6).toString('hex'),u:k,name:U.name,col:U.col,eq:{frame:idOk(e.frame),color:idOk(e.color),badge:idOk(e.badge)},t:censor(t),ts:Date.now()});
   return J(res,200,{ok:1})}
  if(p=='/api/mod/unlock'){
   if(hit('mc'+k,5,6e5)||hit('mci'+ip(req),10,6e5)||hit('mcg',40,6e5))return J(res,429,{err:'Too many tries. Wait a few minutes.'});
   const a=crypto.createHash('sha256').update(typeof b.code=='string'?b.code.slice(0,40):'').digest(),c=crypto.createHash('sha256').update(MOD_CODE).digest();
   if(!crypto.timingSafeEqual(a,c))return J(res,403,{err:'Wrong passcode'});
   DB.users[k].unl=Date.now()+24*36e5;log(k,'unlocked staff menu');persist();const me=meInfo(k);sendTo(k,{me});return J(res,200,{ok:1,me})}
  if(p=='/api/mod/lock'){delete DB.users[k].unl;persist();const me=meInfo(k);sendTo(k,{me});return J(res,200,{ok:1,me})}
  if(p=='/api/mod/act'){const[c,o]=act(k,b);if(c==200)persist();return J(res,c,o)}
  if(p=='/api/mod/restore'){
   if(lvl(k)<3)return J(res,403,{err:'Owner only'});const d=b.data;
   if(!d||typeof d!='object'||!d.users||typeof d.users!='object')return J(res,400,{err:'That doesn’t look like a Nebula backup'});
   const nu={};let n=0;for(const[u,x]of Object.entries(d.users)){if(!/^[a-z0-9_]{3,20}$/.test(u)||!x||typeof x.hash!='string'||typeof x.salt!='string')continue;nu[u]=x;n++}
   if(!n)return J(res,400,{err:'No accounts found in that file'});
   if(!nu[k])nu[k]=DB.users[k];
   DB.users=nu;if(Array.isArray(d.chat))DB.chat=d.chat.filter(m=>m&&typeof m.t=='string').slice(-300);
   if(d.settings)DB.settings=cleanCfg(d.settings);if(Array.isArray(d.audit))DB.audit=d.audit.slice(0,300);
   for(const h in DB.sessions)if(!DB.users[DB.sessions[h].u])delete DB.sessions[h];
   log(k,'restore backup','',n+' accounts');persist();bc({init:DB.chat.slice(-60).map(dec)});bc({cfg:pubCfg()});return J(res,200,{ok:'Restored '+n+' accounts'})}
  J(res,404,{err:'Not found'});
 }catch(e){console.error(e);if(!res.headersSent)J(res,500,{err:'Server error'})}
}).listen(PORT,()=>{console.log('Nebula running on http://localhost:'+PORT);if(!ROOT.size)console.log('NOTE: ADMIN is not set, so nobody can use the staff tools. Set ADMIN=yourusername.')});
process.on('SIGTERM',()=>{try{fs.writeFileSync(FILE,JSON.stringify(DB))}catch{}process.exit()});
