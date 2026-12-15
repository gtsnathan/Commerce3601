const json=(data,status=200,headers={})=>Response.json(data,{status,headers:{'Cache-Control':'no-store',...headers}});
const hex=b=>Array.from(new Uint8Array(b),x=>x.toString(16).padStart(2,'0')).join('');
const token=()=>hex(crypto.getRandomValues(new Uint8Array(32)));
const enc=new TextEncoder();
async function hash(s){return hex(await crypto.subtle.digest('SHA-256',enc.encode(s)))}
async function password(p,s){const k=await crypto.subtle.importKey('raw',enc.encode(p),'PBKDF2',false,['deriveBits']);return hex(await crypto.subtle.deriveBits({name:'PBKDF2',hash:'SHA-256',salt:enc.encode(s),iterations:100000},k,256))}
const initial=()=>({company:'Minha empresa',products:[],orders:[],suppliers:[],margin:20,theme:{color:'#176b60',banner:'Bem-vindo à nossa loja'},integrations:{},expenses:[]});
export default {async fetch(req,env){const u=new URL(req.url),p=u.pathname;if(!p.startsWith('/api/'))return env.ASSETS.fetch(req);try{
if(p==='/api/health'&&req.method==='GET'){if(!env.DB)return json({status:'unavailable',database:'missing'},503);try{await env.DB.prepare('SELECT tenant FROM stores LIMIT 1').first();await env.DB.prepare('SELECT email FROM users LIMIT 1').first();await env.DB.prepare('SELECT token FROM sessions LIMIT 1').first();return json({status:'ok',database:'ready',registration:env.ALLOW_REGISTRATION==='true'})}catch{return json({status:'unavailable',database:'schema_missing_or_unavailable'},503)}}
if(!env.DB)return json({error:'Banco D1 não configurado'},503);
if(req.method==='POST'&&req.headers.get('Origin')!==u.origin)return json({error:'Origem inválida'},403);
if(req.method==='POST'&&['/api/register','/api/login'].includes(p)){
const d=await req.json(),email=typeof d.email==='string'?d.email.trim().toLowerCase():'',pw=d.password;
if(!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)||email.length>254||typeof pw!=='string'||pw.length<12||pw.length>256)return json({error:'E-mail ou senha inválidos'},400);
let user=await env.DB.prepare('SELECT * FROM users WHERE email=?').bind(email).first();
if(p.endsWith('register')){if(env.ALLOW_REGISTRATION!=='true')return json({error:'Cadastro desativado'},403);if(user)return json({error:'Conta já existe'},409);const tenant=token(),salt=token(),digest=await password(pw,salt);await env.DB.batch([env.DB.prepare('INSERT INTO users(email,salt,digest,tenant) VALUES(?,?,?,?)').bind(email,salt,digest,tenant),env.DB.prepare('INSERT INTO stores(tenant,data) VALUES(?,?)').bind(tenant,JSON.stringify(initial()))]);user={tenant,email};}else if(!user||await password(pw,user.salt)!==user.digest)return json({error:'Credenciais inválidas'},401);
const t=token();await env.DB.prepare('INSERT INTO sessions(token,email,expires) VALUES(?,?,?)').bind(await hash(t),email,Date.now()+86400000).run();const row=await env.DB.prepare('SELECT data FROM stores WHERE tenant=?').bind(user.tenant).first();return json({tenant:user.tenant,state:JSON.parse(row.data)},200,{'Set-Cookie':'c360='+t+'; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=86400'});
}
if(p.startsWith('/api/store/')&&req.method==='GET'){const tenant=p.split('/').pop();const row=await env.DB.prepare('SELECT data FROM stores WHERE tenant=?').bind(tenant).first();if(!row)return json({error:'Loja inexistente'},404);const d=JSON.parse(row.data);const theme=Object.fromEntries(['color','banner','logo','contact','social'].map(k=>[k,d.theme?.[k]||'']));return json({company:d.company,theme,products:(d.products||[]).map(x=>({...Object.fromEntries(['id','name','image','stock','sku','category','brand'].map(k=>[k,x[k]])),price:x.v?.price||0}))})}
const t=(req.headers.get('Cookie')||'').match(/(?:^|;\s*)c360=([a-f0-9]{64})(?:;|$)/)?.[1];const digest=t?await hash(t):'';const user=await env.DB.prepare('SELECT users.tenant FROM sessions JOIN users ON sessions.email=users.email WHERE token=? AND expires>?').bind(digest,Date.now()).first();if(!user)return json({error:'Entre na conta'},401);
if(p==='/api/state'&&req.method==='GET'){const row=await env.DB.prepare('SELECT data FROM stores WHERE tenant=?').bind(user.tenant).first();return json({tenant:user.tenant,state:JSON.parse(row.data)})}
if(p==='/api/logout'&&req.method==='POST'){await env.DB.prepare('DELETE FROM sessions WHERE token=?').bind(digest).run();return json({ok:true},200,{'Set-Cookie':'c360=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0'})}
return json({error:'Rota ainda não migrada para Cloudflare'},501)
}catch(e){console.error('API request failed',e.name);return json({error:'Falha interna na API'},500)}}};
