const json=(data,status=200,headers={})=>Response.json(data,{status,headers:{'Cache-Control':'no-store',...headers}});
const hex=b=>Array.from(new Uint8Array(b),x=>x.toString(16).padStart(2,'0')).join('');
const token=()=>hex(crypto.getRandomValues(new Uint8Array(32)));
const enc=new TextEncoder();
async function hash(s){return hex(await crypto.subtle.digest('SHA-256',enc.encode(s)))}
async function password(p,s){const k=await crypto.subtle.importKey('raw',enc.encode(p),'PBKDF2',false,['deriveBits']);return hex(await crypto.subtle.deriveBits({name:'PBKDF2',hash:'SHA-256',salt:enc.encode(s),iterations:100000},k,256))}
const initial=()=>({company:'Minha empresa',products:[],orders:[],suppliers:[],margin:20,theme:{color:'#176b60',banner:'Bem-vindo à nossa loja'},integrations:{},expenses:[]});
function fail(message,status=400){throw Object.assign(new Error(message),{status})}
function str(v,max,required=false){if(typeof v!=='string'||v.length>max||(required&&!v.trim()))fail('Campo inválido');return v.trim()}
function integer(v,min,max){if(!Number.isSafeInteger(v)||v<min||v>max)fail('Quantidade inválida');return v}
function url(v){if(v){let u;try{u=new URL(v)}catch{fail('URL inválida')}if(u.protocol!=='https:')fail('URL HTTPS obrigatória')}return v}
function pricing(v){if(!v||typeof v!=='object'||Array.isArray(v))fail('Valores inválidos');const a={};for(const k of ['cost','freight','importTax','fixed','fee','tax','ads','reserve','price','margin']){const n=v[k]??0;if(typeof n!=='number'||!Number.isFinite(n)||n<0||n>1e10)fail('Valores inválidos');a[k]=n}for(const k of ['fee','tax','ads','reserve','margin'])if(a[k]>100)fail('Percentual inválido');const b=a.cost+a.freight+a.importTax+a.fixed,r=(a.fee+a.tax+a.ads+a.reserve)/100,m=1-r-a.margin/100,profit=a.price*(1-r)-b;return {profit:Math.round(profit*100)/100,margin:a.price?Math.round(profit/a.price*10000)/100:0,minimum:m>0?Math.ceil(b/m*100)/100:null}}
async function mutate(env,tenant,fn){for(let i=0;i<5;i++){const row=await env.DB.prepare('SELECT data FROM stores WHERE tenant=?').bind(tenant).first();if(!row)fail('Empresa inexistente',404);const state=JSON.parse(row.data),result=fn(state);const write=await env.DB.prepare('UPDATE stores SET data=? WHERE tenant=? AND data=?').bind(JSON.stringify(state),tenant,row.data).run();if(write.meta.changes===1)return json({...result,state},201)}return json({error:'Conflito de atualização; tente novamente'},409)}
const mlRedirect='https://commerce3601.nathanmacioscik12.workers.dev/api/oauth/mercado-livre/callback';
const b64url=b=>btoa(String.fromCharCode(...new Uint8Array(b))).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'');
function mlReady(env){return !!(env.ML_CLIENT_ID&&env.ML_CLIENT_SECRET&&/^[a-f0-9]{64}$/i.test(env.ML_TOKEN_KEY||''))}
async function mlSeal(env,data,tenant){const key=await crypto.subtle.importKey('raw',Uint8Array.from(env.ML_TOKEN_KEY.match(/../g),x=>parseInt(x,16)),'AES-GCM',false,['encrypt']);const iv=crypto.getRandomValues(new Uint8Array(12));const cipher=await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:enc.encode(tenant)},key,enc.encode(JSON.stringify(data)));return hex(iv)+':'+hex(cipher)}
export default {async fetch(req,env){const u=new URL(req.url),p=u.pathname;if(!p.startsWith('/api/'))return env.ASSETS.fetch(req);try{
if(p==='/api/health'&&req.method==='GET'){if(!env.DB)return json({status:'unavailable',database:'missing'},503);try{await env.DB.prepare('SELECT tenant FROM stores LIMIT 1').first();await env.DB.prepare('SELECT email FROM users LIMIT 1').first();await env.DB.prepare('SELECT token FROM sessions LIMIT 1').first();return json({status:'ok',database:'ready',registration:env.ALLOW_REGISTRATION==='true'})}catch{return json({status:'unavailable',database:'schema_missing_or_unavailable'},503)}}
if(!env.DB)return json({error:'Banco D1 não configurado'},503);
if(req.method==='POST'&&req.headers.get('Origin')!==u.origin)return json({error:'Origem inválida'},403);
if(req.method==='POST'&&['/api/register','/api/login'].includes(p)){
const d=await req.json(),email=typeof d.email==='string'?d.email.trim().toLowerCase():'',pw=d.password;
if(!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)||email.length>254||typeof pw!=='string'||pw.length<12||pw.length>256)return json({error:'E-mail ou senha inválidos'},400);
let user=await env.DB.prepare('SELECT * FROM users WHERE email=?').bind(email).first();
if(p.endsWith('register')){
if(user)return json({error:'Conta já existe'},409);
const invite=d.invite;
if(typeof invite!=='string'||invite.length<24||invite.length>256)return json({error:'Código de convite inválido'},403);
const tenant=token(),salt=token(),inviteHash=await hash(invite);
const valid=await env.DB.prepare('SELECT code_hash FROM registration_invites WHERE code_hash=? AND email=? AND used_at IS NULL AND expires_at>?').bind(inviteHash,email,Date.now()).first();
if(!valid)return json({error:'Convite inválido ou expirado'},403);
const digest=await password(pw,salt),now=Date.now();
const result=await env.DB.batch([
env.DB.prepare('UPDATE registration_invites SET used_at=?, claimed_tenant=? WHERE code_hash=? AND email=? AND used_at IS NULL AND expires_at>?').bind(now,tenant,inviteHash,email,now),
env.DB.prepare('INSERT INTO users(email,salt,digest,tenant) SELECT ?,?,?,? WHERE EXISTS(SELECT 1 FROM registration_invites WHERE code_hash=? AND claimed_tenant=?)').bind(email,salt,digest,tenant,inviteHash,tenant),
env.DB.prepare('INSERT INTO stores(tenant,data) SELECT ?,? WHERE EXISTS(SELECT 1 FROM users WHERE tenant=?)').bind(tenant,JSON.stringify(initial()),tenant)
]);
if(result[1].meta.changes!==1)return json({error:'Convite já utilizado ou expirado'},403);
user={tenant,email};
}else if(!user||await password(pw,user.salt)!==user.digest)return json({error:'Credenciais inválidas'},401);
const t=token();await env.DB.prepare('INSERT INTO sessions(token,email,expires) VALUES(?,?,?)').bind(await hash(t),email,Date.now()+86400000).run();const row=await env.DB.prepare('SELECT data FROM stores WHERE tenant=?').bind(user.tenant).first();return json({tenant:user.tenant,state:JSON.parse(row.data)},200,{'Set-Cookie':'c360='+t+'; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=86400'});
}
if(p.startsWith('/api/store/')&&req.method==='GET'){const tenant=p.split('/').pop();const row=await env.DB.prepare('SELECT data FROM stores WHERE tenant=?').bind(tenant).first();if(!row)return json({error:'Loja inexistente'},404);const d=JSON.parse(row.data);const theme=Object.fromEntries(['color','banner','logo','contact','social'].map(k=>[k,d.theme?.[k]||'']));return json({company:d.company,theme,products:(d.products||[]).map(x=>({...Object.fromEntries(['id','name','image','stock','sku','category','brand'].map(k=>[k,x[k]])),price:x.v?.price||0}))})}
if(p==='/api/oauth/mercado-livre/callback'&&req.method==='GET'){
if(!mlReady(env))fail('OAuth ainda não configurado',503);
const state=u.searchParams.get('state'),code=u.searchParams.get('code');if(!state||!code||state.length!==64||code.length>2048)fail('Autorização inválida');
const row=await env.DB.prepare('DELETE FROM ml_oauth_states WHERE state_hash=? AND expires_at>? RETURNING tenant,session_hash,verifier').bind(await hash(state),Date.now()).first();if(!row)fail('Autorização expirada ou já utilizada',403);
const session=await env.DB.prepare('SELECT users.tenant FROM sessions JOIN users ON sessions.email=users.email WHERE token=? AND expires>?').bind(row.session_hash,Date.now()).first();if(session?.tenant!==row.tenant)fail('Sessão expirada',403);
const response=await fetch('https://api.mercadolibre.com/oauth/token',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded','Accept':'application/json'},body:new URLSearchParams({grant_type:'authorization_code',client_id:env.ML_CLIENT_ID,client_secret:env.ML_CLIENT_SECRET,code,redirect_uri:mlRedirect,code_verifier:row.verifier})});
if(!response.ok)fail('Mercado Livre recusou a autorização',502);const data=await response.json();if(typeof data.access_token!=='string'||!data.user_id||!Number.isFinite(data.expires_in))fail('Resposta de autorização inválida',502);
const account=String(data.user_id),store=await env.DB.prepare('SELECT data FROM stores WHERE tenant=?').bind(row.tenant).first();const config=JSON.parse(store.data).integrations?.mercado_livre;if(!config?.enabled||(config.account&&config.account!==account))fail('Conta autorizada diferente da configuração',409);
await env.DB.prepare('INSERT INTO ml_credentials(tenant,account,ciphertext,expires_at) VALUES(?,?,?,?) ON CONFLICT(tenant) DO UPDATE SET account=excluded.account,ciphertext=excluded.ciphertext,expires_at=excluded.expires_at').bind(row.tenant,account,await mlSeal(env,data,row.tenant),Date.now()+data.expires_in*1000).run();
return new Response(null,{status:303,headers:{Location:'/?ml=authorized','Cache-Control':'no-store','Referrer-Policy':'no-referrer'}});
}
const t=(req.headers.get('Cookie')||'').match(/(?:^|;\s*)c360=([a-f0-9]{64})(?:;|$)/)?.[1];const digest=t?await hash(t):'';const user=await env.DB.prepare('SELECT users.tenant FROM sessions JOIN users ON sessions.email=users.email WHERE token=? AND expires>?').bind(digest,Date.now()).first();if(!user)return json({error:'Entre na conta'},401);
if(p==='/api/oauth/mercado-livre/start'&&req.method==='POST'){
if(!mlReady(env))fail('Aplicativo Mercado Livre e segredos ainda não configurados',503);
const store=await env.DB.prepare('SELECT data FROM stores WHERE tenant=?').bind(user.tenant).first();if(!JSON.parse(store.data).integrations?.mercado_livre?.enabled)fail('Prepare a integração primeiro',409);
const state=token(),verifier=token(),challenge=b64url(await crypto.subtle.digest('SHA-256',enc.encode(verifier)));
await env.DB.prepare('DELETE FROM ml_oauth_states WHERE expires_at<=?').bind(Date.now()).run();
await env.DB.prepare('INSERT INTO ml_oauth_states(state_hash,tenant,session_hash,verifier,expires_at) VALUES(?,?,?,?,?)').bind(await hash(state),user.tenant,digest,verifier,Date.now()+600000).run();
const auth=new URL('https://auth.mercadolivre.com.br/authorization');auth.search=new URLSearchParams({response_type:'code',client_id:env.ML_CLIENT_ID,redirect_uri:mlRedirect,state,code_challenge:challenge,code_challenge_method:'S256'});return json({url:auth.href})
}
if(p==='/api/oauth/mercado-livre/status'&&req.method==='GET'){if(!mlReady(env))return json({status:'awaiting_credentials'});const c=await env.DB.prepare('SELECT account,expires_at FROM ml_credentials WHERE tenant=?').bind(user.tenant).first();return json({status:c?(c.expires_at>Date.now()?'authorized':'expired'):'awaiting_authorization',account:c?.account})}
if(p==='/api/state'&&req.method==='GET'){const row=await env.DB.prepare('SELECT data FROM stores WHERE tenant=?').bind(user.tenant).first();return json({tenant:user.tenant,state:JSON.parse(row.data)})}
if(p==='/api/logout'&&req.method==='POST'){await env.DB.prepare('DELETE FROM sessions WHERE token=?').bind(digest).run();return json({ok:true},200,{'Set-Cookie':'c360=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0'})}
if(req.method==='POST'&&['/api/price','/api/products','/api/suppliers','/api/inventory','/api/orders','/api/dropshipping/quote','/api/marketplaces/listings','/api/integrations/configure'].includes(p)){
const d=await req.json();if(!d||typeof d!=='object'||Array.isArray(d))fail('Objeto esperado');
if(p==='/api/price')return json(pricing(d));
return await mutate(env,user.tenant,state=>{
const created_at=Math.floor(Date.now()/1000),id=token().slice(0,32);
if(p==='/api/suppliers'){const name=str(d.name,200,true),email=str(d.email??'',254),link=url(str(d.url??'',2048));if(state.suppliers.some(x=>x.name.toLowerCase()===name.toLowerCase()))fail('Fornecedor duplicado',409);const supplier={id,name,email,url:link,created_at};state.suppliers.push(supplier);return {supplier}}
if(p==='/api/products'){const name=str(d.name,200,true),sku=str(d.sku,80,true),stock=integer(d.stock??0,0,100000000),minimum_stock=integer(d.minimum_stock??0,0,100000000),v=d.v??{};pricing(v);const extra={};for(const [k,max] of Object.entries({ean:14,ncm:8,brand:100,category:100,supplier_id:64,image:2048}))extra[k]=str(d[k]??'',max);url(extra.image);if(extra.ean&&!/^(?:[0-9]{8}|[0-9]{12,14})$/.test(extra.ean))fail('EAN inválido');if(extra.ncm&&!/^[0-9]{8}$/.test(extra.ncm))fail('NCM inválido');if(extra.supplier_id&&!state.suppliers.some(x=>x.id===extra.supplier_id))fail('Fornecedor inválido');if(state.products.some(x=>x.sku.toLowerCase()===sku.toLowerCase()))fail('SKU duplicado',409);const product={...extra,id,name,sku,stock,minimum_stock,v,drop:d.drop===true,created_at};state.products.push(product);return {product}}
if(p==='/api/integrations/configure'){
const provider=d.provider,account=str(d.account??'',150);if(!['mercado_livre','shopee','amazon','aliexpress','tiny','bling','mercado_pago','melhor_envio'].includes(provider)||typeof d.enabled!=='boolean'||Object.keys(d).some(k=>!['provider','account','enabled'].includes(k)))fail('Configuração inválida');
const integration={provider,account,enabled:d.enabled,status:d.enabled?'awaiting_credentials':'disabled',updated_at:created_at};(state.integrations??={})[provider]=integration;return {integration}
}
if(p==='/api/marketplaces/listings'){
const product_id=str(d.product_id,64,true),channel=d.channel,external_id=str(d.external_id??'',150),fee=d.fee??0;
if(!['mercado_livre','shopee','amazon','aliexpress'].includes(channel)||typeof fee!=='number'||!Number.isFinite(fee)||fee<0||fee>100)fail('Anúncio inválido');
const product=state.products.find(x=>x.id===product_id);if(!product)fail('Produto inexistente',404);
const v={...product.v,fee},economics=pricing(v),q=product.supplier_quote;
const eligible_at_creation=product.stock>0&&economics.minimum!==null&&v.price>=economics.minimum&&economics.profit>=0&&(!product.drop||(q?.eligible&&q.stock>0));
const listings=state.listings??=[];if(listings.some(x=>x.channel===channel&&(x.product_id===product_id||(external_id&&x.external_id===external_id))))fail('Vínculo duplicado',409);
const listing={id,product_id,channel,external_id,fee,economics,eligible_at_creation:!!eligible_at_creation,status:'draft',created_at};listings.push(listing);
(state.sync_jobs??=[]).push({id:token().slice(0,32),listing_id:id,operation:'sync_listing',status:'awaiting_connection',created_at});return {listing}
}
if(p==='/api/orders'){
const request_id=str(d.request_id,128,true),qty=integer(d.qty,1,100000),product_id=str(d.product_id,64,true);
const previous=state.orders.find(x=>x.request_id===request_id);
if(previous){if(previous.product_id!==product_id||previous.qty!==qty)fail('Identificador de pedido já utilizado',409);return {order:previous}}
const product=state.products.find(x=>x.id===product_id);if(!product)fail('Produto inexistente',404);
const before=integer(product.stock,0,100000000);if(before<qty)fail('Estoque insuficiente',409);
const calc=pricing(product.v);if(calc.profit<0||!(product.v.price>0))fail('Venda sem rentabilidade',409);
if(product.drop){const q=product.supplier_quote;if(!q||!q.eligible||q.stock<qty||calc.minimum===null||product.v.price<calc.minimum)fail('Cotação indisponível ou margem insuficiente',409);q.stock-=qty;if(q.stock===0)q.eligible=false}
const order={id,request_id,product_id,name:product.name,qty,total:Math.round(product.v.price*100)*qty/100,profit:Math.round(calc.profit*100)*qty/100,status:'manual',created_at};
product.stock=before-qty;state.orders.push(order);(state.movements??=[]).push({id:token().slice(0,32),product_id,sku:product.sku,delta:-qty,before,after:product.stock,reason:'Pedido '+id,created_at});return {order}
}
if(p==='/api/dropshipping/quote'){
const product=state.products.find(x=>x.id===d.product_id);if(!product||!product.drop)fail('Produto de dropshipping inexistente',404);
const cost=d.cost;if(typeof cost!=='number'||!Number.isFinite(cost)||cost<0||cost>1e10)fail('Custo inválido');
const stock=integer(d.stock,0,100000000),link=url(str(d.url??'',2048)),v={...product.v,cost},calc=pricing(v);
const quote={id,product_id:product.id,cost,stock,url:link,eligible:stock>0&&calc.minimum!==null&&v.price>=calc.minimum&&calc.profit>=0,profit:calc.profit,minimum:calc.minimum,created_at};
product.v=v;product.supplier_quote=quote;(state.supplier_quotes??=[]).push({...quote});return {quote}
}
const product=state.products.find(x=>x.id===d.product_id);if(!product)fail('Produto inexistente',404);const delta=integer(d.delta,-100000000,100000000),reason=str(d.reason,250,true);if(!delta)fail('Quantidade inválida');const before=product.stock,after=before+delta;if(after<0||after>100000000)fail('Saldo inválido',409);product.stock=after;const movement={id,product_id:product.id,sku:product.sku,delta,before,after,reason,created_at};(state.movements??=[]).push(movement);return {movement}
})}
return json({error:'Rota ainda não migrada para Cloudflare'},501)
}catch(e){if(e.status)return json({error:e.message},e.status);if(e instanceof SyntaxError)return json({error:'JSON inválido'},400);console.error('API request failed',e.name);return json({error:'Falha interna na API'},500)}}};
