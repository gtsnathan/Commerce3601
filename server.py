import os, sqlite3, json, secrets, hashlib, hmac, time, re
from http.server import ThreadingHTTPServer, SimpleHTTPRequestHandler
from pathlib import Path
from urllib.parse import urlparse
ROOT=Path(__file__).parent; DB=os.getenv('C360_DB',str(ROOT/'commerce.db'))
def conn():
 c=sqlite3.connect(DB); c.row_factory=sqlite3.Row; return c
def init():
 with conn() as c:
  c.executescript('''CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,email TEXT UNIQUE,password TEXT,tenant TEXT); CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY,user_id INTEGER,expires INTEGER); CREATE TABLE IF NOT EXISTS stores(tenant TEXT PRIMARY KEY,data TEXT);''')
def password(p,s): return hashlib.pbkdf2_hmac('sha256',p.encode(),bytes.fromhex(s),600000).hex()
def initial(): return {'company':'Minha empresa','products':[],'orders':[],'suppliers':[],'margin':20,'theme':{'color':'#176b60','banner':'Bem-vindo à nossa loja'},'integrations':{},'expenses':[]}
def economics(v):
 from decimal import Decimal, InvalidOperation, ROUND_HALF_UP, ROUND_CEILING, localcontext
 keys=['cost','freight','importTax','fixed','fee','tax','ads','reserve','price','margin']
 try:
  with localcontext() as ctx:
   ctx.prec=40
   a={k:Decimal(str(v.get(k,0))) for k in keys}
   if any(not x.is_finite() or x<0 or x>Decimal('10000000000') for x in a.values()): raise ValueError('Valores inválidos')
   if any(a[k]>100 for k in keys[4:8]+['margin']): raise ValueError('Percentual inválido')
   b=sum(a[k] for k in keys[:4]); r=sum(a[k] for k in keys[4:8])/100; p=a['price']; m=1-r-a['margin']/100
   profit=p*(1-r)-b
   def money(x, rounding=ROUND_HALF_UP): return float(x.quantize(Decimal('0.01'),rounding=rounding))
   return {'profit':money(profit),'margin':money(profit/p*100) if p else 0,'minimum':money(b/m,ROUND_CEILING) if m>0 else None}
 except (InvalidOperation, ArithmeticError): raise ValueError('Valores inválidos')
def automation_scan(c,tenant,state,now):
 alerts=[]
 for p in state.get('products',[]):
  try:
   e=economics(p['v'])
   if p.get('stock',0)<=p.get('minimum_stock',0):alerts.append({'product_id':p['id'],'type':'low_stock'})
   if e['minimum'] is None or float(p['v'].get('price',0))<e['minimum']:alerts.append({'product_id':p['id'],'type':'price_review','suggested_price':e['minimum']})
  except (ValueError,TypeError,KeyError):alerts.append({'product_id':p.get('id'),'type':'invalid_data'})
 run={'id':secrets.token_hex(16),'at':now,'alerts':alerts,'mode':'review_only'}
 state['automation_runs']=(state.get('automation_runs',[])+[run])[-30:]
 state['automation']['last_run']=now
 c.execute('UPDATE stores SET data=? WHERE tenant=?',(json.dumps(state),tenant))
 return run
def automation_worker():
 import logging
 while True:
  try:
   with conn() as c:
    tenants=[r[0] for r in c.execute('SELECT tenant FROM stores')]
   for tenant in tenants:
    try:
     with conn() as c:
      c.execute('BEGIN IMMEDIATE')
      row=c.execute('SELECT data FROM stores WHERE tenant=?',(tenant,)).fetchone()
      if not row:continue
      state=json.loads(row[0]); cfg=state.get('automation',{}); now=int(time.time())
      if cfg.get('enabled') is True and now-cfg.get('last_run',0)>=cfg.get('interval_minutes',60)*60:automation_scan(c,tenant,state,now)
    except Exception:logging.exception('Automation tenant scan failed')
  except Exception:logging.exception('Automation worker failed')
  time.sleep(60)
class Handler(SimpleHTTPRequestHandler):
 def __init__(self,*a,**kw): super().__init__(*a,directory=str(ROOT/'public'),**kw)
 def out(self,status,data,cookie=None):
  b=json.dumps(data,ensure_ascii=False).encode(); self.send_response(status); self.send_header('Content-Type','application/json'); self.send_header('Cache-Control','no-store'); self.send_header('Content-Length',str(len(b)))
  if cookie:self.send_header('Set-Cookie',cookie)
  self.end_headers(); self.wfile.write(b)
 def user(self,c):
  token=next((x.strip()[5:] for x in self.headers.get('Cookie','').split(';') if x.strip().startswith('c360=')),''); return c.execute('SELECT users.* FROM users JOIN sessions ON users.id=sessions.user_id WHERE token=? AND expires>?',(hashlib.sha256(token.encode()).hexdigest(),time.time())).fetchone()
 def do_GET(self):
  path=urlparse(self.path).path
  if not path.startswith('/api/'): return super().do_GET()
  with conn() as c:
   if path.startswith('/api/store/'):
    row=c.execute('SELECT data FROM stores WHERE tenant=?',(path.split('/')[-1],)).fetchone()
    if not row:return self.out(404,{'error':'Loja inexistente'})
    d=json.loads(row[0]); return self.out(200,{'company':d.get('company'),'theme':{k:d.get('theme',{}).get(k) for k in ('color','banner','logo','contact','social')},'products':[dict({k:p.get(k) for k in ('name','image','stock','sku','category','brand','id')},price=p.get('v',{}).get('price',0)) for p in d.get('products',[])]})
   u=self.user(c)
   if not u:return self.out(401,{'error':'Entre na conta'})
   if path=='/api/radar':
    state=json.loads(c.execute('SELECT data FROM stores WHERE tenant=?',(u['tenant'],)).fetchone()[0])
    alerts=[]
    for p in state.get('products',[]):
     try:
      v=p['v']; e=economics(v); price=float(v.get('price',0)); flags=[]
      if e['profit']<0:flags.append('negative_profit')
      if e['minimum'] is None:flags.append('target_impossible')
      elif price<e['minimum']:flags.append('below_target')
      if p.get('stock',0)<=p.get('minimum_stock',0):flags.append('low_stock')
      if p.get('drop') and not p.get('supplier_quote',{}).get('eligible'):flags.append('supplier_review')
      if flags:alerts.append({'product_id':p['id'],'name':p['name'],'sku':p.get('sku'),'flags':flags,'economics':e})
     except (ValueError,TypeError,KeyError):alerts.append({'product_id':p.get('id'),'name':p.get('name'),'flags':['invalid_data']})
    return self.out(200,{'mode':'rules','alerts':alerts,'products_analyzed':len(state.get('products',[]))})
   if path=='/api/state':return self.out(200,{'tenant':u['tenant'],'state':json.loads(c.execute('SELECT data FROM stores WHERE tenant=?',(u['tenant'],)).fetchone()[0])})
   return self.out(404,{'error':'Rota inexistente'})
 def do_POST(self):
  try:
   if self.headers.get('Origin') and urlparse(self.headers['Origin']).netloc!=self.headers.get('Host'):return self.out(403,{'error':'Origem inválida'})
   size=int(self.headers.get('Content-Length',0));
   if size<0 or size>2000000:return self.out(413,{'error':'Limite excedido'})
   d=json.loads(self.rfile.read(size) or b'{}'); path=urlparse(self.path).path
   if not isinstance(d,dict):raise ValueError('Objeto esperado')
   with conn() as c:
    if path in ('/api/register','/api/login'):
     email=str(d.get('email','')).strip().lower(); p=str(d.get('password',''))
     if not re.fullmatch(r'[^@\s]+@[^@\s]+\.[^@\s]+',email) or not 12<=len(p)<=256:return self.out(400,{'error':'E-mail válido e senha de 12 a 256 caracteres'})
     if path.endswith('register'):
      if os.getenv('C360_ALLOW_REGISTER','1')!='1':return self.out(403,{'error':'Cadastro fechado'})
      s=secrets.token_hex(16); t=secrets.token_hex(8); c.execute('INSERT INTO users(email,password,tenant) VALUES(?,?,?)',(email,s+':'+password(p,s),t)); c.execute('INSERT INTO stores VALUES(?,?)',(t,json.dumps(initial())))
     u=c.execute('SELECT * FROM users WHERE email=?',(email,)).fetchone()
     if not u:return self.out(401,{'error':'Credenciais inválidas'})
     s,h=u['password'].split(':');
     if not hmac.compare_digest(h,password(p,s)):return self.out(401,{'error':'Credenciais inválidas'})
     c.execute('DELETE FROM sessions WHERE expires<=?',(int(time.time()),)); token=secrets.token_urlsafe(32); c.execute('INSERT INTO sessions VALUES(?,?,?)',(hashlib.sha256(token.encode()).hexdigest(),u['id'],int(time.time()+86400))); return self.out(200,{'ok':True},'c360='+token+'; Path=/; HttpOnly; SameSite=Strict; Max-Age=86400'+('; Secure' if os.getenv('C360_HTTPS')=='1' else ''))
    u=self.user(c)
    if not u:return self.out(401,{'error':'Entre na conta'})
    if path=='/api/logout':
     token=next((x.strip()[5:] for x in self.headers.get('Cookie','').split(';') if x.strip().startswith('c360=')),'')
     c.execute('DELETE FROM sessions WHERE token=?',(hashlib.sha256(token.encode()).hexdigest(),))
     return self.out(200,{'ok':True},'c360=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0'+('; Secure' if os.getenv('C360_HTTPS')=='1' else ''))
    if path=='/api/state':
     if not isinstance(d,dict) or not all(isinstance(d.get(k),list) for k in ('products','orders')):raise ValueError('Estado inválido')
     c.execute('UPDATE stores SET data=? WHERE tenant=?',(json.dumps(d),u['tenant'])); return self.out(200,{'ok':True})
    if path=='/api/orders':
     from decimal import Decimal, ROUND_HALF_UP
     sku=d.get('product_id'); qty=d.get('qty'); key=d.get('request_id')
     if not isinstance(sku,str) or type(qty) is not int or not 1<=qty<=100000 or not isinstance(key,str) or not re.fullmatch(r'[A-Za-z0-9_-]{8,100}',key):raise ValueError('Pedido inválido')
     c.execute('BEGIN IMMEDIATE')
     state=json.loads(c.execute('SELECT data FROM stores WHERE tenant=?',(u['tenant'],)).fetchone()[0])
     for order in state['orders']:
      if order.get('request_id')==key:
       if order.get('product_id')!=sku or order.get('qty')!=qty:return self.out(409,{'error':'Identificador de pedido já utilizado'})
       return self.out(200,{'order':order,'state':state})
     product=next((p for p in state['products'] if p.get('id')==sku),None)
     if not product or type(product.get('stock')) is not int or product['stock']<qty:return self.out(409,{'error':'Estoque insuficiente'})
     v=product['v']; result=economics(v)
     if product.get('drop') and (not product.get('supplier_quote',{}).get('eligible') or product['supplier_quote']['supplier_stock']<qty):return self.out(409,{'error':'Cotação de fornecedor indisponível ou não rentável'})
     if result['profit']<0:return self.out(409,{'error':'Venda com prejuízo bloqueada'})
     def amount(x):return float((Decimal(str(x))*qty).quantize(Decimal('0.01'),rounding=ROUND_HALF_UP))
     order={'id':secrets.token_hex(16),'request_id':key,'product_id':sku,'name':product['name'],'qty':qty,'total':amount(v['price']),'profit':amount(result['profit']),'status':'manual','created_at':int(time.time())}
     product['stock']-=qty; state['orders'].append(order)
     if product.get('drop'):product['supplier_quote']['supplier_stock']-=qty
     state.setdefault('movements',[]).append({'id':secrets.token_hex(16),'product_id':sku,'sku':product.get('sku',''),'delta':-qty,'before':product['stock']+qty,'after':product['stock'],'reason':'Pedido '+order['id'],'created_at':int(time.time())})
     c.execute('UPDATE stores SET data=? WHERE tenant=?',(json.dumps(state),u['tenant']))
     c.commit()
     return self.out(201,{'order':order,'state':state})
    if path=='/api/suppliers':
     name=d.get('name'); email=d.get('email',''); url=d.get('url','')
     if not isinstance(name,str) or not 1<=len(name.strip())<=200 or not isinstance(email,str) or len(email)>254 or not isinstance(url,str) or len(url)>2048:raise ValueError('Fornecedor inválido')
     if url and (urlparse(url).scheme not in ('http','https') or not urlparse(url).hostname):raise ValueError('URL inválida')
     c.execute('BEGIN IMMEDIATE')
     state=json.loads(c.execute('SELECT data FROM stores WHERE tenant=?',(u['tenant'],)).fetchone()[0])
     suppliers=state.setdefault('suppliers',[])
     if any(x.get('name','').casefold()==name.strip().casefold() for x in suppliers):return self.out(409,{'error':'Fornecedor já cadastrado'})
     supplier={'id':secrets.token_hex(16),'name':name.strip(),'email':email,'url':url,'created_at':int(time.time())}
     suppliers.append(supplier)
     c.execute('UPDATE stores SET data=? WHERE tenant=?',(json.dumps(state),u['tenant']))
     c.commit()
     return self.out(201,{'supplier':supplier,'state':state})
    if path=='/api/products':
     name=d.get('name'); sku=d.get('sku'); stock=d.get('stock',0); minimum=d.get('minimum_stock',0); v=d.get('v',{})
     if not isinstance(name,str) or not 1<=len(name.strip())<=200 or not isinstance(sku,str) or not 1<=len(sku.strip())<=80 or any(type(x) is not int or not 0<=x<=100000000 for x in (stock,minimum)) or not isinstance(v,dict):raise ValueError('Produto inválido')
     economics(v)
     extra={}
     for field,limit in [('ean',14),('ncm',8),('brand',100),('category',100),('supplier_id',64),('image',2048)]:
      value=d.get(field,'')
      if not isinstance(value,str) or len(value)>limit:raise ValueError('Campo inválido')
      extra[field]=value.strip()
     if extra['ean'] and not re.fullmatch(r'(?:[0-9]{8}|[0-9]{12,14})',extra['ean']):raise ValueError('EAN inválido')
     if extra['ncm'] and not re.fullmatch(r'[0-9]{8}',extra['ncm']):raise ValueError('NCM inválido')
     if extra['image'] and (urlparse(extra['image']).scheme not in ('http','https') or not urlparse(extra['image']).hostname):raise ValueError('Imagem inválida')
     c.execute('BEGIN IMMEDIATE')
     state=json.loads(c.execute('SELECT data FROM stores WHERE tenant=?',(u['tenant'],)).fetchone()[0])
     if any(p.get('sku','').casefold()==sku.strip().casefold() for p in state['products']):return self.out(409,{'error':'SKU já cadastrado'})
     if extra['supplier_id'] and not any(x.get('id')==extra['supplier_id'] for x in state.get('suppliers',[])):raise ValueError('Fornecedor inválido')
     product=dict(extra,id=secrets.token_hex(16),name=name.strip(),sku=sku.strip(),stock=stock,minimum_stock=minimum,v=v,drop=d.get('drop') is True,created_at=int(time.time()))
     state['products'].append(product)
     c.execute('UPDATE stores SET data=? WHERE tenant=?',(json.dumps(state),u['tenant']))
     c.commit()
     return self.out(201,{'product':product,'state':state})
    if path=='/api/inventory':
     pid=d.get('product_id'); delta=d.get('delta'); reason=d.get('reason')
     if not isinstance(pid,str) or type(delta) is not int or not 0<abs(delta)<=100000000 or not isinstance(reason,str) or not 1<=len(reason.strip())<=250:raise ValueError('Movimentação inválida')
     c.execute('BEGIN IMMEDIATE')
     state=json.loads(c.execute('SELECT data FROM stores WHERE tenant=?',(u['tenant'],)).fetchone()[0])
     p=next((p for p in state['products'] if p.get('id')==pid),None)
     if not p:return self.out(404,{'error':'Produto inexistente'})
     before=p['stock']; after=before+delta
     if not 0<=after<=100000000:return self.out(409,{'error':'Saldo inválido'})
     p['stock']=after
     movement={'id':secrets.token_hex(16),'product_id':pid,'sku':p['sku'],'delta':delta,'before':before,'after':after,'reason':reason.strip(),'created_at':int(time.time())}
     state.setdefault('movements',[]).append(movement)
     c.execute('UPDATE stores SET data=? WHERE tenant=?',(json.dumps(state),u['tenant']))
     c.commit()
     return self.out(201,{'movement':movement,'state':state})
    if path=='/api/dropshipping/quote':
     pid=d.get('product_id'); cost=d.get('cost'); stock=d.get('stock'); url=d.get('url','')
     if not isinstance(pid,str) or type(stock) is not int or not 0<=stock<=100000000 or type(cost) not in (int,float) or not isinstance(url,str) or len(url)>2048:raise ValueError('Cotação inválida')
     if url and (urlparse(url).scheme not in ('http','https') or not urlparse(url).hostname):raise ValueError('URL inválida')
     c.execute('BEGIN IMMEDIATE')
     state=json.loads(c.execute('SELECT data FROM stores WHERE tenant=?',(u['tenant'],)).fetchone()[0])
     p=next((p for p in state['products'] if p.get('id')==pid and p.get('drop')),None)
     if not p:return self.out(404,{'error':'Produto dropshipping inexistente'})
     v=dict(p['v'],cost=cost); result=economics(v)
     eligible=stock>0 and result['minimum'] is not None and v.get('price',0)>=result['minimum'] and result['profit']>=0
     quote={'id':secrets.token_hex(16),'product_id':pid,'cost':cost,'supplier_stock':stock,'url':url,'economics':result,'eligible':eligible,'created_at':int(time.time()),'source':'manual'}
     p['v']=v; p['supplier_quote']=quote
     state.setdefault('supplier_quotes',[]).append(quote)
     c.execute('UPDATE stores SET data=? WHERE tenant=?',(json.dumps(state),u['tenant']))
     c.commit()
     return self.out(201,{'quote':quote,'state':state})
    if path=='/api/marketplaces/listings':
     pid=d.get('product_id'); channel=d.get('channel'); external=d.get('external_id',''); fee=d.get('fee',0)
     if not isinstance(pid,str) or channel not in ('mercado_livre','shopee','amazon','aliexpress') or not isinstance(external,str) or len(external)>150 or type(fee) not in (int,float):raise ValueError('Anúncio inválido')
     c.execute('BEGIN IMMEDIATE')
     state=json.loads(c.execute('SELECT data FROM stores WHERE tenant=?',(u['tenant'],)).fetchone()[0])
     p=next((p for p in state['products'] if p.get('id')==pid),None)
     if not p:return self.out(404,{'error':'Produto inexistente'})
     v=dict(p['v'],fee=fee); result=economics(v)
     eligible=p['stock']>0 and result['minimum'] is not None and float(v.get('price',0))>=result['minimum'] and (not p.get('drop') or (p.get('supplier_quote',{}).get('eligible') and p['supplier_quote']['supplier_stock']>0))
     listings=state.setdefault('listings',[])
     if any(x['channel']==channel and (x['product_id']==pid or (external and x['external_id']==external)) for x in listings):return self.out(409,{'error':'Vínculo duplicado'})
     listing={'id':secrets.token_hex(16),'product_id':pid,'channel':channel,'external_id':external,'fee':fee,'economics':result,'eligible_at_creation':bool(eligible),'status':'draft','created_at':int(time.time())}
     listings.append(listing)
     state.setdefault('sync_jobs',[]).append({'id':secrets.token_hex(16),'listing_id':listing['id'],'operation':'sync_listing','status':'awaiting_connection','created_at':int(time.time())})
     c.execute('UPDATE stores SET data=? WHERE tenant=?',(json.dumps(state),u['tenant']))
     c.commit()
     return self.out(201,{'listing':listing,'state':state})
    if path=='/api/integrations/configure':
     provider=d.get('provider'); account=d.get('account',''); enabled=d.get('enabled',False)
     if provider not in ('mercado_livre','shopee','amazon','aliexpress','tiny','bling','mercado_pago','melhor_envio') or not isinstance(account,str) or len(account)>150 or type(enabled) is not bool or set(d)-{'provider','account','enabled'}:raise ValueError('Configuração inválida')
     c.execute('BEGIN IMMEDIATE')
     state=json.loads(c.execute('SELECT data FROM stores WHERE tenant=?',(u['tenant'],)).fetchone()[0])
     config={'provider':provider,'account':account.strip(),'enabled':enabled,'status':'awaiting_credentials' if enabled else 'disabled','updated_at':int(time.time())}
     state.setdefault('integrations',{})[provider]=config
     c.execute('UPDATE stores SET data=? WHERE tenant=?',(json.dumps(state),u['tenant']))
     c.commit()
     return self.out(200,{'integration':config,'state':state})
    if path=='/api/finance/entries':
     from decimal import Decimal, ROUND_HALF_UP
     from datetime import date
     kind=d.get('kind'); description=d.get('description'); due=d.get('due'); status=d.get('status','pending')
     if kind not in ('payable','receivable') or status not in ('pending','settled') or not isinstance(description,str) or not 1<=len(description.strip())<=250 or type(d.get('amount')) not in (int,float) or not isinstance(due,str):raise ValueError('Lançamento inválido')
     amount=Decimal(str(d['amount']))
     if not amount.is_finite() or not 0<amount<=1000000000:raise ValueError('Valor inválido')
     cents=int((amount*100).quantize(Decimal('1'),rounding=ROUND_HALF_UP))
     if cents<1:raise ValueError('Valor inválido')
     due=date.fromisoformat(due).isoformat()
     c.execute('BEGIN IMMEDIATE')
     state=json.loads(c.execute('SELECT data FROM stores WHERE tenant=?',(u['tenant'],)).fetchone()[0])
     entry={'id':secrets.token_hex(16),'kind':kind,'description':description.strip(),'amount_cents':cents,'due':due,'status':status,'created_at':int(time.time()),'settled_at':int(time.time()) if status=='settled' else None}
     state.setdefault('finance_entries',[]).append(entry)
     c.execute('UPDATE stores SET data=? WHERE tenant=?',(json.dumps(state),u['tenant']))
     c.commit()
     return self.out(201,{'entry':entry,'state':state})
    if path=='/api/finance/settle':
     c.execute('BEGIN IMMEDIATE')
     state=json.loads(c.execute('SELECT data FROM stores WHERE tenant=?',(u['tenant'],)).fetchone()[0])
     entry=next((x for x in state.get('finance_entries',[]) if x['id']==d.get('id')),None)
     if not entry:return self.out(404,{'error':'Lançamento inexistente'})
     if entry['status']!='settled':
      entry['status']='settled'; entry['settled_at']=int(time.time())
      c.execute('UPDATE stores SET data=? WHERE tenant=?',(json.dumps(state),u['tenant']))
     c.commit()
     return self.out(200,{'entry':entry,'state':state})
    if path=='/api/store/theme':
     theme={}
     for k,limit in [('color',7),('banner',250),('logo',2048),('contact',150),('social',2048)]:
      v=d.get(k,'')
      if not isinstance(v,str) or len(v)>limit:raise ValueError('Tema inválido')
      theme[k]=v.strip()
     if not re.fullmatch(r'#[0-9a-fA-F]{6}',theme['color']):raise ValueError('Cor inválida')
     for k in ('logo','social'):
      if theme[k] and (urlparse(theme[k]).scheme!='https' or not urlparse(theme[k]).hostname):raise ValueError('URL HTTPS obrigatória')
     c.execute('BEGIN IMMEDIATE')
     state=json.loads(c.execute('SELECT data FROM stores WHERE tenant=?',(u['tenant'],)).fetchone()[0])
     state['theme']=theme
     c.execute('UPDATE stores SET data=? WHERE tenant=?',(json.dumps(state),u['tenant']))
     c.commit()
     return self.out(200,{'state':state})
    if path in ('/api/automation/configure','/api/automation/run'):
     c.execute('BEGIN IMMEDIATE')
     state=json.loads(c.execute('SELECT data FROM stores WHERE tenant=?',(u['tenant'],)).fetchone()[0])
     cfg=state.setdefault('automation',{'enabled':False,'interval_minutes':60,'last_run':0})
     if path.endswith('/configure'):
      enabled=d.get('enabled'); interval=d.get('interval_minutes')
      if type(enabled) is not bool or type(interval) is not int or not 15<=interval<=1440:raise ValueError('Configuração inválida')
      cfg.update(enabled=enabled,interval_minutes=interval)
      c.execute('UPDATE stores SET data=? WHERE tenant=?',(json.dumps(state),u['tenant']))
     else:automation_scan(c,u['tenant'],state,int(time.time()))
     c.commit()
     return self.out(200,{'state':state})
    if path=='/api/price':return self.out(200,economics(d))
    return self.out(404,{'error':'Rota inexistente'})
  except sqlite3.IntegrityError:return self.out(409,{'error':'Conta já existe'})
  except (ValueError,TypeError,KeyError):return self.out(400,{'error':'Dados inválidos'})
if __name__=='__main__':
 import threading
 init(); threading.Thread(target=automation_worker,daemon=True).start(); ThreadingHTTPServer(('127.0.0.1',int(os.getenv('PORT','8000'))),Handler).serve_forever()
