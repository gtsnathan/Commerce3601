import json
import tempfile
import threading
import unittest
import urllib.request
import urllib.error
from pathlib import Path
import server

class AuthTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.old_db = server.DB
        server.DB = str(Path(self.tmp.name) / 'test.db')
        server.init()
        self.http = server.ThreadingHTTPServer(('127.0.0.1', 0), server.Handler)
        self.thread = threading.Thread(target=self.http.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.http.shutdown()
        self.http.server_close()
        self.thread.join()
        server.DB = self.old_db
        self.tmp.cleanup()

    def call(self, path, data=None, cookie=None):
        headers = {'Content-Type': 'application/json'}
        if cookie:
            headers['Cookie'] = cookie
        req = urllib.request.Request('http://127.0.0.1:%s%s' % (self.http.server_port, path), data=None if data is None else json.dumps(data).encode(), headers=headers)
        try:
            response = urllib.request.urlopen(req, timeout=5)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            return response.status, json.load(response), response.headers.get('Set-Cookie', '').split(';')[0]

    def register(self, email):
        status, _, cookie = self.call('/api/register', {'email': email, 'password': 'test-password-123'})
        self.assertEqual(status, 200)
        return cookie

    def test_isolation_and_logout(self):
        a = self.register('a@example.com')
        b = self.register('b@example.com')
        _, state, _ = self.call('/api/state', cookie=a)
        state['state']['company'] = 'Empresa A'
        self.assertEqual(self.call('/api/state', state['state'], a)[0], 200)
        _, other, _ = self.call('/api/state', cookie=b)
        self.assertNotEqual(other['state']['company'], 'Empresa A')
        self.assertNotEqual(state['tenant'], other['tenant'])
        self.assertEqual(self.call('/api/logout', {}, a)[0], 200)
        self.assertEqual(self.call('/api/state', cookie=a)[0], 401)

    def test_invalid_body(self):
        self.assertEqual(self.call('/api/login', [1])[0], 400)

    def test_orders(self):
        cookie = self.register('orders@example.com')
        _, response, _ = self.call('/api/state', cookie=cookie)
        state = response['state']
        state['products'] = [{'id':'p1','name':'Produto','stock':3,'v':{'cost':10,'price':20}}]
        self.assertEqual(self.call('/api/state', state, cookie)[0], 200)
        data = {'product_id':'p1','qty':2,'request_id':'order-123'}
        status, result, _ = self.call('/api/orders', data, cookie)
        self.assertEqual(status, 201)
        self.assertEqual(result['state']['products'][0]['stock'], 1)
        self.assertEqual(result['order']['profit'], 20)
        status, result, _ = self.call('/api/orders', data, cookie)
        self.assertEqual(status, 200)
        self.assertEqual(len(result['state']['orders']), 1)
        self.assertEqual(self.call('/api/orders', dict(data,request_id='order-456'), cookie)[0], 409)

    def test_suppliers(self):
        a = self.register('supplier-a@example.com')
        b = self.register('supplier-b@example.com')
        data = {'name':'Distribuidora A','email':'sales@example.com','url':'https://example.com'}
        status, result, _ = self.call('/api/suppliers', data, a)
        self.assertEqual(status, 201)
        self.assertEqual(result['supplier']['name'], data['name'])
        self.assertEqual(self.call('/api/suppliers', data, a)[0], 409)
        self.assertEqual(self.call('/api/suppliers', dict(data,name='Outro',url='javascript:alert(1)'), a)[0], 400)
        _, other, _ = self.call('/api/state', cookie=b)
        self.assertEqual(other['state']['suppliers'], [])

    def test_products(self):
        a = self.register('product-a@example.com')
        b = self.register('product-b@example.com')
        _, supplier, _ = self.call('/api/suppliers', {'name':'Supplier'}, a)
        data = {'name':'Produto','sku':'ABC','stock':5,'minimum_stock':2,'ncm':'12345678','supplier_id':supplier['supplier']['id'],'v':{'price':20,'cost':10}}
        self.assertEqual(self.call('/api/products', data, b)[0], 400)
        status, result, _ = self.call('/api/products', data, a)
        self.assertEqual(status, 201)
        self.assertEqual(result['product']['minimum_stock'], 2)
        self.assertEqual(self.call('/api/products', dict(data,sku='abc'), a)[0], 409)
        self.assertEqual(self.call('/api/products', dict(data,sku='DEF',stock=-1), a)[0], 400)

    def test_inventory(self):
        cookie = self.register('inventory@example.com')
        _, result, _ = self.call('/api/products', {'name':'Item','sku':'INV','stock':5}, cookie)
        pid = result['product']['id']
        data = {'product_id':pid,'delta':3,'reason':'Compra'}
        status, result, _ = self.call('/api/inventory', data, cookie)
        self.assertEqual(status, 201)
        self.assertEqual(result['movement']['after'], 8)
        self.assertEqual(self.call('/api/inventory', dict(data,delta=-9), cookie)[0], 409)
        self.assertEqual(self.call('/api/inventory', dict(data,delta=-2), cookie)[1]['movement']['after'], 6)

    def test_dropshipping(self):
        cookie = self.register('drop@example.com')
        _, result, _ = self.call('/api/products', {'name':'Drop','sku':'DROP','stock':5,'drop':True,'v':{'price':100,'margin':20}}, cookie)
        pid = result['product']['id']
        order = {'product_id':pid,'qty':1,'request_id':'drop-1234'}
        self.assertEqual(self.call('/api/orders', order, cookie)[0], 409)
        quote = {'product_id':pid,'cost':90,'stock':5}
        self.assertFalse(self.call('/api/dropshipping/quote', quote, cookie)[1]['quote']['eligible'])
        self.assertEqual(self.call('/api/orders', order, cookie)[0], 409)
        self.assertTrue(self.call('/api/dropshipping/quote', dict(quote,cost=50), cookie)[1]['quote']['eligible'])
        self.assertEqual(self.call('/api/orders', order, cookie)[0], 201)

    def test_marketplace(self):
        cookie = self.register('market@example.com')
        _, result, _ = self.call('/api/products', {'name':'Item','sku':'ML','stock':5,'v':{'price':100,'cost':40,'margin':20}}, cookie)
        data = {'product_id':result['product']['id'],'channel':'mercado_livre','fee':17}
        status, result, _ = self.call('/api/marketplaces/listings', data, cookie)
        self.assertEqual(status, 201)
        self.assertEqual(result['listing']['status'], 'draft')
        self.assertTrue(result['listing']['eligible_at_creation'])
        self.assertEqual(result['state']['sync_jobs'][0]['status'], 'awaiting_connection')
        self.assertEqual(self.call('/api/marketplaces/listings', data, cookie)[0], 409)

    def test_integrations(self):
        a = self.register('integration-a@example.com')
        b = self.register('integration-b@example.com')
        data = {'provider':'tiny','account':'public-id','enabled':True}
        status, result, _ = self.call('/api/integrations/configure', data, a)
        self.assertEqual(status, 200)
        self.assertEqual(result['integration']['status'], 'awaiting_credentials')
        self.assertEqual(self.call('/api/integrations/configure', dict(data,token='secret'), a)[0], 400)
        self.assertEqual(self.call('/api/integrations/configure', dict(data,provider='unknown'), a)[0], 400)
        self.assertEqual(self.call('/api/state', cookie=b)[1]['state']['integrations'], {})
        self.assertEqual(self.call('/api/integrations/configure', dict(data,enabled=False), a)[1]['integration']['status'], 'disabled')

    def test_finance(self):
        a = self.register('finance-a@example.com')
        b = self.register('finance-b@example.com')
        data = {'kind':'payable','description':'Frete','amount':19.99,'due':'2027-01-01'}
        status, result, _ = self.call('/api/finance/entries', data, a)
        self.assertEqual(status, 201)
        self.assertEqual(result['entry']['amount_cents'], 1999)
        entry = {'id':result['entry']['id']}
        self.assertEqual(self.call('/api/finance/settle', entry, b)[0], 404)
        self.assertEqual(self.call('/api/finance/settle', entry, a)[1]['entry']['status'], 'settled')
        self.assertEqual(self.call('/api/finance/entries', dict(data,amount=-1), a)[0], 400)

    def test_radar(self):
        a = self.register('radar-a@example.com')
        b = self.register('radar-b@example.com')
        data = {'name':'Item','sku':'RADAR','stock':1,'minimum_stock':2,'v':{'price':50,'cost':60,'margin':20}}
        self.assertEqual(self.call('/api/products', data, a)[0], 201)
        status, result, _ = self.call('/api/radar', cookie=a)
        self.assertEqual(status, 200)
        self.assertEqual(result['mode'], 'rules')
        self.assertIn('negative_profit', result['alerts'][0]['flags'])
        self.assertIn('low_stock', result['alerts'][0]['flags'])
        self.assertEqual(result['alerts'][0]['economics']['minimum'], 75)
        self.assertEqual(self.call('/api/radar', cookie=b)[1]['alerts'], [])

    def test_automation(self):
        a = self.register('auto-a@example.com')
        b = self.register('auto-b@example.com')
        self.assertEqual(self.call('/api/automation/configure', {'enabled':True,'interval_minutes':1}, a)[0], 400)
        self.assertEqual(self.call('/api/automation/configure', {'enabled':True,'interval_minutes':15}, a)[0], 200)
        status, result, _ = self.call('/api/automation/run', {}, a)
        self.assertEqual(status, 200)
        self.assertEqual(result['state']['automation_runs'][-1]['mode'], 'review_only')
        self.assertEqual(self.call('/api/state', cookie=b)[1]['state'].get('automation_runs',[]), [])
