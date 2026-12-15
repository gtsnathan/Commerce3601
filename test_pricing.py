import unittest
from server import economics

class PricingTests(unittest.TestCase):
    def test_reference(self):
        result = economics(dict(cost=35, freight=10, importTax=15, fee=17, tax=6, ads=5, reserve=2, price=129.90, margin=20))
        self.assertEqual(result, dict(profit=30.93, margin=23.81, minimum=120.0))

    def test_round_up(self):
        self.assertEqual(economics(dict(cost=10, margin=30))['minimum'], 14.29)

    def test_impossible_margin(self):
        self.assertIsNone(economics(dict(cost=10, fee=80, margin=20))['minimum'])

    def test_invalid(self):
        for value in ('NaN', 'Infinity', -1, 'abc'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                economics(dict(cost=value))

    def test_zero_price(self):
        self.assertEqual(economics(dict(cost=10))['profit'], -10)

if __name__ == '__main__':
    unittest.main()
