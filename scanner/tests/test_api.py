from django.test import TestCase, Client

class APITest(TestCase):
    def setUp(self):
        self.c = Client()

    def test_plugins_endpoint_ok(self):
        resp = self.c.get('/api/plugins/')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertIn('sqli', data)
        self.assertIn('xss', data)
        self.assertIn('dirscan', data)
        self.assertIn('portscan', data)
        self.assertIn('fingerprint', data)

    def test_create_scan_without_target(self):
        resp = self.c.post('/api/scan/', data='{}', content_type='application/json')
        self.assertEqual(resp.status_code, 400)

    def test_create_scan_with_target(self):
        resp = self.c.post(
            '/api/scan/',
            data='{"target":"http://example.com"}',
            content_type='application/json',
        )
        self.assertEqual(resp.status_code, 200)
        self.assertIn('task_id', resp.json())
