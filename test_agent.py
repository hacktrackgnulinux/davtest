import unittest
import json
from agent import app

class TestAgent(unittest.TestCase):
    """
    Unit tests for the agent's C2 server.
    """

    def setUp(self):
        self.app = app.test_client()
        self.app.testing = True

    def test_run_snare_endpoint(self):
        """Tests the /commands/run_snare endpoint."""
        response = self.app.post('/commands/run_snare')
        self.assertEqual(response.status_code, 200)
        data = json.loads(response.get_data(as_text=True))
        self.assertIn('always_install_elevated', data)

    def test_scan_network_endpoint(self):
        """Tests the /commands/scan_network endpoint."""
        response = self.app.post('/commands/scan_network',
                                 data=json.dumps({'subnet': '127.0.0.1'}),
                                 content_type='application/json')
        self.assertEqual(response.status_code, 200)
        data = json.loads(response.get_data(as_text=True))
        self.assertIn('127.0.0.1', data)

    def test_find_artifacts_endpoint(self):
        """Tests the /commands/find_artifacts endpoint."""
        response = self.app.post('/commands/find_artifacts')
        self.assertEqual(response.status_code, 200)
        data = json.loads(response.get_data(as_text=True))
        self.assertIn('ssh_keys', data)

if __name__ == '__main__':
    unittest.main()
