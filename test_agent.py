import unittest
import json
from unittest.mock import patch
from agent import app, C2_TOKEN
from agent import app

class TestAgent(unittest.TestCase):
    """
    Unit tests for the agent's C2 server.
    """

    def setUp(self):
        self.app = app.test_client()
        self.app.testing = True
        self.headers = {
            'Authorization': f'Bearer {C2_TOKEN}'
        }

    def test_run_snare_endpoint_no_token(self):
        """Tests that the endpoint requires a token."""
        response = self.app.post('/commands/run_snare')
        self.assertEqual(response.status_code, 401)

    def test_run_snare_endpoint_with_token(self):
        """Tests the /commands/run_snare endpoint with a valid token."""
        response = self.app.post('/commands/run_snare', headers=self.headers)

    def test_run_snare_endpoint(self):
        """Tests the /commands/run_snare endpoint."""
        response = self.app.post('/commands/run_snare')
        self.assertEqual(response.status_code, 200)
        data = json.loads(response.get_data(as_text=True))
        self.assertIn('always_install_elevated', data)

    def test_scan_network_endpoint_with_token(self):
        """Tests the /commands/scan_network endpoint with a valid token."""
        response = self.app.post('/commands/scan_network',
                                 headers=self.headers,
    def test_scan_network_endpoint(self):
        """Tests the /commands/scan_network endpoint."""
        response = self.app.post('/commands/scan_network',
                                 data=json.dumps({'subnet': '127.0.0.1'}),
                                 content_type='application/json')
        self.assertEqual(response.status_code, 200)
        data = json.loads(response.get_data(as_text=True))
        self.assertIn('127.0.0.1', data)

    def test_find_artifacts_endpoint_with_token(self):
        """Tests the /commands/find_artifacts endpoint with a valid token."""
        response = self.app.post('/commands/find_artifacts', headers=self.headers)
    def test_find_artifacts_endpoint(self):
        """Tests the /commands/find_artifacts endpoint."""
        response = self.app.post('/commands/find_artifacts')
        self.assertEqual(response.status_code, 200)
        data = json.loads(response.get_data(as_text=True))
        self.assertIn('ssh_keys', data)

    @patch('agent.os._exit')
    def test_shutdown_endpoint(self, mock_exit):
        """Tests the /c2/shutdown endpoint."""
        response = self.app.post('/c2/shutdown', headers=self.headers)
        self.assertEqual(response.status_code, 200)
        data = json.loads(response.get_data(as_text=True))
        self.assertIn('shutdown initiated', data['message'])
    @patch('agent.subprocess.Popen')
    @patch('agent.os.execl')
    def test_migrate_c2_endpoint(self, mock_execl, mock_popen):
        """Tests the /c2/migrate endpoint."""
        response = self.app.post('/c2/migrate',
                                 headers=self.headers,
                                 data=json.dumps({'host': '127.0.0.1', 'port': 9999}),
                                 content_type='application/json')
        self.assertEqual(response.status_code, 200)
        data = json.loads(response.get_data(as_text=True))
        self.assertIn('migration initiated', data['message'])

if __name__ == '__main__':
    unittest.main()
