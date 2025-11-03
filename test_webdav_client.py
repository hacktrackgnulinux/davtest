import unittest
from unittest.mock import patch, MagicMock
import os
import shutil
import requests
from webdav_client import WebDAVClient

class TestWebDAVClient(unittest.TestCase):
    base_url = "http://mockdav.example.com/webdav"
    test_output_dir = "./test_webdav_client_output"

    def setUp(self):
        self.local_file_content = "This is a test file."
        self.local_file_path = "dummy_upload_file.txt"
        with open(self.local_file_path, "w") as f:
            f.write(self.local_file_content)
        os.makedirs(self.test_output_dir, exist_ok=True)

    def tearDown(self):
        if os.path.exists(self.local_file_path):
            os.remove(self.local_file_path)
        if os.path.exists(self.test_output_dir):
            shutil.rmtree(self.test_output_dir)

    @patch('webdav_client.requests.Session')
    def test_upload_file_success(self, MockSession):
        mock_session_instance = MockSession.return_value
        mock_response = MagicMock()
        mock_response.status_code = 201
        mock_session_instance.request.return_value = mock_response
        client = WebDAVClient(self.base_url)
        self.assertTrue(client.upload_file(self.local_file_path, "remote.txt"))

    @patch('webdav_client.requests.Session')
    def test_request_http_error(self, MockSession):
        mock_session_instance = MockSession.return_value
        mock_response = MagicMock()
        mock_response.raise_for_status.side_effect = requests.exceptions.HTTPError(response=MagicMock(status_code=404, reason="Not Found"))
        mock_session_instance.request.return_value = mock_response
        client = WebDAVClient(self.base_url)
        with self.assertLogs('webdav_client', level='ERROR') as cm:
            client.make_request('GET', 'nonexistent.txt')
            self.assertTrue(any("HTTP Error" in log for log in cm.output))

    @patch('webdav_client.requests.Session')
    def test_request_connection_error(self, MockSession):
        mock_session_instance = MockSession.return_value
        mock_session_instance.request.side_effect = requests.exceptions.ConnectionError
        client = WebDAVClient(self.base_url)
        with self.assertLogs('webdav_client', level='ERROR') as cm:
            client.make_request('GET', 'test.txt')
            self.assertTrue(any("Connection Error" in log for log in cm.output))

    @patch('webdav_client.requests.Session')
    def test_request_timeout(self, MockSession):
        mock_session_instance = MockSession.return_value
        mock_session_instance.request.side_effect = requests.exceptions.Timeout
        client = WebDAVClient(self.base_url)
        with self.assertLogs('webdav_client', level='ERROR') as cm:
            client.make_request('GET', 'test.txt')
            self.assertTrue(any("Timeout for GET" in log for log in cm.output))

    def test_upload_file_not_found(self):
        client = WebDAVClient(self.base_url)
        with self.assertLogs('webdav_client', level='ERROR') as cm:
            self.assertFalse(client.upload_file("nonexistent.txt", "remote.txt"))
            self.assertTrue(any("Local file not found" in log for log in cm.output))

if __name__ == '__main__':
    unittest.main()
