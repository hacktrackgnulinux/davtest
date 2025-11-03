import unittest
from unittest.mock import patch, MagicMock
import os
import shutil
import logging
from webdav_server import DAVServer

class TestDAVServer(unittest.TestCase):
    test_root_dir = "./test_webdav_server_root"

    def setUp(self):
        if os.path.exists(self.test_root_dir):
            shutil.rmtree(self.test_root_dir)

    def tearDown(self):
        if os.path.exists(self.test_root_dir):
            shutil.rmtree(self.test_root_dir)

    @patch('webdav_server.wsgi.Server')
    def test_server_initialization_and_start(self, MockCherootServer):
        """Test that the DAVServer initializes and calls the start method."""
        mock_server_instance = MockCherootServer.return_value

        server = DAVServer(root_path=self.test_root_dir, host="127.0.0.1", port=8080)
        server.start()

        self.assertTrue(os.path.isdir(self.test_root_dir))
        MockCherootServer.assert_called_once()
        mock_server_instance.start.assert_called_once()

    @patch('webdav_server.wsgi.Server')
    def test_server_stop(self, MockCherootServer):
        """Test that the DAVServer correctly calls the stop method."""
        mock_server_instance = MockCherootServer.return_value

        server = DAVServer(root_path=self.test_root_dir, host="127.0.0.1", port=8080)
        server.server = mock_server_instance
        server.server.thread = MagicMock()

        server.stop()

        mock_server_instance.stop.assert_called_once()
        self.assertIsNone(server.server)

    @patch('webdav_server.wsgi.Server')
    def test_tls_initialization(self, MockCherootServer):
        """Test that TLS is configured correctly when requested."""
        mock_server_instance = MockCherootServer.return_value

        with open("cert.pem", "w") as f: f.write("dummy cert")
        with open("key.pem", "w") as f: f.write("dummy key")

        server = DAVServer(root_path=self.test_root_dir, host="127.0.0.1", port=8443, use_tls=True)
        server.start()

        self.assertIsNotNone(mock_server_instance.ssl_adapter)

        os.remove("cert.pem")
        os.remove("key.pem")

    @patch('builtins.print')
    @patch('webdav_server.wsgi.Server')
    def test_tls_init_file_not_found(self, MockCherootServer, mock_print):
        """Test TLS initialization failure when certs are missing."""
        mock_server_instance = MockCherootServer.return_value

        if os.path.exists("cert.pem"): os.remove("cert.pem")
        if os.path.exists("key.pem"): os.remove("key.pem")

        server = DAVServer(root_path=self.test_root_dir, host="127.0.0.1", port=8443, use_tls=True)
        server.start()

        self.assertTrue(any("Could not find TLS certificate" in call.args[0] for call in mock_print.call_args_list))
        self.assertIsNone(server.server.ssl_adapter)

if __name__ == '__main__':
    unittest.main()
