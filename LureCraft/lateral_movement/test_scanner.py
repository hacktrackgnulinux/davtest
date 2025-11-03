import unittest
from unittest.mock import patch, MagicMock
from scanner import NetworkScanner

class TestNetworkScanner(unittest.TestCase):
    """
    Unit tests for the NetworkScanner module.
    """

    @patch('scanner.nmap.PortScanner')
    def test_scan_subnet(self, mock_port_scanner):
        """
        Tests the scan_subnet method with a mocked nmap scanner.
        """
        # Configure the mock
        mock_instance = mock_port_scanner.return_value
        mock_instance.all_hosts.return_value = ['192.168.1.1']
        mock_instance.__getitem__.return_value.state.return_value = 'up'
        mock_instance.__getitem__.return_value.all_protocols.return_value = ['tcp']
        mock_instance.__getitem__.return_value.__getitem__.return_value.keys.return_value = [22, 80]

        # Run the scan
        scanner = NetworkScanner()
        results = scanner.scan_subnet('192.168.1.0/24')

        # Assert the results
        self.assertIn('192.168.1.1', results)
        self.assertEqual(results['192.168.1.1']['state'], 'up')
        self.assertEqual(results['192.168.1.1']['open_ports'], [22, 80])
        mock_instance.scan.assert_called_with(hosts='192.168.1.0/24', arguments='-sT -T4 -p-')

if __name__ == '__main__':
    unittest.main()
