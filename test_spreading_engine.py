import unittest
from unittest.mock import patch, MagicMock
from spreading_engine import SpreadingEngine

class TestSpreadingEngine(unittest.TestCase):

    @patch('spreading_engine.NmapScanner')
    @patch('spreading_engine.WmiExec')
    def test_spread_chain_reaction_and_topology(self, mock_wmi_exec, mock_nmap_scanner):
        # Arrange
        mock_scanner_instance = MagicMock()
        mock_nmap_scanner.return_value = mock_scanner_instance
        mock_scanner_instance.scan.side_effect = [
            # First scan from the initial target '192.168.1.1'
            {'scan': {'192.168.1.2': {'tcp': {445: {'state': 'open'}}}}},
            # Second scan from the newly compromised host '192.168.1.2'
            {'scan': {'192.168.1.3': {'tcp': {445: {'state': 'open'}}}}},
            # Third scan from the next compromised host '192.168.1.3', finds nothing new
            {'scan': {}}
        ]

        mock_wmi_instance = MagicMock()
        mock_wmi_exec.return_value = mock_wmi_instance
        mock_wmi_instance.execute.return_value = "SUCCESS"

        initial_targets = ['192.168.1.1']
        credentials = [{'username': 'admin', 'password': 'password'}]
        engine = SpreadingEngine(initial_targets, credentials)

        # Act
        engine.spread()

        # Assert
        self.assertEqual(len(engine.compromised_hosts), 2)
        self.assertIn('192.168.1.2', engine.compromised_hosts)
        self.assertIn('192.168.1.3', engine.compromised_hosts)
        self.assertEqual(len(engine.targets_to_scan_from), 0)

        # Test the network map
        self.assertIn('192.168.1.1', engine.network_map)
        self.assertIn('192.168.1.2', engine.network_map['192.168.1.1'])
        self.assertIn('192.168.1.2', engine.network_map)
        self.assertIn('192.168.1.3', engine.network_map['192.168.1.2'])


if __name__ == '__main__':
    unittest.main()
