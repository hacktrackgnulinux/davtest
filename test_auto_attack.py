import unittest
from unittest.mock import patch, MagicMock
from nmap_scanner import NmapScanner
from cve_lookup import CVELookup
from payload_mapper import PayloadMapper

class TestAutoAttack(unittest.TestCase):

    @patch('nmap.PortScanner')
    def test_nmap_scanner(self, mock_port_scanner):
        """Test the NmapScanner class."""
        mock_scanner_instance = mock_port_scanner.return_value
        mock_scanner_instance.analyse_nmap_xml_scan.return_value = {'scan': {}}

        scanner = NmapScanner()
        result = scanner.scan('127.0.0.1')

        self.assertIsNotNone(result)
        mock_scanner_instance.scan.assert_called_with('127.0.0.1', arguments='-sV')

    @patch('requests.get')
    def test_cve_lookup(self, mock_get):
        """Test the CVELookup class."""
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {'vulnerabilities': []}
        mock_get.return_value = mock_response

        lookup = CVELookup()
        result = lookup.search('apache 2.4.52')

        self.assertIsNotNone(result)
        mock_get.assert_called_with("https://services.nvd.nist.gov/rest/json/cves/2.0", params={'keywordSearch': 'apache 2.4.52'})

    def test_payload_mapper(self):
        """Test the PayloadMapper class."""
        mapper = PayloadMapper()

        # Test SVG mapping
        description_svg = "A cross-site scripting (XSS) vulnerability in the SVG parser..."
        self.assertEqual(mapper.map(description_svg), 'svg')

        # Test CSS mapping
        description_css = "A vulnerability in the CSS parser..."
        self.assertEqual(mapper.map(description_css), 'css')

        # Test URL mapping
        description_url = "A remote code execution (RCE) vulnerability in the URL handler..."
        self.assertEqual(mapper.map(description_url), 'url')

        # Test no match
        description_none = "A buffer overflow vulnerability..."
        self.assertIsNone(mapper.map(description_none))

if __name__ == '__main__':
    unittest.main()
