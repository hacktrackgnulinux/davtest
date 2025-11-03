import nmap
import logging

logger = logging.getLogger(__name__)

class NmapScanner:
    """A wrapper for the python-nmap library."""

    def __init__(self):
        try:
            self.nm = nmap.PortScanner()
        except nmap.PortScannerError:
            logger.error("Nmap not found. Please make sure it is installed and in your PATH.")
            self.nm = None

    def scan(self, hosts, arguments='-sV'):
        """
        Scan a target and return the results.

        Args:
            hosts (str): The target to scan.
            arguments (str): The arguments to pass to Nmap.

        Returns:
            dict: The Nmap scan results.
        """
        if not self.nm:
            return None

        logger.info(f"Starting Nmap scan on {hosts} with arguments: {arguments}")
        try:
            self.nm.scan(hosts, arguments=arguments)
            return self.nm.analyse_nmap_xml_scan()
        except nmap.PortScannerError as e:
            logger.error(f"Nmap scan failed: {e}")
            return None
