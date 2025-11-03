import nmap
import json

class NetworkScanner:
    """
    A module for scanning the local network to identify potential lateral movement targets.
    """

    def __init__(self):
        try:
            self.nm = nmap.PortScanner()
        except nmap.PortScannerError:
            print("[!] Nmap not found. Please ensure nmap is installed and in your PATH.")
            self.nm = None

    def scan_subnet(self, subnet):
        """
        Scans a given subnet for live hosts and open ports.

        :param subnet: The subnet to scan, e.g., "192.168.1.0/24".
        :return: A dictionary of hosts and their open ports.
        """
        if not self.nm:
            return {"error": "Nmap is not available."}

        print(f"[*] Scanning subnet: {subnet}")
        # -sT: TCP connect scan (does not require root)
        # -T4: Aggressive timing template for faster scans
        # -p-: Scan all 65535 ports
        self.nm.scan(hosts=subnet, arguments='-sT -T4 -p-')

        results = {}
        for host in self.nm.all_hosts():
            results[host] = {
                "state": self.nm[host].state(),
                "open_ports": []
            }
            for proto in self.nm[host].all_protocols():
                lport = self.nm[host][proto].keys()
                for port in lport:
                    results[host]["open_ports"].append(port)
        return results

if __name__ == '__main__':
    scanner = NetworkScanner()
    # Example usage:
    # Replace with the actual subnet you want to scan
    scan_results = scanner.scan_subnet('127.0.0.1')
    print(json.dumps(scan_results, indent=4))
