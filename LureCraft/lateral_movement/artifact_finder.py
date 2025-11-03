import os
import re
import json

class ArtifactFinder:
    """
    A module for finding artifacts on the local filesystem that could facilitate lateral movement.
    """

    def __init__(self):
        self.results = {
            "ssh_keys": [],
            "rdp_files": [],
            "powershell_history": [],
        }

    def find_all(self):
        """
        Runs all artifact finding methods.
        """
        self.find_ssh_keys()
        self.find_rdp_files()
        self.find_powershell_history()

    def find_ssh_keys(self):
        """
        Searches for SSH private keys in common locations.
        """
        # Common locations for SSH keys
        home_dir = os.path.expanduser("~")
        ssh_dir = os.path.join(home_dir, ".ssh")

        if os.path.isdir(ssh_dir):
            for item in os.listdir(ssh_dir):
                if "id_rsa" in item and not item.endswith(".pub"):
                    self.results["ssh_keys"].append(os.path.join(ssh_dir, item))

    def find_rdp_files(self):
        """
        Searches for saved RDP connection files.
        """
        # RDP files are typically stored in the user's Documents folder
        documents_dir = os.path.join(os.path.expanduser("~"), "Documents")
        if os.path.isdir(documents_dir):
            for item in os.listdir(documents_dir):
                if item.endswith(".rdp"):
                    self.results["rdp_files"].append(os.path.join(documents_dir, item))

    def find_powershell_history(self):
        """
        Searches for sensitive information in PowerShell history files.
        """
        # PowerShell history file location
        history_path = os.path.join(os.path.expanduser("~"), "AppData\\Roaming\\Microsoft\\Windows\\PowerShell\\PSReadLine\\ConsoleHost_history.txt")
        if os.path.isfile(history_path):
            with open(history_path, "r", errors="ignore") as f:
                content = f.read()
                # Look for keywords that might indicate sensitive commands
                sensitive_keywords = ["-password", "ConvertTo-SecureString", "net use"]
                for line in content.splitlines():
                    for keyword in sensitive_keywords:
                        if re.search(keyword, line, re.IGNORECASE):
                            self.results["powershell_history"].append(line)
                            break # Move to the next line after finding a keyword

    def to_json(self):
        """
        Returns the results as a JSON string.
        """
        return json.dumps(self.results, indent=4)

if __name__ == '__main__':
    finder = ArtifactFinder()
    finder.find_all()
    print(finder.to_json())
