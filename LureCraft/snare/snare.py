import json
import os
import platform
import subprocess
import re

class Snare:
    """
    A post-exploitation module for Windows local privilege escalation.
    """
    def __init__(self, dev_mode=False):
        self.results = {
            "weak_service_permissions": [],
            "unquoted_service_paths": [],
            "always_install_elevated": False,
            "insecure_service_executable_permissions": [],
            "stored_credentials": [],
            "writable_startup_applications": [],
        }
        # DEV_MODE allows testing on non-Windows systems with mock data
        self.dev_mode = dev_mode
        if platform.system() != "Windows" and self.dev_mode:
            print("[*] DEV_MODE enabled. Using mock data for checks.")

    def _run_command(self, command):
        """Helper to run a command and return its output."""
        try:
            # Using PowerShell to get more structured data where possible
            result = subprocess.run(command, capture_output=True, text=True, shell=True, check=True)
            return result.stdout
        except (subprocess.CalledProcessError, FileNotFoundError) as e:
            print(f"[!] Error running command '{command}': {e}")
            return ""

    def run_checks(self):
        """
        Runs all implemented privilege escalation checks.
        """
        if platform.system() != "Windows":
            if self.dev_mode:
                self._populate_mock_data()
            else:
                print("[!] Snare is designed to run on Windows. Skipping checks.")
            return

        self.check_weak_service_permissions()
        self.check_unquoted_service_paths()
        self.check_always_install_elevated()
        self.check_insecure_service_executable_permissions()
        self.check_for_stored_credentials()
        self.check_writable_startup_applications()

    def _populate_mock_data(self):
        """Populates results with mock data for testing in non-Windows envs."""
        self.results["unquoted_service_paths"].append({
            "service_name": "Vulnerable Service",
            "path": "C:\\Program Files\\A Badly Coded App\\vuln.exe",
            "exploit_command": "sc config \"Vulnerable Service\" binPath= \"C:\\your\\payload.exe\""
        })
        self.results["always_install_elevated"] = True
        self.results["weak_service_permissions"].append({
            "service_name": "Another Vulnerable Service",
            "permissions": "BUILTIN\\Users have dangerous permissions: CC",
            "exploit_command": "sc config \"Another Vulnerable Service\" binPath= \"C:\\your\\payload.exe\""
        })
        self.results["insecure_service_executable_permissions"].append({
            "service_name": "WritableSvc",
            "path": "C:\\ProgramData\\Unsafe Service\\svc.exe",
            "permissions": "BUILTIN\\Users:(F)",
            "exploit_command": "echo 'malicious code' > 'C:\\ProgramData\\Unsafe Service\\svc.exe'"
        })
        self.results["stored_credentials"].append({
            "file_path": "C:\\unattend.xml",
            "credential_type": "Password",
            "value": "SuperSecretPassword123"
        })
        self.results["writable_startup_applications"].append({
            "application_name": "WeakAppLauncher",
            "path": "C:\\ProgramData\\WeakApp\\launcher.exe",
            "permissions": "BUILTIN\\Users:(F)",
            "exploit_command": "echo 'malicious code' > 'C:\\ProgramData\\WeakApp\\launcher.exe'"
        })

    def check_weak_service_permissions(self):
        """
        Checks for services where 'BUILTIN\\Users' has modification rights by parsing SDDL strings.
        This is a heuristic and may not be 100% accurate.
        """
        query_cmd = "sc query type= service state= all"
        output = self._run_command(query_cmd)
        if not output:
            return

        service_names = re.findall(r"SERVICE_NAME: (.*)", output)

        for service_name in service_names:
            service_name = service_name.strip()
            # We need to quote service names that contain spaces
            safe_service_name = f'"{service_name}"'
            sdshow_cmd = f"sc sdshow {safe_service_name}"
            sddl_output = self._run_command(sdshow_cmd)

            if not sddl_output:
                continue

            # Look for an ACE granting BUILTIN\\Users (BU) dangerous permissions
            # CC: SERVICE_CHANGE_CONFIG
            # WD: WRITE_DAC (change permissions)
            # WO: WRITE_OWNER (take ownership)
            # GA: GENERIC_ALL
            # We are looking for an Access-Allowed ACE for the Users group.
            # The pattern is (A;;...;;;BU)
            ace_matches = re.findall(r'\(A;;([A-Z]+);;;BU\)', sddl_output)
            for permissions in ace_matches:
                # Check for any of the dangerous permissions
                if any(p in permissions for p in ["CC", "WD", "WO", "GA"]):
                    self.results["weak_service_permissions"].append({
                        "service_name": service_name,
                        "permissions": f"BUILTIN\\Users have dangerous permissions: {permissions}",
                        "exploit_command": f"sc config \"{service_name}\" binPath= \"C:\\your\\payload.exe\""
                    })
                    break # Move to the next service

    def check_unquoted_service_paths(self):
        """
        Finds services with unquoted executable paths that contain spaces.
        """
        command = "wmic service get name,pathname where \"pathname like '% %' and pathname not like '\"%'\""
        output = self._run_command(command)

        if not output:
            return

        lines = output.strip().split('\n')
        if len(lines) <= 1:
            return

        for line in lines[1:]: # Skip header
            line = line.strip()
            if not line:
                continue

            # WMI output is fixed-width, but can be tricky. Let's find the first space after the name.
            parts = line.split(None, 1)
            if len(parts) == 2:
                service_name, path = parts
                self.results["unquoted_service_paths"].append({
                    "service_name": service_name,
                    "path": path,
                    "exploit_command": f"sc config \"{service_name}\" binPath= \"C:\\your\\payload.exe\"" # Example command
                })


    def check_always_install_elevated(self):
        """
        Checks if the AlwaysInstallElevated registry keys are set.
        """
        key_user = "HKCU\\Software\\Policies\\Microsoft\\Windows\\Installer"
        key_machine = "HKLM\\Software\\Policies\\Microsoft\\Windows\\Installer"

        try:
            # Check user policy
            user_cmd = f"reg query \"{key_user}\" /v AlwaysInstallElevated"
            user_output = self._run_command(user_cmd)
            user_key_set = "0x1" in user_output

            # Check machine policy
            machine_cmd = f"reg query \"{key_machine}\" /v AlwaysInstallElevated"
            machine_output = self._run_command(machine_cmd)
            machine_key_set = "0x1" in machine_output

            if user_key_set and machine_key_set:
                self.results["always_install_elevated"] = True
        except Exception as e:
            # This can fail if the keys don't exist, which is the secure default.
            pass

    def check_insecure_service_executable_permissions(self):
        """
        Checks for service executables with insecure file permissions.
        """
        command = "wmic service get name,pathname"
        output = self._run_command(command)

        if not output:
            return

        lines = output.strip().split('\n')
        if len(lines) <= 1:
            return

        for line in lines[1:]:
            line = line.strip()
            if not line:
                continue

            parts = line.split(None, 1)
            if len(parts) != 2:
                continue

            service_name, raw_path = parts

            # Extract the executable path, handling quotes and arguments
            path_match = re.match(r'\"(.*?(\.exe|\.bat|\.com))\"|(\S+(\.exe|\.bat|\.com))', raw_path)
            if not path_match:
                continue

            # The match will be in either group 1 (quoted) or group 3 (unquoted)
            executable_path = path_match.group(1) or path_match.group(3)

            # Check permissions of the executable
            icacls_cmd = f"icacls \"{executable_path}\""
            icacls_output = self._run_command(icacls_cmd)
            if not icacls_output:
                continue

            # Look for permissions for BUILTIN\Users that allow writing/modification
            # (F) = Full Control, (M) = Modify, (W) = Write
            # This regex is a simplification but covers common cases.
            m = re.search(r'BUILTIN\\Users:.*\(([FMW])\)', icacls_output)
            if m:
                permissions = m.group(0).strip()
                self.results["insecure_service_executable_permissions"].append({
                    "service_name": service_name,
                    "path": executable_path,
                    "permissions": permissions,
                    "exploit_command": f"echo 'malicious code' > \"{executable_path}\""
                })

    def check_for_stored_credentials(self):
        """
        Searches for plaintext credentials in common configuration files.
        """
        # A list of common files and regex patterns to find credentials
        files_to_check = {
            "C:\\unattend.xml": r"<Password>(.*?)</Password>",
            "C:\\Windows\\Panther\\Unattend\\unattend.xml": r"<Password>(.*?)</Password>",
            "C:\\Windows\\System32\\Sysprep\\sysprep.xml": r"<Password>(.*?)</Password>",
            "C:\\inetpub\\wwwroot\\web.config": r"password=\"(.*?)\""
        }

        for file_path, pattern in files_to_check.items():
            command = f"type \"{file_path}\""
            file_content = self._run_command(command)

            if file_content:
                matches = re.findall(pattern, file_content)
                for match in matches:
                    self.results["stored_credentials"].append({
                        "file_path": file_path,
                        "credential_type": "Password",
                        "value": match
                    })

    def check_writable_startup_applications(self):
        """
        Checks for writable startup applications in HKLM's Run key.
        """
        reg_key = "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"
        command = f"reg query \"{reg_key}\""
        output = self._run_command(command)

        if not output:
            return

        # Regex to parse the output of 'reg query'
        # Example line: "    WeakAppLauncher    REG_SZ    C:\ProgramData\WeakApp\launcher.exe"
        matches = re.findall(r"\s+(.*?)\s+REG_SZ\s+(.*)", output)

        for app_name, raw_path in matches:
            # Extract the executable path, handling quotes and arguments
            path_match = re.match(r'\"(.*?(\.exe|\.bat|\.com))\"|(\S+(\.exe|\.bat|\.com))', raw_path)
            if not path_match:
                continue

            executable_path = path_match.group(1) or path_match.group(3)

            icacls_cmd = f"icacls \"{executable_path}\""
            icacls_output = self._run_command(icacls_cmd)

            if icacls_output:
                m = re.search(r'BUILTIN\\Users:.*\(([FMW])\)', icacls_output)
                if m:
                    permissions = m.group(0).strip()
                    self.results["writable_startup_applications"].append({
                        "application_name": app_name.strip(),
                        "path": executable_path,
                        "permissions": permissions,
                        "exploit_command": f"echo 'malicious code' > \"{executable_path}\""
                    })

    def to_json(self):
        """
        Returns the results as a JSON string.
        """
        return json.dumps(self.results, indent=4)

if __name__ == '__main__':
    # In a real scenario, you wouldn't enable dev_mode on the target.
    # This is for demonstration and testing in a mixed-dev environment.
    is_dev = platform.system() != "Windows"
    snare = Snare(dev_mode=is_dev)
    snare.run_checks()
    print(snare.to_json())
