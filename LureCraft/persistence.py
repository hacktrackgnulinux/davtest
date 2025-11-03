import platform
import subprocess

def add_to_startup(script_path: str, app_name: str = "EWT_Agent"):
    """
    Adds a script to the Windows startup registry key for persistence.

    :param script_path: The full path to the Python script to be run at startup.
    :param app_name: The name to assign to the registry entry.
    :return: True if the command was executed, False otherwise.
    """
    if platform.system() != "Windows":
        print("[!] Persistence module is only compatible with Windows. Skipping.")
        return False

    # In a real scenario, this would be a full path to the python interpreter
    # and the script. For this example, we'll assume 'python' is in the PATH.
    command = f'python "{script_path}"'

    # The command to add the registry key
    reg_command = f'reg add "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run" /v "{app_name}" /t REG_SZ /d "{command}" /f'

    try:
        print(f"[*] Attempting to add registry key for persistence...")
        print(f"    Command: {reg_command}")
        subprocess.run(reg_command, shell=True, check=True, capture_output=True, text=True)
        print("[+] Successfully added to startup persistence.")
        return True
    except (subprocess.CalledProcessError, FileNotFoundError) as e:
        print(f"[!] Failed to add to startup: {e}")
        if isinstance(e, subprocess.CalledProcessError):
            print(f"[!] Stderr: {e.stderr}")
        return False

if __name__ == '__main__':
    # Example usage:
    # On a Windows machine, this would add the agent.py script to startup.
    # We need to provide a realistic path for the example.
    # Note: This will only work if run on a Windows machine.
    script_full_path = "C:\\path\\to\\your\\agent.py"
    add_to_startup(script_full_path)
