import logging
import random
import string
import tempfile
from impacket.dcerpc.v5.dcomrt import DCOMConnection
from impacket.dcerpc.v5.dcom import wmi
from impacket.smbconnection import SMBConnection, SessionError

logger = logging.getLogger(__name__)

class WmiExec:
    """
    A class to execute commands on a remote Windows machine using WMI.
    """

    def __init__(self, host, username, password=None, domain='', hashes=None):
        """
        Initializes the WmiExec class.

        Args:
            host (str): The target host.
            username (str): The username to authenticate with.
            password (str, optional): The password for the user. Defaults to None.
            domain (str, optional): The domain of the user. Defaults to ''.
            hashes (str, optional): The NTLM hashes (LM:NT) for authentication. Defaults to None.
        """
        self.host = host
        self.username = username
        self.password = password
        self.domain = domain
        self.hashes = hashes
        self.lmhash = ''
        self.nthash = ''
        if self.hashes:
            self.lmhash, self.nthash = self.hashes.split(':')

    def execute(self, command):
        """
        Executes a command on the remote host and retrieves the output.

        Args:
            command (str): The command to execute.

        Returns:
            The output of the command, or None if it fails.
        """
        dcom = None
        smb_conn = None
        output = None

        output_filename = ''.join(random.choice(string.ascii_letters + string.digits) for _ in range(8)) + ".txt"
        output_path = f"C:\\Windows\\Temp\\{output_filename}"

        full_command = f'cmd.exe /C {command} > {output_path} 2>&1'

        try:
            dcom = DCOMConnection(self.host, self.username, self.password, self.domain, self.lmhash, self.nthash, oxidResolver=True)
            iWbemLevel1Login = dcom.CoCreateInstanceEx(wmi.CLSID_WbemLevel1Login, wmi.IID_IWbemLevel1Login)
            iWbemServices = iWbemLevel1Login.NTLMLogin('//./root/cimv2', None, None)
            iWbemLevel1Login.RemRelease()

            win32Process, _ = iWbemServices.GetObject('Win32_Process')
            process_id = win32Process.Create(full_command, None, None)

            # Wait for the process to complete
            process_completed = False
            while not process_completed:
                processes = iWbemServices.ExecQuery(f"SELECT * FROM Win32_Process WHERE ProcessId = {process_id[0]}")
                if len(processes) == 0:
                    process_completed = True

            dcom.disconnect()
            dcom = None

            smb_conn = SMBConnection(self.host, self.host)
            if self.hashes:
                smb_conn.login(self.username, '', self.domain, self.lmhash, self.nthash)
            else:
                smb_conn.login(self.username, self.password, self.domain)

            with tempfile.NamedTemporaryFile(delete=False) as f:
                smb_conn.getFile('C$', f'Windows\\Temp\\{output_filename}', f.write)
                temp_filename = f.name

            with open(temp_filename, 'r', encoding='utf-8', errors='ignore') as f:
                output = f.read()

        except SessionError as e:
            logger.error(f"SMB session error: {e}")
            output = f"SMB Error: {e}"
        except Exception as e:
            logger.error(f"WMI execution failed: {e}")
        finally:
            if dcom:
                dcom.disconnect()
            if smb_conn:
                try:
                    smb_conn.deleteFile('C$', f'Windows\\Temp\\{output_filename}')
                except Exception as e:
                    logger.error(f"Failed to delete output file: {e}")
                smb_conn.logoff()

        return output
