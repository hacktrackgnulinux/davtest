import logging
from impacket.dcerpc.v5.dcomrt import DCOMConnection
from impacket.dcerpc.v5.dcom import wmi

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
        Executes a command on the remote host.

        Args:
            command (str): The command to execute.

        Returns:
            The result of the command execution, or None if it fails.
        """
        dcom = None
        try:
            dcom = DCOMConnection(self.host, self.username, self.password, self.domain, self.lmhash, self.nthash, oxidResolver=True)
            iWbemLevel1Login = dcom.CoCreateInstanceEx(wmi.CLSID_WbemLevel1Login, wmi.IID_IWbemLevel1Login)
            iWbemServices = iWbemLevel1Login.NTLMLogin('//./root/cimv2', None, None)
            iWbemLevel1Login.RemRelease()

            win32Process, _ = iWbemServices.GetObject('Win32_Process')

            result = win32Process.Create(command, None, None)
            dcom.disconnect()
            return result
        except Exception as e:
            logger.error(f"WMI execution failed: {e}")
            if dcom:
                dcom.disconnect()
            return None
