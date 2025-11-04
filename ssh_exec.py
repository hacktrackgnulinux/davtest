import paramiko
import logging

logger = logging.getLogger(__name__)

class SshExec:
    """
    A class to execute commands and upload files on a remote Linux machine using SSH.
    """

    def __init__(self, host, username, password=None, key_filename=None):
        """
        Initializes the SshExec class.

        Args:
            host (str): The target host.
            username (str): The username to authenticate with.
            password (str, optional): The password for the user. Defaults to None.
            key_filename (str, optional): The path to a private key for authentication. Defaults to None.
        """
        self.host = host
        self.username = username
        self.password = password
        self.key_filename = key_filename
        self.client = None

    def __enter__(self):
        self.connect()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.close()

    def connect(self):
        """Establishes the SSH connection."""
        if self.client is not None:
            return

        try:
            self.client = paramiko.SSHClient()
            self.client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            self.client.connect(
                self.host,
                username=self.username,
                password=self.password,
                key_filename=self.key_filename,
                timeout=10
            )
            logger.info(f"Successfully connected to {self.host}")
        except Exception as e:
            logger.error(f"Failed to connect to {self.host}: {e}")
            self.client = None
            raise

    def execute(self, command):
        """
        Executes a command on the remote host.

        Args:
            command (str): The command to execute.

        Returns:
            A tuple containing (stdout, stderr) as strings.
            Returns (None, None) if the connection failed.
        """
        if self.client is None:
            logger.error("Cannot execute command, not connected.")
            return None, None

        try:
            stdin, stdout, stderr = self.client.exec_command(command)
            stdout_str = stdout.read().decode('utf-8', errors='ignore')
            stderr_str = stderr.read().decode('utf-8', errors='ignore')
            return stdout_str, stderr_str
        except Exception as e:
            logger.error(f"Failed to execute command '{command}': {e}")
            return None, str(e)

    def upload_file(self, local_path, remote_path):
        """
        Uploads a local file to a remote path.

        Args:
            local_path (str): The path to the local file.
            remote_path (str): The destination path on the remote server.

        Returns:
            bool: True if the upload was successful, False otherwise.
        """
        if self.client is None:
            logger.error("Cannot upload file, not connected.")
            return False

        try:
            sftp = self.client.open_sftp()
            sftp.put(local_path, remote_path)
            sftp.close()
            logger.info(f"Successfully uploaded '{local_path}' to '{self.host}:{remote_path}'")
            return True
        except Exception as e:
            logger.error(f"Failed to upload file '{local_path}': {e}")
            return False

    def close(self):
        """Closes the SSH connection."""
        if self.client:
            self.client.close()
            self.client = None
            logger.info(f"Connection to {self.host} closed.")
