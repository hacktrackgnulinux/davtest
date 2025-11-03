import unittest
from unittest.mock import patch, MagicMock
from wmi_exec import WMIEXEC

class TestWMIExec(unittest.TestCase):

    @patch('wmi_exec.smbconnection.SMBConnection')
    @patch('wmi_exec.DCOMConnection')
    @patch('wmi_exec.wmi')
    def test_run_password_auth(self, mock_wmi, mock_dcom_connection, mock_smb_connection):
        # Arrange
        # DCOM Mocks
        mock_dcom_instance = MagicMock()
        mock_dcom_connection.return_value = mock_dcom_instance
        mock_interface = MagicMock()
        mock_dcom_instance.get_dcom_interface.return_value = mock_interface

        # WMI Mocks
        mock_wbem_login = MagicMock()
        mock_wmi.IWbemLevel1Login.return_value = mock_wbem_login
        mock_wbem_services = MagicMock()
        mock_wbem_login.NTLMLogin.return_value = mock_wbem_services
        mock_win32_process = MagicMock()
        mock_win32_process.Create.return_value = (0, 12345) # Success, PID
        mock_wbem_services.GetObject.return_value = (mock_win32_process, None)

        # SMB Mocks
        mock_smb_instance = MagicMock()
        mock_smb_connection.return_value = mock_smb_instance
        def smb_get_file_callback(share, path, callback):
            callback(b'Success!')
        mock_smb_instance.get_file.side_effect = smb_get_file_callback

        # Act
        executor = WMIEXEC(
            command='whoami',
            username='testuser',
            password='password123',
            domain='TESTDOMAIN',
            hashes=None,
            target='127.0.0.1'
        )
        executor.run()

        # Assert
        # DCOM assertions
        mock_dcom_connection.assert_called_once_with('127.0.0.1', 'testuser', 'password123', 'TESTDOMAIN', '', '', oxidResolver=True)
        mock_dcom_instance.get_dcom_interface.assert_called_once()
        mock_wmi.IWbemLevel1Login.assert_called_once_with(mock_interface)
        mock_wbem_login.NTLMLogin.assert_called_once()
        mock_wbem_services.GetObject.assert_called_once_with('Win32_Process')
        mock_win32_process.Create.assert_called_once()
        self.assertIn('cmd.exe /C whoami >', mock_win32_process.Create.call_args[0][0])
        mock_dcom_instance.disconnect.assert_called_once()

        # SMB assertions
        mock_smb_connection.assert_called_once_with('127.0.0.1', '127.0.0.1', sess_port=445)
        mock_smb_instance.login.assert_called_once_with('testuser', 'password123', 'TESTDOMAIN', '', '')
        mock_smb_instance.get_file.assert_called_once()
        mock_smb_instance.delete_file.assert_called_once()


if __name__ == '__main__':
    unittest.main()
