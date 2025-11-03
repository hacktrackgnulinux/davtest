import unittest
from unittest.mock import patch, MagicMock
from wmi_exec import WmiExec

class TestWmiExec(unittest.TestCase):

    @patch('wmi_exec.SMBConnection')
    @patch('wmi_exec.DCOMConnection')
    def test_execute_success(self, mock_dcom_connection, mock_smb_connection):
        # Arrange
        mock_dcom_instance = MagicMock()
        mock_dcom_connection.return_value = mock_dcom_instance

        mock_smb_instance = MagicMock()
        mock_smb_connection.return_value = mock_smb_instance

        mock_iwbem_level1_login = MagicMock()
        mock_dcom_instance.CoCreateInstanceEx.return_value = mock_iwbem_level1_login

        mock_iwbem_services = MagicMock()
        mock_iwbem_level1_login.NTLMLogin.return_value = mock_iwbem_services

        mock_win32_process = MagicMock()
        mock_iwbem_services.GetObject.return_value = (mock_win32_process, None)
        mock_win32_process.Create.return_value = (0,) # Process ID

        # Simulate the process finishing
        mock_iwbem_services.ExecQuery.side_effect = [[(MagicMock(),)], []]

        # Simulate the output callback
        def get_file_callback(share, filename, callback):
            callback(b'test output')
        mock_smb_instance.getFile.side_effect = get_file_callback

        wmi_executor = WmiExec('localhost', 'user', 'password')

        # Act
        result = wmi_executor.execute('whoami')

        # Assert
        mock_dcom_connection.assert_called_once()
        mock_win32_process.Create.assert_called_once()
        mock_smb_connection.assert_called_once_with('localhost', 'localhost')
        mock_smb_instance.login.assert_called_once_with('user', 'password', '')
        mock_smb_instance.getFile.assert_called_once()
        mock_smb_instance.deleteFile.assert_called_once()
        mock_smb_instance.logoff.assert_called_once()
        mock_dcom_instance.disconnect.assert_called_once()
        self.assertEqual(result, "test output")

if __name__ == '__main__':
    unittest.main()
