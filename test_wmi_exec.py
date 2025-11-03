import unittest
from unittest.mock import patch, MagicMock, mock_open
from wmi_exec import WmiExec

class TestWmiExec(unittest.TestCase):

    @patch('wmi_exec.SMBConnection')
    @patch('wmi_exec.DCOMConnection')
    @patch('builtins.open', new_callable=mock_open, read_data='test output')
    def test_execute_success(self, mock_file, mock_dcom_connection, mock_smb_connection):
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
        self.assertEqual(result, "test output")

    @patch('wmi_exec.DCOMConnection')
    def test_execute_wmi_failure(self, mock_dcom_connection):
        # Arrange
        mock_dcom_connection.side_effect = Exception("Connection failed")

        wmi_executor = WmiExec('localhost', 'user', 'password')

        # Act
        result = wmi_executor.execute('whoami')

        # Assert
        self.assertIsNone(result)

    @patch('wmi_exec.SMBConnection')
    @patch('wmi_exec.DCOMConnection')
    def test_execute_smb_failure(self, mock_dcom_connection, mock_smb_connection):
        # Arrange
        mock_dcom_instance = MagicMock()
        mock_dcom_connection.return_value = mock_dcom_instance

        mock_smb_connection.side_effect = Exception("SMB connection failed")

        wmi_executor = WmiExec('localhost', 'user', 'password')

        # Act
        result = wmi_executor.execute('whoami')

        # Assert
        self.assertIsNone(result)

if __name__ == '__main__':
    unittest.main()
