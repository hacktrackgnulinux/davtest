import unittest
from unittest.mock import patch, MagicMock
from wmi_exec import WmiExec

class TestWmiExec(unittest.TestCase):

    @patch('wmi_exec.DCOMConnection')
    def test_execute_success(self, mock_dcom_connection):
        # Arrange
        mock_dcom_instance = MagicMock()
        mock_dcom_connection.return_value = mock_dcom_instance

        mock_iwbem_level1_login = MagicMock()
        mock_dcom_instance.CoCreateInstanceEx.return_value = mock_iwbem_level1_login

        mock_iwbem_services = MagicMock()
        mock_iwbem_level1_login.NTLMLogin.return_value = mock_iwbem_services

        mock_win32_process = MagicMock()
        mock_iwbem_services.GetObject.return_value = (mock_win32_process, None)

        mock_win32_process.Create.return_value = "Success"

        wmi_executor = WmiExec('localhost', 'user', 'password')

        # Act
        result = wmi_executor.execute('whoami')

        # Assert
        mock_dcom_connection.assert_called_once_with('localhost', 'user', 'password', '', '', '', oxidResolver=True)
        mock_dcom_instance.CoCreateInstanceEx.assert_called_once()
        mock_iwbem_level1_login.NTLMLogin.assert_called_once_with('//./root/cimv2', None, None)
        mock_iwbem_services.GetObject.assert_called_once_with('Win32_Process')
        mock_win32_process.Create.assert_called_once_with('whoami', None, None)
        mock_dcom_instance.disconnect.assert_called_once()
        self.assertEqual(result, "Success")

    @patch('wmi_exec.DCOMConnection')
    def test_execute_failure(self, mock_dcom_connection):
        # Arrange
        mock_dcom_connection.side_effect = Exception("Connection failed")

        wmi_executor = WmiExec('localhost', 'user', 'password')

        # Act
        result = wmi_executor.execute('whoami')

        # Assert
        self.assertIsNone(result)

if __name__ == '__main__':
    unittest.main()
