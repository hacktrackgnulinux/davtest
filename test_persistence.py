import unittest
from unittest.mock import patch
from LureCraft.persistence import add_to_startup

class TestPersistence(unittest.TestCase):
    """
    Unit tests for the persistence module.
    """

    @patch('platform.system', return_value='Windows')
    @patch('subprocess.run')
    def test_add_to_startup_windows(self, mock_run, mock_system):
        """
        Tests the add_to_startup function on a mocked Windows system.
        """
        add_to_startup('C:\\agent.py')
        mock_run.assert_called_once()
        self.assertIn('reg add', mock_run.call_args[0][0])

    @patch('platform.system', return_value='Linux')
    @patch('subprocess.run')
    def test_add_to_startup_linux(self, mock_run, mock_system):
        """
        Tests that add_to_startup does nothing on a non-Windows system.
        """
        add_to_startup('/path/to/agent.py')
        mock_run.assert_not_called()

if __name__ == '__main__':
    unittest.main()
