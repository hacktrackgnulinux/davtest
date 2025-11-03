import unittest
from unittest.mock import patch, mock_open
import os
from artifact_finder import ArtifactFinder

class TestArtifactFinder(unittest.TestCase):
    """
    Unit tests for the ArtifactFinder module.
    """

    @patch('os.path.expanduser')
    @patch('os.path.isdir')
    @patch('os.listdir')
    def test_find_ssh_keys(self, mock_listdir, mock_isdir, mock_expanduser):
        """
        Tests the find_ssh_keys method with a mocked filesystem.
        """
        mock_expanduser.return_value = '/home/user'
        mock_isdir.return_value = True
        mock_listdir.return_value = ['id_rsa', 'id_rsa.pub', 'known_hosts']

        finder = ArtifactFinder()
        finder.find_ssh_keys()

        self.assertEqual(len(finder.results['ssh_keys']), 1)
        self.assertEqual(finder.results['ssh_keys'][0], '/home/user/.ssh/id_rsa')

    @patch('os.path.expanduser')
    @patch('os.path.isdir')
    @patch('os.listdir')
    def test_find_rdp_files(self, mock_listdir, mock_isdir, mock_expanduser):
        """
        Tests the find_rdp_files method with a mocked filesystem.
        """
        mock_expanduser.return_value = '/home/user'
        mock_isdir.return_value = True
        mock_listdir.return_value = ['default.rdp', 'work.rdp', 'document.txt']

        finder = ArtifactFinder()
        finder.find_rdp_files()

        self.assertEqual(len(finder.results['rdp_files']), 2)
        self.assertIn('/home/user/Documents/default.rdp', finder.results['rdp_files'])
        self.assertIn('/home/user/Documents/work.rdp', finder.results['rdp_files'])

    @patch('os.path.isfile')
    @patch('builtins.open', new_callable=mock_open, read_data='net use /user:admin -password "secret"\\nother command')
    def test_find_powershell_history(self, mock_file, mock_isfile):
        """
        Tests the find_powershell_history method with a mocked history file.
        """
        mock_isfile.return_value = True

        finder = ArtifactFinder()
        finder.find_powershell_history()

        self.assertEqual(len(finder.results['powershell_history']), 1)
        self.assertIn('-password', finder.results['powershell_history'][0])

if __name__ == '__main__':
    unittest.main()
