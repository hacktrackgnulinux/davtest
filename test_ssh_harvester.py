import os
import unittest
import tempfile
import shutil
from ssh_key_harvester import SshKeyHarvester

class TestSshKeyHarvester(unittest.TestCase):

    def setUp(self):
        self.test_dir = tempfile.mkdtemp()
        self.home_dir = os.path.join(self.test_dir, 'home', 'testuser')
        self.root_dir = os.path.join(self.test_dir, 'root')
        os.makedirs(os.path.join(self.home_dir, '.ssh'))
        os.makedirs(os.path.join(self.root_dir, '.ssh'))

    def tearDown(self):
        shutil.rmtree(self.test_dir)

    def test_harvesting(self):
        # Create dummy files
        with open(os.path.join(self.home_dir, '.ssh', 'id_rsa'), 'w') as f:
            f.write('private_key_content')
        with open(os.path.join(self.home_dir, '.ssh', 'known_hosts'), 'w') as f:
            f.write('host1.example.com,192.168.1.1\\n')
        with open(os.path.join(self.home_dir, '.ssh', 'config'), 'w') as f:
            f.write('Host host2.example.com\\n')
        with open(os.path.join(self.home_dir, '.bash_history'), 'w') as f:
            f.write('ssh user1@host1.example.com\\n')
        with open(os.path.join(self.root_dir, '.bash_history'), 'w') as f:
            f.write('ssh root@host3.example.com\\n')

        # Run the harvester (mocking the find command to stay within the test directory)
        harvester = SshKeyHarvester()
        harvester.run_command = lambda cmd: self.mock_run_command(cmd)

        targets = harvester.harvest()

        # Assertions
        self.assertIn('host1.example.com', targets)
        self.assertIn('user1', targets['host1.example.com']['users'])
        self.assertIn(os.path.join(self.home_dir, '.ssh', 'id_rsa'), list(targets['host1.example.com']['keys'])[0])

    def mock_run_command(self, command):
        if 'id_rsa' in command:
            return [os.path.join(self.home_dir, '.ssh', 'id_rsa')]
        if 'known_hosts' in command:
            return [os.path.join(self.home_dir, '.ssh', 'known_hosts'), os.path.join(self.home_dir, '.ssh', 'config')]
        if '.bash_history' in command:
            return [os.path.join(self.home_dir, '.bash_history'), os.path.join(self.root_dir, '.bash_history')]
        return []

if __name__ == '__main__':
    unittest.main()
