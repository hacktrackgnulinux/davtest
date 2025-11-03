import unittest
import os
import json
from lolbins_engine import LOLBinsEngine

class TestLOLBinsEngine(unittest.TestCase):

    def setUp(self):
        """Set up a dummy recipes file for testing."""
        self.recipes_path = 'test_lolbins_recipes.json'
        self.dummy_recipes = {
            "test_download": {
                "description": "A test download command.",
                "command": "test_downloader.exe -url {url} -out {local_path}",
                "params": ["url", "local_path"],
                "os": "windows"
            },
            "test_exec": {
                "description": "A test execution command.",
                "command": "test_executor.exe -command \"{command}\"",
                "params": ["command"],
                "os": "windows"
            }
        }
        with open(self.recipes_path, 'w') as f:
            json.dump(self.dummy_recipes, f)

        self.engine = LOLBinsEngine(recipes_path=self.recipes_path)

    def tearDown(self):
        """Remove the dummy recipes file."""
        os.remove(self.recipes_path)

    def test_load_recipes(self):
        """Test that the engine loads recipes correctly."""
        self.assertIsNotNone(self.engine.recipes)
        self.assertEqual(len(self.engine.get_available_lolbins()), 2)
        self.assertIn("test_download", self.engine.get_available_lolbins())

    def test_generate_command_success(self):
        """Test successful command generation."""
        params = {
            'url': 'http://e.com/f',
            'local_path': 'C:\\f'
        }
        expected_command = "test_downloader.exe -url http://e.com/f -out C:\\f"
        command = self.engine.generate_command('test_download', params)
        self.assertEqual(command, expected_command)

    def test_generate_command_missing_param(self):
        """Test command generation with a missing parameter."""
        params = {'url': 'http://e.com/f'}
        with self.assertRaises(ValueError):
            self.engine.generate_command('test_download', params)

    def test_generate_command_unknown_lolbin(self):
        """Test command generation with an unknown LOLBin."""
        with self.assertRaises(ValueError):
            self.engine.generate_command('unknown_lolbin', {})

    def test_execute_command(self):
        """Test the command execution functionality."""
        # This test will execute a simple, safe command
        # The command needs to be cross-platform for the test to run anywhere
        command = "echo 'test_execution'"
        result = self.engine.execute_command(command)

        self.assertEqual(result['returncode'], 0)
        self.assertIn('test_execution', result['stdout'])
        self.assertEqual(result['stderr'], '')

if __name__ == '__main__':
    unittest.main()
