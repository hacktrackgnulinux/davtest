import unittest
import json
from snare import Snare

class TestSnare(unittest.TestCase):
    """
    Unit tests for the Snare module.
    """

    def test_snare_dev_mode(self):
        """
        Tests the Snare module in DEV_MODE.
        """
        snare = Snare(dev_mode=True)
        snare.run_checks()
        results = json.loads(snare.to_json())

        self.assertTrue(results["always_install_elevated"])
        self.assertEqual(len(results["unquoted_service_paths"]), 1)
        self.assertEqual(results["unquoted_service_paths"][0]["service_name"], "Vulnerable Service")
        self.assertEqual(len(results["weak_service_permissions"]), 1)
        self.assertEqual(results["weak_service_permissions"][0]["service_name"], "Another Vulnerable Service")
        self.assertIn("BUILTIN\\Users have dangerous permissions", results["weak_service_permissions"][0]["permissions"])
        self.assertEqual(len(results["insecure_service_executable_permissions"]), 1)
        self.assertEqual(results["insecure_service_executable_permissions"][0]["service_name"], "WritableSvc")
        self.assertEqual(len(results["stored_credentials"]), 1)
        self.assertEqual(results["stored_credentials"][0]["file_path"], "C:\\unattend.xml")
        self.assertEqual(len(results["writable_startup_applications"]), 1)
        self.assertEqual(results["writable_startup_applications"][0]["application_name"], "WeakAppLauncher")

if __name__ == '__main__':
    unittest.main()
