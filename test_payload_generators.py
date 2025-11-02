import unittest
import os
import shutil # For cleaning up test directories
import time

# Assuming payload_generator.py, svg_payload_generator.py, css_payload_generator.py
# are in the same directory or accessible via PYTHONPATH.
from payload_generator import PayloadGenerator
from svg_payload_generator import SVGPayloadGenerator
from css_payload_generator import CSSPayloadGenerator
from exploit_payload_generator import ExploitPayloadGenerator
from url_payload_generator import URLPayloadGenerator

class TestPayloadGeneratorBase(unittest.TestCase):
    test_output_dir = "./test_payload_output_base"

    def setUp(self):
        # Ensure the test output directory is clean before each test
        if os.path.exists(self.test_output_dir):
            shutil.rmtree(self.test_output_dir)
        # We don't create it here; the generator should do it.

    def tearDown(self):
        # Clean up the test output directory after each test
        if os.path.exists(self.test_output_dir):
            shutil.rmtree(self.test_output_dir)

    class MockImplGenerator(PayloadGenerator):
        """A concrete implementation for testing PayloadGenerator."""
        def generate(self, payload_type, params=None):
            if payload_type == "mock_type":
                content = f"Mock content for {payload_type} with params {params}"
                filename = f"mock_{payload_type}.txt"
                return self.save_payload(filename, content)
            raise ValueError(f"Unsupported mock payload_type: {payload_type}")

        def get_available_payloads(self):
            return ["mock_type"]

    def test_output_directory_creation_default(self):
        """Test if default output directory ('./payload_output') is created."""
        default_dir = './payload_output_default_test' # Use a specific name for this test
        if os.path.exists(default_dir): shutil.rmtree(default_dir)

        # Test by instantiating (config is None, so default dir name is used by base class)
        # but we pass a config to ensure it uses *our* default_dir for this test
        generator = self.MockImplGenerator(config={'output_dir': default_dir})
        self.assertTrue(os.path.exists(default_dir))
        self.assertTrue(os.path.isdir(default_dir))
        shutil.rmtree(default_dir) # Clean up

    def test_output_directory_creation_custom(self):
        """Test if custom output directory is created."""
        generator = self.MockImplGenerator(config={'output_dir': self.test_output_dir})
        self.assertTrue(os.path.exists(self.test_output_dir))
        self.assertTrue(os.path.isdir(self.test_output_dir))

    def test_save_payload(self):
        """Test saving a payload to a file."""
        generator = self.MockImplGenerator(config={'output_dir': self.test_output_dir})
        filename = "test_payload.txt"
        content = "This is test content."

        filepath = generator.save_payload(filename, content)

feature-improve-polymorphic-engine
        self.assertEqual(filepath, os.path.abspath(os.path.join(self.test_output_dir, filename)))
        expected_path = os.path.abspath(os.path.join(self.test_output_dir, filename))
        self.assertEqual(filepath, expected_path)
        self.assertTrue(os.path.exists(filepath))
        with open(filepath, 'r', encoding='utf-8') as f:
            saved_content = f.read()
        self.assertEqual(saved_content, content)

    def test_save_payload_io_error(self):
        """Test save_payload with a non-writable directory (simulated)."""
 feature-improve-polymorphic-engine
        generator = self.MockImplGenerator(config={'output_dir': self.test_output_dir})
        # Make the directory read-only
        os.chmod(self.test_output_dir, 0o555)
        with self.assertRaises(OSError):
            generator.save_payload("test.txt", "content")
        # Change permissions back to writable so tearDown can clean up
        os.chmod(self.test_output_dir, 0o755)

        bad_output_dir_path = os.path.join(self.test_output_dir, "non_writable_dir_sim")
        os.makedirs(self.test_output_dir, exist_ok=True)
        with open(bad_output_dir_path, 'w') as f:
            f.write("I am a file, not a directory.")

        generator = self.MockImplGenerator(config={'output_dir': bad_output_dir_path})

        # Now, trying to save should fail with an IOError because the output dir is a file.
        with self.assertRaises(IOError):
            generator.save_payload("test.txt", "some content")
master


class TestSVGPayloadGenerator(unittest.TestCase):
    test_output_dir = "./test_payload_output_svg"

    def setUp(self):
        if os.path.exists(self.test_output_dir):
            shutil.rmtree(self.test_output_dir)
        # Generator will create it

    def tearDown(self):
        if os.path.exists(self.test_output_dir):
            shutil.rmtree(self.test_output_dir)

    def test_generate_basic_svg(self):
        """Test generating a basic SVG payload."""
        generator = SVGPayloadGenerator(config={'output_dir': self.test_output_dir})
        filepath = generator.generate('basic')

        self.assertTrue(os.path.exists(filepath))
        self.assertTrue(filepath.startswith(os.path.abspath(self.test_output_dir)))
        self.assertTrue(filepath.endswith('.svg'))

        with open(filepath, 'r', encoding='utf-8') as f:
            content = f.read()
        self.assertIn("<svg xmlns=\"http://www.w3.org/2000/svg\"", content)
        self.assertIn("<circle", content)
        self.assertIn("Test</text>", content) # Check for the text element

    def test_get_available_svg_payloads(self):
        """Test retrieving available SVG payload types."""
        generator = SVGPayloadGenerator() # No config needed for this
        payloads = generator.get_available_payloads()
        self.assertIsInstance(payloads, list)
        self.assertIn('basic', payloads)
        self.assertIn('script_tag', payloads) # Check a stubbed advanced type

    def test_generate_unknown_svg_type(self):
        """Test generating an unknown SVG payload type."""
        generator = SVGPayloadGenerator(config={'output_dir': self.test_output_dir})
        with self.assertRaises(ValueError):
            generator.generate('non_existent_type')


class TestCSSPayloadGenerator(unittest.TestCase):
    test_output_dir = "./test_payload_output_css"

    def setUp(self):
        if os.path.exists(self.test_output_dir):
            shutil.rmtree(self.test_output_dir)

    def tearDown(self):
        if os.path.exists(self.test_output_dir):
            shutil.rmtree(self.test_output_dir)

    def test_generate_basic_css(self):
        """Test generating a basic CSS payload."""
        generator = CSSPayloadGenerator(config={'output_dir': self.test_output_dir})
        filepath = generator.generate('basic')

        self.assertTrue(os.path.exists(filepath))
        self.assertTrue(filepath.startswith(os.path.abspath(self.test_output_dir)))
        self.assertTrue(filepath.endswith('.css'))

        with open(filepath, 'r', encoding='utf-8') as f:
            content = f.read()
        self.assertIn("/* WebDAV Security Test CSS - Basic */", content)
        self.assertIn("body {", content)
        self.assertIn(".test-css-element {", content)

    def test_get_available_css_payloads(self):
        """Test retrieving available CSS payload types."""
        generator = CSSPayloadGenerator()
        payloads = generator.get_available_payloads()
        self.assertIsInstance(payloads, list)
        self.assertIn('basic', payloads)
        self.assertIn('background_exfil', payloads) # Check a stubbed advanced type

    def test_generate_unknown_css_type(self):
        """Test generating an unknown CSS payload type."""
        generator = CSSPayloadGenerator(config={'output_dir': self.test_output_dir})
        with self.assertRaises(ValueError):
            generator.generate('non_existent_type')

class TestExploitPayloadGenerator(unittest.TestCase):
    test_output_dir = "./test_payload_output_exploit"


class TestURLPayloadGenerator(unittest.TestCase):
    test_output_dir = "./test_payload_output_url"

    def setUp(self):
        if os.path.exists(self.test_output_dir):
            shutil.rmtree(self.test_output_dir)

    def tearDown(self):
        if os.path.exists(self.test_output_dir):
            shutil.rmtree(self.test_output_dir)

    def test_generate_cve_2025_33053(self):
        """Test generating the CVE-2025-33053 payload."""
        generator = ExploitPayloadGenerator(config={'output_dir': self.test_output_dir})
        callback_url = "http://my-test-callback.com/blah"
        filepath = generator.generate('cve-2025-33053', params={'callback_url': callback_url})

        self.assertTrue(os.path.exists(filepath))
        self.assertTrue(filepath.startswith(os.path.abspath(self.test_output_dir)))
        self.assertTrue(filepath.endswith('.html'))

        with open(filepath, 'r', encoding='utf-8') as f:
            content = f.read()
        self.assertIn("CVE-2025-33053 PoC", content)
        self.assertIn(f'<img src="{callback_url}" />', content)
    def test_generate_cve_2025_33053_url(self):
        """Test generating a CVE-2025-33053 .url payload."""
        generator = URLPayloadGenerator(config={'output_dir': self.test_output_dir})
        c2_url = "10.0.0.1:8080"
        decoy_path = "test.pdf"
        filepath = generator.generate(
            'cve_2025_33053',
            params={'c2_url': c2_url, 'decoy_path': decoy_path}
        )

        self.assertTrue(os.path.exists(filepath))
        self.assertTrue(filepath.startswith(os.path.abspath(self.test_output_dir)))
        self.assertTrue(filepath.endswith('.url'))

        with open(filepath, 'r', encoding='utf-8') as f:
            content = f.read()
        self.assertIn("[InternetShortcut]", content)
        self.assertIn(f"URL=file:///\\{c2_url}\\reports\\{decoy_path}", content)
        self.assertIn(f"WorkingDirectory=\\\\{c2_url}\\reports\\", content)
        self.assertIn(f"IconFile=\\\\{c2_url}\\reports\\icon.ico", content)


if __name__ == '__main__':
    unittest.main()
