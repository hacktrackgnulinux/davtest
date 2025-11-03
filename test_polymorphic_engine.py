import unittest
import re
from polymorphic_engine import PolymorphicEngine

class TestPolymorphicEngine(unittest.TestCase):

    def setUp(self):
        self.source_code = """
        int main() {
            int x = 1;
            if (x > 0) {
                return 1;
            } else {
                return 0;
            }
        }
        """
        self.engine = PolymorphicEngine(self.source_code)

    def test_flatten_control_flow(self):
        """Tests the control flow flattening technique."""
        obfuscated_code = self.engine.flatten_control_flow()
        self.assertIsInstance(obfuscated_code, str)
        self.assertNotEqual(self.source_code, obfuscated_code)
        self.assertRegex(obfuscated_code, r"switch\s*\(state_\w+\)")
        self.assertNotIn("if (x > 0)", obfuscated_code)

    def test_inject_opaque_predicates(self):
        """Tests the opaque predicate injection technique."""
        self.engine.inject_opaque_predicates()
        obfuscated_code = self.engine.source_code
        self.assertIsInstance(obfuscated_code, str)
        self.assertNotEqual(self.source_code, obfuscated_code)
        predicate_found = "a * a + b * b" in obfuscated_code or "x * (x + 1) % 2" in obfuscated_code
        self.assertTrue(predicate_found, "Opaque predicate not found in obfuscated code.")

    def test_inject_parasitic_code(self):
        """Tests the parasitic code injection technique."""
        self.engine.inject_parasitic_code()
        obfuscated_code = self.engine.source_code
        self.assertIsInstance(obfuscated_code, str)
        self.assertNotEqual(self.source_code, obfuscated_code)
        parasitic_found = "calc_pi();" in obfuscated_code or "waste_cycles();" in obfuscated_code
        self.assertTrue(parasitic_found, "Parasitic code not found in obfuscated code.")
        self.assertTrue("void calc_pi()" in obfuscated_code or "void waste_cycles()" in obfuscated_code, "Parasitic function definition not found.")

    def test_obfuscate_integration(self):
        """Tests the combined effect of all obfuscation techniques."""
        obfuscated_code = self.engine.obfuscate()
        self.assertIsInstance(obfuscated_code, str)
        self.assertNotEqual(self.source_code, obfuscated_code)

        # Check for all transformations
        self.assertRegex(obfuscated_code, r"switch\s*\(state_\w+\)")
        predicate_found = "a * a + b * b" in obfuscated_code or "x * (x + 1) % 2" in obfuscated_code
        self.assertTrue(predicate_found, "Opaque predicate not found after full obfuscation.")
        parasitic_found = "calc_pi();" in obfuscated_code or "waste_cycles();" in obfuscated_code
        self.assertTrue(parasitic_found, "Parasitic code not found after full obfuscation.")


if __name__ == '__main__':
    unittest.main()
