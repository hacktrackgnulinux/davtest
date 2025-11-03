import random
import re

class PolymorphicEngine:
    """
    Instruments C/C++ source code with various obfuscation techniques.
    """

    def __init__(self, source_code):
        self.source_code = source_code

    def _find_matching_brace(self, code, start_index):
        """Finds the index of the matching closing brace."""
        brace_level = 1
        i = start_index
        while i < len(code):
            if code[i] == '{':
                brace_level += 1
            elif code[i] == '}':
                brace_level -= 1
                if brace_level == 0:
                    return i
            i += 1
        return -1 # Not found

    def flatten_control_flow(self):
        """
        Transforms if/else blocks into a single dispatch loop.
        This is a simplified implementation and may not cover all cases.
        """
        main_func_match = re.search(r"int\s+main\s*\([^)]*\)\s*\{", self.source_code)
        if not main_func_match:
            return self.source_code

        main_body_start = main_func_match.end()
        main_body_end = self._find_matching_brace(self.source_code, main_body_start)

        if main_body_end == -1:
            return self.source_code

        main_body = self.source_code[main_body_start:main_body_end]

        if_match = re.search(r"if\s*\((.*?)\)\s*\{(.*?)\}\s*else\s*\{(.*?)\}", main_body, re.DOTALL)

        if not if_match:
            return self.source_code

        code_before_if = main_body[:if_match.start()]
        condition = if_match.group(1)
        if_body = if_match.group(2).strip()
        else_body = if_match.group(3).strip()

        state_var = "state_" + ''.join(random.choices('abcdefghijklmnopqrstuvwxyz', k=5))

        dispatch_loop = f"""
        int {state_var} = 0;
        while ({state_var} != -1) {{
            switch ({state_var}) {{
                case 0:
                    {state_var} = ({condition}) ? 1 : 2;
                    break;
                case 1:
                    {if_body}
                    {state_var} = -1;
                    break;
                case 2:
                    {else_body}
                    {state_var} = -1;
                    break;
                default:
                    {state_var} = -1;
                    break;
            }}
        }}
        """

        new_main_body = code_before_if + dispatch_loop

        return self.source_code[:main_body_start] + new_main_body + self.source_code[main_body_end:]

    def inject_opaque_predicates(self):
        """
        Injects mathematically complex but computationally deterministic conditional statements.
        """
        predicates = [
            "int a = 10; int b = 20; if ((a * a + b * b) >= 2 * a * b) { a = a + 1; }", # (a-b)^2 >= 0
            "int x = 15; if (x * (x + 1) % 2 == 0) { x = x - 1; }" # n(n+1) is always even
        ]

        predicate_code = random.choice(predicates)

        main_func_match = re.search(r"int\s+main\s*\([^)]*\)\s*\{", self.source_code)
        if main_func_match:
            insert_pos = main_func_match.end()
            self.source_code = self.source_code[:insert_pos] + "\n" + predicate_code + "\n" + self.source_code[insert_pos:]

    def inject_parasitic_code(self):
        """
        Injects decoy function calls and variable manipulations.
        """
        decoy_functions = {
            "calc_pi": "void calc_pi() { double pi = 22.0 / 7.0; pi = pi * 2; }",
            "waste_cycles": "void waste_cycles() { for(int i=0; i<100; i++); }"
        }

        func_name, func_body = random.choice(list(decoy_functions.items()))

        # Inject function body
        self.source_code = func_body + "\n" + self.source_code

        # Inject function call
        main_func_match = re.search(r"int\s+main\s*\([^)]*\)\s*\{", self.source_code)
        if main_func_match:
            insert_pos = main_func_match.end()
            self.source_code = self.source_code[:insert_pos] + "\n" + f"{func_name}();" + "\n" + self.source_code[insert_pos:]

    def obfuscate(self):
        """
        Applies all obfuscation techniques.
        """
        self.source_code = self.flatten_control_flow()
        self.inject_opaque_predicates()
        self.inject_parasitic_code()
        return self.source_code
