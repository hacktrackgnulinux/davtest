from textual.app import App, ComposeResult
from textual.containers import Container, VerticalScroll, Horizontal
from textual.widgets import Header, Footer, Button, Static, Placeholder, Input, Label, Switch, LoadingIndicator, SelectionList, RichLog, DataTable
from textual.widgets.selection_list import Selection
from textual.screen import Screen
from textual.validation import Number
from textual.worker import get_current_worker # Worker class itself is not needed for @work
from textual import work # Correct import for @work decorator
from textual.message import Message

import datetime # For RunTestsScreen worker
import os # For path operations in ViewReportsScreen
import platform # For Snare integration
import json # For parsing Snare results

# Attempt to import core components
try:
    from webdav_security_tester import WebDAVSecurityTester
    from webdav_server import DAVServer
    from ewt_cli import generate_attack_package, auto_attack
    from nmap_scanner import NmapScanner
    from cve_lookup import CVELookup
    from payload_mapper import PayloadMapper
    from cve_payload_generator import CVEPayloadGenerator
    from LureCraft.snare.snare import Snare
    from LureCraft.lateral_movement.scanner import NetworkScanner
    from LureCraft.lateral_movement.artifact_finder import ArtifactFinder
    from lolbins_engine import LOLBinsEngine
    from c2_controller import C2Controller
    # We need a "dummy" config for WebDAVSecurityTester to initialize for get_all_available_tests
    # This config won't be used for actual connections, just for listing tests.
    temp_tester_config = {
        'webdav_url': 'http://dummy-url-for-listing.com', # Required but not used for test listing
        'output_dir': './ewt_tui_temp_output/payloads', # Ensure this is acceptable
        'report_dir': './ewt_tui_temp_output/reports'
    }
    # Create output directories if they don't exist
    os.makedirs(temp_tester_config['output_dir'], exist_ok=True)
    os.makedirs(temp_tester_config['report_dir'], exist_ok=True)

    # This instance is SOLELY for get_all_available_tests.
    # Actual test runs will use the TargetConfig from the UI.
    _ewt_tester_for_listing = WebDAVSecurityTester(config=temp_tester_config)
    # Add CVEs to the listing instance.
    _ewt_tester_for_listing.cve_generator = CVEPayloadGenerator()
except ImportError:
    _ewt_tester_for_listing = None
    print("Error: webdav_security_tester.py not found or WebDAVSecurityTester could not be imported.")
    print("Test selection screen will be empty.")


class TargetConfig:
    def __init__(self):
        self.url: str = ""
        self.username: str | None = None
        self.password: str | None = None
        self.timeout: float = 30.0
        self.verify_ssl: bool = True

class MainMenuScreen(Screen):
    BINDINGS = [("q", "quit_app", "Quit")]

    def compose(self) -> ComposeResult:
        yield Header(name="Enhanced WebDAV Security Tester")
        yield Container(
            Button("Start Attack", id="start_attack", variant="primary"),
            Button("View Reports", id="view_reports", variant="primary"),
            Button("Generate Config", id="generate_config", variant="primary"),
            Button("Vector Generator", id="vector_generator", variant="primary"),
            Button("Auto Attack", id="auto_attack", variant="primary"),
            Button("Post-Exploitation", id="post_exploitation", variant="primary"),
            Button("WebDAV Server", id="webdav_server", variant="primary"),
            Button("Quit", id="quit_app_button", variant="error"),
            id="main_menu_buttons"
        )
        yield Footer()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "start_attack":
            self.app.push_screen(AttackScreen())
        elif event.button.id == "view_reports":
            self.app.push_screen(ViewReportsScreen())
        elif event.button.id == "generate_config":
            self.app.push_screen(GenerateConfigScreen())
        elif event.button.id == "vector_generator":
            self.app.push_screen(VectorGenScreen())
        elif event.button.id == "auto_attack":
            self.app.push_screen(AutoAttackScreen())
        elif event.button.id == "post_exploitation":
            self.app.push_screen(PostExploitationScreen())
        elif event.button.id == "webdav_server":
            self.app.push_screen(DAVServerScreen())
        elif event.button.id == "quit_app_button":
            self.app.action_quit_app()

    def action_quit_app(self) -> None:
        self.app.exit()

class PostExploitationScreen(Screen):
    BINDINGS = [("escape", "pop_screen", "Back")]

    class SnareResultsMessage(Message):
        def __init__(self, results: dict) -> None:
            self.results = results
            super().__init__()

    class LateralMovementResultsMessage(Message):
        def __init__(self, results: dict, source: str) -> None:
            self.results = results
            self.source = source
            super().__init__()

    class LOLBinExecutionResultMessage(Message):
        def __init__(self, results: dict) -> None:
            self.results = results
            super().__init__()

    def __init__(self, name: str | None = None, id: str | None = None, classes: str | None = None) -> None:
        super().__init__(name, id, classes)
        self._results_table: DataTable[str] | None = None
        self._loading_indicator: LoadingIndicator | None = None
        self._lolbin_params_container: VerticalScroll | None = None
        self._lolbin_selection_list: SelectionList[str] | None = None

    def compose(self) -> ComposeResult:
        yield Header(name="Post-Exploitation Toolkit")
        with VerticalScroll(id="post_exploitation_layout"):
            yield Static("Local Privilege Escalation", classes="panel_title")
            yield Button("Run Snare (Local PE Checks)", id="run_snare_button", variant="success")

            yield Static("Lateral Movement", classes="panel_title")
            yield Label("Subnet to Scan:")
            yield Input(placeholder="e.g., 192.168.1.0/24", id="subnet_input")
            yield Button("Scan Network for Targets", id="scan_network_button", variant="primary")
            yield Button("Find Local Artifacts", id="find_artifacts_button", variant="primary")

            yield Static("LOLBins Execution", classes="panel_title")
            lolbin_selections = []
            if lolbins_engine:
                for lolbin_name in lolbins_engine.get_available_lolbins():
                    lolbin_selections.append(Selection(lolbin_name, lolbin_name))
            self._lolbin_selection_list = SelectionList(*lolbin_selections, id="lolbin_selection")
            yield self._lolbin_selection_list
            self._lolbin_params_container = VerticalScroll(id="lolbin_params_container")
            yield self._lolbin_params_container
            yield Button("Execute LOLBin", id="execute_lolbin_button", variant="success")

            yield Static("Results:", classes="panel_title")
            self._loading_indicator = LoadingIndicator(id="postex_loading")
            self._loading_indicator.display = False # Hidden by default
            yield self._loading_indicator
            self._results_table = DataTable(id="postex_results_table")
            self._results_table.add_column("Source", key="source")
            self._results_table.add_column("Check Type", key="check_type")
            self._results_table.add_column("Finding", key="finding")
            yield self._results_table
        yield Footer()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if self._loading_indicator.display:
            self.app.notify("A scan is already running.", severity="warning")
            return

        self._results_table.clear()
        self._loading_indicator.display = True

        if event.button.id == "run_snare_button":
            self.run_worker(self._run_snare_worker, thread=True)
        elif event.button.id == "scan_network_button":
            subnet = self.query_one("#subnet_input", Input).value
            if not subnet:
                self.app.notify("Subnet is required for network scan.", severity="error")
                self._loading_indicator.display = False
                return
            self.run_worker(self._run_network_scan_worker, subnet, thread=True)
        elif event.button.id == "find_artifacts_button":
            self.run_worker(self._run_artifact_finder_worker, thread=True)
        elif event.button.id == "execute_lolbin_button":
            if not self._lolbin_selection_list.selected:
                self.app.notify("No LOLBin selected.", severity="error")
                self._loading_indicator.display = False
                return

            lolbin_name = self._lolbin_selection_list.selected[0]
            params = {}
            try:
                for param_name in lolbins_engine.recipes[lolbin_name].get('params', []):
                    param_input = self.query_one(f"#lolbin_param_{param_name}", Input)
                    params[param_name] = param_input.value
                self.run_worker(self._run_lolbin_worker, lolbin_name, params, thread=True)
            except Exception as e:
                self.app.notify(f"Error gathering LOLBin params: {e}", severity="error")
                self._loading_indicator.display = False

    async def on_selection_list_option_selected(self, event: SelectionList.OptionSelected) -> None:
        if event.selection_list.id == "lolbin_selection":
            await self._populate_lolbin_params(event.selection.value)

    async def _populate_lolbin_params(self, lolbin_name: str) -> None:
        if not lolbins_engine:
            return

        await self._lolbin_params_container.remove_children()

        param_names = lolbins_engine.recipes[lolbin_name].get('params', [])
        for param_name in param_names:
            await self._lolbin_params_container.mount(Label(f"{param_name.replace('_', ' ').title()}:"))
            await self._lolbin_params_container.mount(Input(placeholder=f"Enter {param_name}", id=f"lolbin_param_{param_name}"))

    @work(thread=True)
    def _run_lolbin_worker(self, lolbin_name: str, params: dict) -> None:
        # This assumes a C2 controller is available.
        # In a real scenario, you'd need to configure the target and token.
        controller = C2Controller('http://127.0.0.1:8888', 'your-secret-token', verify=False)
        results = controller.execute_lolbin(lolbin_name, params)
        self.post_message(self.LOLBinExecutionResultMessage(results or {}))

    @work(thread=True)
    def _run_snare_worker(self) -> None:
        is_dev = platform.system() != "Windows"
        snare = Snare(dev_mode=is_dev)
        snare.run_checks()
        results = json.loads(snare.to_json())
        self.post_message(self.SnareResultsMessage(results))

    @work(thread=True)
    def _run_network_scan_worker(self, subnet: str) -> None:
        scanner = NetworkScanner()
        results = scanner.scan_subnet(subnet)
        self.post_message(self.LateralMovementResultsMessage(results, "Network Scan"))

    @work(thread=True)
    def _run_artifact_finder_worker(self) -> None:
        finder = ArtifactFinder()
        finder.find_all()
        results = json.loads(finder.to_json())
        self.post_message(self.LateralMovementResultsMessage(results, "Artifact Finder"))

    async def on_post_exploitation_screen_snare_results_message(self, message: SnareResultsMessage) -> None:
        self._loading_indicator.display = False
        results = message.results
        if results.get("always_install_elevated"):
            self._results_table.add_row("Snare", "AlwaysInstallElevated", "Registry keys are set to allow non-admins to install with SYSTEM privileges.", key="aie")
        for item in results.get("unquoted_service_paths", []):
            self._results_table.add_row("Snare", "Unquoted Service Path", f"Service '{item['service_name']}' has an unquoted path: {item['path']}", key=f"usp_{item['service_name']}")
        for item in results.get("weak_service_permissions", []):
            self._results_table.add_row("Snare", "Weak Service Permissions", f"Service '{item['service_name']}' has weak permissions: {item['permissions']}", key=f"wsp_{item['service_name']}")
        for item in results.get("insecure_service_executable_permissions", []):
            self._results_table.add_row("Snare", "Insecure Executable", f"Executable for '{item['service_name']}' is writable: {item['path']}", key=f"isep_{item['service_name']}")
        for item in results.get("stored_credentials", []):
            self._results_table.add_row("Snare", "Stored Credentials", f"Found credentials in '{item['file_path']}'. Value: {item['value']}", key=f"sc_{item['file_path']}")
        for item in results.get("writable_startup_applications", []):
            self._results_table.add_row("Snare", "Writable Startup App", f"Startup application '{item['application_name']}' is writable: {item['path']}", key=f"wsa_{item['application_name']}")

        if not self._results_table.rows:
            self.app.notify("Snare ran, but no vulnerabilities were found.", severity="information")

    async def on_post_exploitation_screen_lateral_movement_results_message(self, message: LateralMovementResultsMessage) -> None:
        self._loading_indicator.display = False
        if message.source == "Network Scan":
            for host, data in message.results.items():
                if data.get("open_ports"):
                    ports = ", ".join(map(str, data["open_ports"]))
                    self._results_table.add_row("Network Scan", "Live Host", f"Host: {host} is up. Open ports: {ports}", key=f"net_{host}")
        elif message.source == "Artifact Finder":
            for key_path in message.results.get("ssh_keys", []):
                self._results_table.add_row("Artifact Finder", "SSH Key", f"Found SSH private key: {key_path}", key=f"ssh_{key_path}")
            for rdp_file in message.results.get("rdp_files", []):
                self._results_table.add_row("Artifact Finder", "RDP File", f"Found RDP file: {rdp_file}", key=f"rdp_{rdp_file}")
            for history_line in message.results.get("powershell_history", []):
                self._results_table.add_row("Artifact Finder", "PS History", f"Suspicious history line: {history_line}", key=f"ps_{history_line[:20]}")

        if not self._results_table.rows:
            self.app.notify(f"{message.source} ran, but no results were found.", severity="information")

    async def on_post_exploitation_screen_l_o_l_bin_execution_result_message(self, message: LOLBinExecutionResultMessage) -> None:
        self._loading_indicator.display = False
        results = message.results
        stdout = results.get("stdout", "")
        stderr = results.get("stderr", "")
        return_code = results.get("returncode", "N/A")

        if stdout:
            self._results_table.add_row("LOLBin", "STDOUT", stdout, key=f"lolbin_stdout_{len(stdout)}")
        if stderr:
            self._results_table.add_row("LOLBin", "STDERR", stderr, key=f"lolbin_stderr_{len(stderr)}")

        self.app.notify(f"LOLBin execution finished with return code: {return_code}", severity="information")

    def action_pop_screen(self) -> None:
        self.app.pop_screen()

class AttackScreen(Screen):
    BINDINGS = [("escape", "pop_screen", "Back")]

    class AvailableTestsMessage(Message):
        def __init__(self, tests: list[str]) -> None:
            self.tests = tests
            super().__init__()

    class TestStatusMessage(Message):
        def __init__(self, line: str) -> None:
            self.line = line
            super().__init__()

    class AllTestsCompleteMessage(Message):
        def __init__(self, final_report_path: str | None) -> None:
            self.final_report_path = final_report_path
            super().__init__()

    def __init__(self, name: str | None = None, id: str | None = None, classes: str | None = None) -> None:
        super().__init__(name, id, classes)
        self._loading_indicator: LoadingIndicator | None = None
        self._selection_list: SelectionList[str] | None = None
        self._log_widget: RichLog | None = None
        self._is_running_tests = False

    def compose(self) -> ComposeResult:
        yield Header(name="Unified Attack Screen")
        with Horizontal(id="attack_layout"):
            with VerticalScroll(id="target_config_panel"):
                yield Label("WebDAV URL:")
                yield Input(placeholder="https://example.com/webdav", id="url_input", value=self.app.target_config.url)
                yield Label("Username (optional):")
                yield Input(placeholder="user", id="username_input", value=self.app.target_config.username or "")
                yield Label("Password (optional):")
                yield Input(placeholder="password", password=True, id="password_input", value=self.app.target_config.password or "")
                yield Label("Timeout (seconds):")
                yield Input(placeholder="30.0", id="timeout_input", validators=[Number(minimum=1.0)], value=str(self.app.target_config.timeout))
                yield Static("Verify SSL Certificate:")
                yield Switch(id="verify_ssl_switch", value=self.app.target_config.verify_ssl)
            with VerticalScroll(id="test_selection_panel"):
                yield Static("Available Tests:")
                self._loading_indicator = LoadingIndicator()
                yield self._loading_indicator
                yield Button("Run Selected Tests", id="run_tests_button", variant="success", disabled=True)
            with VerticalScroll(id="output_panel"):
                yield Static("Live Output:")
                self._log_widget = RichLog(id="test_run_log", wrap=True, highlight=True, markup=True)
                yield self._log_widget
        yield Footer()

    def on_mount(self) -> None:
        self.run_worker(self._fetch_available_tests, thread=True)

    @work(thread=True)
    def _fetch_available_tests(self) -> None:
        worker = get_current_worker()
        if not worker.is_cancelled:
            if _ewt_tester_for_listing:
                try:
                    available_tests = _ewt_tester_for_listing.get_all_available_tests()
                    self.post_message(self.AvailableTestsMessage(available_tests))
                except Exception as e:
                    self.app.notify(f"Error fetching tests: {e}", severity="error", timeout=10)
                    self.post_message(self.AvailableTestsMessage([]))
            else:
                self.app.notify("Test runner not available.", severity="error", timeout=5)
                self.post_message(self.AvailableTestsMessage([]))

    async def on_attack_screen_available_tests_message(self, message: AvailableTestsMessage) -> None:
        if self._loading_indicator:
            await self._loading_indicator.remove()
            self._loading_indicator = None

        if not message.tests:
            await self.query_one("#test_selection_panel").mount(Static("No tests available or error loading tests.", id="no_tests_message"))
            return

        selections = [Selection(test_id_str, test_id_str, False) for test_id_str in message.tests]
        self._selection_list = SelectionList[str](*selections, id="test_selection_list")
        await self.query_one("#test_selection_panel").mount(self._selection_list, before="#run_tests_button")
        self.query_one("#run_tests_button", Button).disabled = False

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "run_tests_button" and not self._is_running_tests:
            self._update_target_config()

            if not self.app.target_config.url:
                self.app.notify("Target URL is required.", severity="error", timeout=5)
                return

            if not self._selection_list or not self._selection_list.selected:
                self.app.notify("No tests selected.", severity="error", timeout=5)
                return

            self.app.selected_tests = list(self._selection_list.selected)
            self._is_running_tests = True
            self.query_one("#run_tests_button", Button).disabled = True
            self._log_widget.clear()
            self._log_widget.write("[cyan]Starting test execution...[/cyan]")
            self.run_worker(self._execute_tests_worker, exclusive=True)

    def _update_target_config(self):
        self.app.target_config.url = self.query_one("#url_input", Input).value
        self.app.target_config.username = self.query_one("#username_input", Input).value or None
        self.app.target_config.password = self.query_one("#password_input", Input).value or None
        try:
            self.app.target_config.timeout = float(self.query_one("#timeout_input", Input).value)
        except (ValueError, TypeError):
            self.app.target_config.timeout = 30.0
        self.app.target_config.verify_ssl = self.query_one("#verify_ssl_switch", Switch).value

    @work(thread=True)
    def _execute_tests_worker(self) -> None:
        if _ewt_tester_for_listing is None:
            self.post_message(self.TestStatusMessage("[bold red]Error: Core testing module not loaded.[/bold red]"))
            self.post_message(self.AllTestsCompleteMessage(None))
            return

        try:
            current_target_config = {
                'webdav_url': self.app.target_config.url,
                'username': self.app.target_config.username,
                'password': self.app.target_config.password,
                'timeout': self.app.target_config.timeout,
                'verify_ssl': self.app.target_config.verify_ssl,
                'output_dir': './ewt_tui_output/payloads',
                'report_dir': './ewt_tui_output/reports',
                'log_level': "INFO"
            }
            os.makedirs(current_target_config['output_dir'], exist_ok=True)
            os.makedirs(current_target_config['report_dir'], exist_ok=True)

            tester = WebDAVSecurityTester(config=current_target_config)

            for test_id in self.app.selected_tests:
                file_type, payload_name = test_id.split('/', 1)
                self.post_message(self.TestStatusMessage(f"[magenta]Running test: {test_id}...[/magenta]"))
                result = tester.run_test(file_type, payload_name, params={})
                status_color = "green" if result['status'] == 'SUCCESS' else "red"
                self.post_message(self.TestStatusMessage(f"  Result: [{status_color}]{result['status']}[/{status_color}]"))

            report_path = tester.generate_report()
            self.post_message(self.AllTestsCompleteMessage(report_path))
        except Exception as e:
            self.post_message(self.TestStatusMessage(f"[bold red]Critical error in test worker: {e}[/bold red]"))
            self.post_message(self.AllTestsCompleteMessage(None))

    async def on_attack_screen_test_status_message(self, message: TestStatusMessage) -> None:
        if self._log_widget:
            self._log_widget.write(message.line)

    async def on_attack_screen_all_tests_complete_message(self, message: AllTestsCompleteMessage) -> None:
        if self._log_widget:
            if message.final_report_path:
                self._log_widget.write(f"[bold green]All tests complete! Report generated: {message.final_report_path}[/bold green]")
            else:
                self._log_widget.write("[bold red]All tests complete, but report generation failed.[/bold red]")

        self.query_one("#run_tests_button", Button).disabled = False
        self._is_running_tests = False
        self.app.notify("Test run finished.", severity="information", timeout=5)

    def action_pop_screen(self) -> None:
        if self._is_running_tests:
            self.app.notify("Tests are currently running.", severity="warning", timeout=3)
            return
        self.app.pop_screen()


class AutoAttackScreen(Screen):
    BINDINGS = [("escape", "pop_screen", "Back")]

    def compose(self) -> ComposeResult:
        yield Header(name="Auto Attack")
        with VerticalScroll(id="auto_attack_form"):
            yield Label("Target IP/Hostname:")
            yield Input(placeholder="127.0.0.1", id="target_input")
            yield Button("Start Scan", id="start_scan_button", variant="success")
            yield RichLog(id="auto_attack_log", wrap=True)
        yield Footer()

    @work(thread=True)
    def _run_auto_attack(self, target: str) -> None:
        """Worker to run the auto-attack process."""
        log_widget = self.query_one("#auto_attack_log", RichLog)
        log_widget.clear()
        log_widget.write(f"[yellow]Starting auto-attack on target: {target}...[/yellow]")

        # This is a simplified representation of the auto_attack logic from the CLI.
        # A real implementation would need to handle the output and errors more gracefully.
        import io
        from contextlib import redirect_stdout

        f = io.StringIO()
        with redirect_stdout(f):
            # We need to create a dummy args object to pass to the auto_attack function.
            class Args:
                pass
            args = Args()
            args.target = target
            args.url = self.app.target_config.url
            args.username = self.app.target_config.username
            args.password = self.app.target_config.password
            args.timeout = self.app.target_config.timeout
            args.verify_ssl = self.app.target_config.verify_ssl
            args.output_dir = './ewt_tui_output'
            args.report_dir = './ewt_tui_output/reports'
            args.log_level = 'INFO'
            auto_attack(args)
        output = f.getvalue()

        log_widget.write(output)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "start_scan_button":
            target = self.query_one("#target_input", Input).value
            if not target:
                self.query_one("#auto_attack_log", RichLog).write("[red]Error: Target is required.[/red]")
                return
            self.run_worker(self._run_auto_attack, target)

    def action_pop_screen(self) -> None:
        self.app.pop_screen()

class VectorGenScreen(Screen):
    BINDINGS = [("escape", "pop_screen", "Back")]

    def compose(self) -> ComposeResult:
        yield Header(name="Vector Generation Wizard")
        with VerticalScroll(id="vector_gen_form"):
            yield Label("Payload Type:")
            yield SelectionList[str](
                Selection("CVE-2025-33053", "cve_2025_33053", True),
                id="payload_type_selection"
            )
            yield Label("Payload Path:")
            yield Input(placeholder="/path/to/payload.exe", id="payload_path_input")
            yield Label("Decoy Document Path:")
            yield Input(placeholder="/path/to/decoy.pdf", id="decoy_path_input")
            yield Label("C2 Server URL (ip:port):")
            yield Input(placeholder="10.10.10.10:8080", id="c2_url_input")
            yield Button("Generate Package", id="generate_package_button", variant="success")
            yield RichLog(id="vector_gen_log", wrap=True)
        yield Footer()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "generate_package_button":
            payload_path = self.query_one("#payload_path_input", Input).value
            decoy_path = self.query_one("#decoy_path_input", Input).value
            c2_url = self.query_one("#c2_url_input", Input).value
            payload_type_selection = self.query_one("#payload_type_selection", SelectionList)
            payload_type = payload_type_selection.selected[0] if payload_type_selection.selected else None

            log_widget = self.query_one("#vector_gen_log", RichLog)
            log_widget.clear()

            if not all([payload_path, decoy_path, c2_url, payload_type]):
                log_widget.write("[red]Error: All fields are required.[/red]")
                return

            log_widget.write(f"[yellow]Generating '{payload_type}' attack package...[/yellow]")

            import io
            from contextlib import redirect_stdout

            f = io.StringIO()
            with redirect_stdout(f):
                generate_attack_package(payload_path, decoy_path, c2_url)
            output = f.getvalue()

            log_widget.write(output)

    def action_pop_screen(self) -> None:
        self.app.pop_screen()


class GenerateConfigScreen(Screen):
    BINDINGS = [("escape", "pop_screen", "Back"), ("ctrl+s", "save_config_json", "Save JSON")]

    class AvailableTestsMessage(Message):
        def __init__(self, tests: list[str]) -> None:
            self.tests = tests
            super().__init__()

    def __init__(self, name: str | None = None, id: str | None = None, classes: str | None = None) -> None:
        super().__init__(name, id, classes)
        self._loading_indicator: LoadingIndicator | None = None
        self._available_tests_slist: SelectionList[str] | None = None
        self._configured_tests_table: DataTable[str] | None = None
        self._params_form_container: VerticalScroll | None = None
        self.configured_tests_data: list[dict] = []
        self._next_configured_test_unique_id = 0

    def compose(self) -> ComposeResult:
        yield Header(name="Generate Batch Configuration")
        with Horizontal(id="main_config_layout"):
            with VerticalScroll(id="available_tests_panel"):
                yield Static("Available Tests:", classes="panel_title")
                self._loading_indicator = LoadingIndicator()
                yield self._loading_indicator
                yield Button("Add to Batch >>", id="add_test_to_batch_button", variant="success")
            with VerticalScroll(id="configured_tests_panel"):
                yield Static("Tests in Batch:", classes="panel_title")
                self._configured_tests_table = DataTable(id="configured_tests_table")
                self._configured_tests_table.add_column("ID", key="uid")
                self._configured_tests_table.add_column("Test Type", key="test_id")
                yield self._configured_tests_table
                yield Button("Remove Selected from Batch", id="remove_test_from_batch_button", variant="error")
            with VerticalScroll(id="params_and_common_panel"):
                yield Static("Parameters for Selected Test:", classes="panel_title")
                self._params_form_container = VerticalScroll(id="params_form_container")
                yield self._params_form_container
                yield Static("Common Batch Settings:", classes="panel_title section_label")
                yield Input(placeholder="Default Callback URL (optional)", id="common_callback_url")
                yield Input(placeholder="Remote Target Directory (optional, e.g., my_batch_run)", id="common_remote_dir")
        yield Footer()

    def on_mount(self) -> None:
        self.run_worker(self._fetch_available_tests_for_batch, thread=True)

    @work(thread=True)
    def _fetch_available_tests_for_batch(self) -> None:
        worker = get_current_worker()
        if not worker.is_cancelled:
            if _ewt_tester_for_listing:
                try:
                    available_tests = _ewt_tester_for_listing.get_all_available_tests()
                    self.post_message(GenerateConfigScreen.AvailableTestsMessage(available_tests))
                except Exception as e:
                    self.app.notify(f"Error fetching tests: {e}", severity="error", timeout=10)
                    self.post_message(GenerateConfigScreen.AvailableTestsMessage([]))
            else:
                self.app.notify("Test runner not available for listing tests.", severity="error", timeout=5)
                self.post_message(GenerateConfigScreen.AvailableTestsMessage([]))

    async def on_generate_config_screen_available_tests_message(self, message: AvailableTestsMessage) -> None:
        available_tests_panel = self.query_one("#available_tests_panel")
        if self._loading_indicator:
            await self._loading_indicator.remove()
            self._loading_indicator = None
        if not message.tests:
            await available_tests_panel.mount(Static("No tests available.", id="no_avail_tests_message"))
            self.query_one("#add_test_to_batch_button", Button).disabled = True
            return
        selections = [Selection(test_id, test_id) for test_id in message.tests]
        self._available_tests_slist = SelectionList[str](*selections, id="available_tests_for_batch")
        await available_tests_panel.mount(self._available_tests_slist, before="#add_test_to_batch_button")

    def _add_selected_test_to_batch(self) -> None:
        if self._available_tests_slist and self._available_tests_slist.highlighted is not None:
            test_id_to_add = self._available_tests_slist.get_option_at_index(self._available_tests_slist.highlighted_row).value
            new_test_uid = self._next_configured_test_unique_id
            self._next_configured_test_unique_id += 1
            self.configured_tests_data.append({
                'uid': new_test_uid,
                'test_id': test_id_to_add,
                'params': {}
            })
            self._configured_tests_table.add_row(str(new_test_uid), test_id_to_add, key=str(new_test_uid))
            self.app.notify(f"Added '{test_id_to_add}' to batch.", timeout=2)
        else:
            self.app.notify("No test selected from available list.", severity="warning", timeout=3)

    def _remove_selected_test_from_batch(self) -> None:
        selected_row_key = self._configured_tests_table.cursor_coordinate.row_key
        if selected_row_key is not None:
            row_uid_str = str(selected_row_key.value)
            self.configured_tests_data = [
                test_item for test_item in self.configured_tests_data if str(test_item['uid']) != row_uid_str
            ]
            self._configured_tests_table.remove_row(selected_row_key)
            self.app.notify(f"Removed test with UID '{row_uid_str}' from batch.", timeout=2)
            self._clear_params_form()
        else:
            self.app.notify("No test selected in the batch table to remove.", severity="warning", timeout=3)

    async def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        row_key_str = str(event.row_key.value)
        selected_test_data = next((item for item in self.configured_tests_data if str(item['uid']) == row_key_str), None)
        if selected_test_data:
            await self._populate_params_form(selected_test_data['test_id'], selected_test_data['params'])
        else:
            self._clear_params_form()

    async def _populate_params_form(self, test_id: str, current_params: dict) -> None:
        self._clear_params_form()
        if not _ewt_tester_for_listing: return

        file_type, payload_name = test_id.split('/', 1)
        param_definitions = []
        try:
            if file_type == "svg":
                param_definitions = _ewt_tester_for_listing.svg_generator.get_payload_params_definition(payload_name)
            elif file_type == "css":
                param_definitions = _ewt_tester_for_listing.css_generator.get_payload_params_definition(payload_name)
        except Exception as e:
            self.app.notify(f"Error getting params for {test_id}: {e}", severity="error")
            return

        if not param_definitions:
            await self._params_form_container.mount(Static("This test type requires no parameters."))
            return

        for p_def in param_definitions:
            param_label = Label(f"{p_def['label']} ({p_def['name']}):")
            param_input = Input(
                value=str(current_params.get(p_def['name'], p_def['default'])),
                placeholder=f"Default: {p_def['default']}",
                id=f"param_input_{test_id.replace('/','_')}_{p_def['name']}"
            )
            await self._params_form_container.mount(param_label, param_input)
            if p_def.get('description'):
                await self._params_form_container.mount(Static(f"  [dim]{p_def['description']}[/dim]"))

    def _clear_params_form(self) -> None:
        if self._params_form_container:
            self._params_form_container.remove_children()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "add_test_to_batch_button":
            self._add_selected_test_to_batch()
        elif event.button.id == "remove_test_from_batch_button":
            self._remove_selected_test_from_batch()

    def action_save_config_json(self) -> None:
        self.app.log("Save JSON action triggered.")
        if self._configured_tests_table.row_count > 0 and self._configured_tests_table.cursor_row >= 0:
            current_focused_row_key = self._configured_tests_table.get_row_at(self._configured_tests_table.cursor_row)[0]
            if current_focused_row_key is not None:
                focused_uid_str = str(current_focused_row_key)
                for test_data in self.configured_tests_data:
                    if str(test_data['uid']) == focused_uid_str:
                        self.app.log(f"Attempting to save params from form for test UID {focused_uid_str}, test_id {test_data['test_id']}")
                        current_params_from_form = {}
                        file_type, payload_name = test_data['test_id'].split('/',1)
                        param_defs = []
                        if _ewt_tester_for_listing:
                            if file_type == "svg":
                                param_defs = _ewt_tester_for_listing.svg_generator.get_payload_params_definition(payload_name)
                            elif file_type == "css":
                                param_defs = _ewt_tester_for_listing.css_generator.get_payload_params_definition(payload_name)
                        for p_def in param_defs:
                            param_input_id = f"#param_input_{test_data['test_id'].replace('/','_')}_{p_def['name']}"
                            try:
                                param_widget = self._params_form_container.query_one(param_input_id, Input)
                                current_params_from_form[p_def['name']] = param_widget.value
                            except Exception as e:
                                self.app.log(f"Could not find/query param input {param_input_id}: {e}")
                        test_data['params'] = current_params_from_form
                        self.app.log(f"Updated params for UID {focused_uid_str}: {current_params_from_form}")
                        break

        common_callback = self.query_one("#common_callback_url", Input).value or None
        common_remote_dir = self.query_one("#common_remote_dir", Input).value or None
        output_tests_list = []
        for configured_test in self.configured_tests_data:
            test_entry = {
                "file_type": configured_test["test_id"].split('/')[0],
                "payload_name": configured_test["test_id"].split('/')[1],
                "params": configured_test["params"]
            }
            if common_remote_dir:
                test_entry["remote_target_dir"] = common_remote_dir
            output_tests_list.append(test_entry)

        batch_config_to_save = {"tests": output_tests_list}
        if common_callback or common_remote_dir:
            batch_config_to_save["tui_common_settings"] = {
                "default_callback_url": common_callback,
                "common_remote_target_dir": common_remote_dir
            }
        output_filename = "ewt_batch_config.json"
        import json
        try:
            with open(output_filename, "w", encoding='utf-8') as f:
                json.dump(batch_config_to_save, f, indent=2)
            self.app.notify(f"Batch config saved to {output_filename}", severity="information", timeout=5)
            self.app.log(f"Batch config saved: {json.dumps(batch_config_to_save, indent=2)}")
        except Exception as e:
            self.app.notify(f"Error saving batch config: {e}", severity="error", timeout=10)
            self.app.log(f"Error saving batch config: {e}")

    def action_pop_screen(self) -> None:
        self.app.pop_screen()


class ViewReportsScreen(Screen):
    BINDINGS = [("escape", "pop_screen", "Back")]
    REPORT_DIRS = ["./ewt_tui_output/reports/", "./ewt_output/reports/", "./reports/"]

    def __init__(self, name: str | None = None, id: str | None = None, classes: str | None = None) -> None:
        super().__init__(name, id, classes)
        self._report_files_list: SelectionList[str] | None = None
        self._loading_indicator: LoadingIndicator | None = None

    def compose(self) -> ComposeResult:
        yield Header(name="View Reports")
        self._loading_indicator = LoadingIndicator()
        yield self._loading_indicator
        yield Footer()

    def on_mount(self) -> None:
        self.run_worker(self._scan_report_dirs, thread=True)

    @work(thread=True)
    def _scan_report_dirs(self) -> None:
        report_files = []
        checked_dirs_messages = []
        for rep_dir in self.REPORT_DIRS:
            abs_rep_dir = os.path.abspath(rep_dir)
            checked_dirs_messages.append(f"Checking: {abs_rep_dir}")
            if os.path.isdir(abs_rep_dir):
                try:
                    for item in os.listdir(abs_rep_dir):
                        if item.endswith(".md") and os.path.isfile(os.path.join(abs_rep_dir, item)):
                            report_files.append(os.path.join(abs_rep_dir, item))
                except OSError as e:
                    checked_dirs_messages.append(f"  Error accessing {abs_rep_dir}: {e}")
            else:
                checked_dirs_messages.append(f"  Directory not found: {abs_rep_dir}")
        self.app.call_from_thread(self._update_report_list, report_files, checked_dirs_messages)

    async def _update_report_list(self, report_files: list[str], checked_dirs_messages: list[str]):
        if self._loading_indicator:
            await self._loading_indicator.remove()
            self._loading_indicator = None

        if not report_files:
            await self.mount(Static("No Markdown reports found in checked directories.", id="no_reports_message"))
        else:
            unique_reports = sorted(list(set(report_files)), key=os.path.basename)
            selections = [
                Selection(
                    prompt=f"{os.path.basename(path)} ({os.path.dirname(path)})",
                    value=path,
                    id=f"report_{i}"
                ) for i, path in enumerate(unique_reports)
            ]
            self._report_files_list = SelectionList[str](*selections, id="report_files_list")
            await self.mount(self._report_files_list)

    def action_pop_screen(self) -> None:
        self.app.pop_screen()


class PlaceholderScreen(Screen):
    BINDINGS = [("escape", "pop_screen", "Back")]

    def __init__(self, title: str, name: str | None = None, id: str | None = None, classes: str | None = None) -> None:
        super().__init__(name, id, classes)
        self.title = title

    def compose(self) -> ComposeResult:
        yield Header(name=self.title)
        yield Container(
            Static(f"This is the '{self.title}' screen. Press ESC to go back."),
            Placeholder(label="Content Area"),
            id="placeholder_content"
        )
        yield Footer()

    def action_pop_screen(self) -> None:
        self.app.pop_screen()


class DAVServerScreen(Screen):
    BINDINGS = [("escape", "pop_screen", "Back")]

    class ServerStatusMessage(Message):
        def __init__(self, status: str, message: str) -> None:
            self.status = status
            self.message = message
            super().__init__()

    def compose(self) -> ComposeResult:
        yield Header(name="WebDAV Server Control")
        with VerticalScroll(id="dav_server_config"):
            yield Label("Root Directory:")
            yield Input(value="./webdav_root", id="dav_root_dir")
            yield Label("Host IP:")
            yield Input(value="0.0.0.0", id="dav_host")
            yield Label("Port:")
            yield Input(value="8080", id="dav_port", validators=[Number(minimum=1, maximum=65535)])
            yield Horizontal(
                Button("Start Server", id="start_dav_server", variant="success"),
                Button("Stop Server", id="stop_dav_server", variant="error", disabled=True),
            )
            yield Static("Server Status: [bold red]Stopped[/bold red]", id="dav_server_status")
            yield RichLog(id="dav_server_log", wrap=True)
        yield Footer()

    @work(thread=True)
    def _start_server_worker(self, root_path: str, host: str, port: int) -> None:
        try:
            self.post_message(self.ServerStatusMessage("starting", f"Attempting to start server on {host}:{port}..."))
            self.app.dav_server_instance = DAVServer(root_path=root_path, host=host, port=port)
            self.post_message(self.ServerStatusMessage("started", f"Server running on http://{host}:{port}"))
            self.app.dav_server_instance.start()
            self.post_message(self.ServerStatusMessage("stopped", "Server has been stopped."))
        except Exception as e:
            self.post_message(self.ServerStatusMessage("error", f"Failed to start server: {e}"))
            self.app.dav_server_instance = None

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "start_dav_server":
            if self.app.dav_server_instance:
                self.app.notify("Server is already running.", severity="warning")
                return
            root_dir_widget = self.query_one("#dav_root_dir", Input)
            host_widget = self.query_one("#dav_host", Input)
            port_widget = self.query_one("#dav_port", Input)
            if not port_widget.is_valid:
                self.app.notify("Invalid port number.", severity="error")
                return
            root_path = root_dir_widget.value
            host = host_widget.value
            port = int(port_widget.value)
            self.run_worker(self._start_server_worker, root_path, host, port, exclusive=True)
            self.query_one("#start_dav_server", Button).disabled = True
            self.query_one("#stop_dav_server", Button).disabled = False
        elif event.button.id == "stop_dav_server":
            if self.app.dav_server_instance and self.app.dav_server_instance.server:
                self.app.dav_server_instance.server.stop()
                self.app.dav_server_instance = None
                self.query_one("#start_dav_server", Button).disabled = False
                self.query_one("#stop_dav_server", Button).disabled = True
                self.app.notify("Server stopped.")
            else:
                self.app.notify("Server is not running.", severity="warning")

    async def on_dav_server_screen_server_status_message(self, message: ServerStatusMessage) -> None:
        status_widget = self.query_one("#dav_server_status", Static)
        log_widget = self.query_one("#dav_server_log", RichLog)
        if message.status == "starting":
            status_widget.update("Server Status: [bold yellow]Starting...[/bold yellow]")
            log_widget.write(f"[yellow]{message.message}[/yellow]")
        elif message.status == "started":
            status_widget.update("Server Status: [bold green]Running[/bold green]")
            log_widget.write(f"[green]{message.message}[/green]")
        elif message.status == "stopped":
            status_widget.update("Server Status: [bold red]Stopped[/bold red]")
            log_widget.write(f"[red]{message.message}[/red]")
            self.query_one("#start_dav_server", Button).disabled = False
            self.query_one("#stop_dav_server", Button).disabled = True
        elif message.status == "error":
            status_widget.update("Server Status: [bold red]Error[/bold red]")
            log_widget.write(f"[bold red]{message.message}[/bold red]")
            self.query_one("#start_dav_server", Button).disabled = False
            self.query_one("#stop_dav_server", Button).disabled = True

    def action_pop_screen(self) -> None:
        if self.app.dav_server_instance:
            self.app.notify("Stopping WebDAV server before leaving screen.", severity="warning")
            self.app.dav_server_instance.server.stop()
            self.app.dav_server_instance = None
        self.app.pop_screen()


class EWTApp(App[None]):
    CSS_PATH = "ewt_tui.tcss"
    SCREENS = {"main_menu": MainMenuScreen}
    target_config: TargetConfig = TargetConfig()
    selected_tests: list[str] = []
    dav_server_instance: DAVServer | None = None

    def on_mount(self) -> None:
        self.push_screen("main_menu")

    def action_quit_app(self) -> None:
        if self.dav_server_instance:
            self.dav_server_instance.server.stop()
        self.exit()


if __name__ == "__main__":
    app = EWTApp()
    app.run()
