import os
import datetime
import logging
import traceback
import json

from payload_generator import PayloadGenerator
from svg_payload_generator import SVGPayloadGenerator
from css_payload_generator import CSSPayloadGenerator
from exploit_payload_generator import ExploitPayloadGenerator
from url_payload_generator import URLPayloadGenerator
from cve_payload_generator import CVEPayloadGenerator
from webdav_client import WebDAVClient

logger = logging.getLogger(__name__)
if not logger.handlers:
    logging.basicConfig(level=logging.INFO, format='%(asctime)s - [%(levelname)s] %(name)s: %(message)s')

class WebDAVSecurityTester:
    """Main application class for orchestrating WebDAV security tests."""

    def __init__(self, config):
        self.config = config
        self.base_output_dir = os.path.abspath(config.get('output_dir', './output'))
        self.payload_output_dir = os.path.join(self.base_output_dir, 'payloads_generated')
        self.report_dir = os.path.abspath(config.get('report_dir', os.path.join(self.base_output_dir, 'reports')))
        os.makedirs(self.payload_output_dir, exist_ok=True)
        os.makedirs(self.report_dir, exist_ok=True)
        self._setup_main_logger()
        self.webdav_client = WebDAVClient(
            config['webdav_url'],
            username=config.get('username'),
            password=config.get('password'),
            timeout=config.get('timeout', 30),
            verify_ssl=config.get('verify_ssl', True)
        )
        generator_config = {'output_dir': self.payload_output_dir}
        self.svg_generator = SVGPayloadGenerator(config=generator_config)
        self.css_generator = CSSPayloadGenerator(config=generator_config)
        self.exploit_generator = ExploitPayloadGenerator(config=generator_config)
        self.url_generator = URLPayloadGenerator(config=generator_config)
        self.cve_generator = CVEPayloadGenerator()
        self.results = []
        logger.info(f"WebDAVSecurityTester initialized for target: {config['webdav_url']}")

    def _setup_main_logger(self):
        app_logger = logging.getLogger('WebDAVSecurityTesterApp')
        if not app_logger.handlers:
            log_file_path = os.path.join(self.base_output_dir, 'enhanced_webdav_tester_app.log')
            fh = logging.FileHandler(log_file_path)
            formatter = logging.Formatter('%(asctime)s - %(name)s - [%(levelname)s] - %(message)s')
            fh.setFormatter(formatter)
            app_logger.addHandler(fh)
            app_logger.setLevel(self.config.get('log_level', logging.INFO))
            app_logger.propagate = False
        self.app_logger = app_logger

    def run_test(self, file_type, payload_name, params=None, remote_target_dir="webdav_security_tests"):
        self.app_logger.info(f"Starting test: FileType='{file_type}', PayloadName='{payload_name}', Params={params}")
        params = params or {}
        result = {'status': 'FAILURE', 'error_message': 'Test did not complete.'}
        try:
            if file_type == 'cve':
                payload_func = self.cve_generator.get_payload_functions().get(payload_name)
                if not payload_func:
                    raise ValueError(f"Unsupported CVE: {payload_name}")
                payload = payload_func(self.config['webdav_url'])
                response = self.webdav_client.make_request(
                    method=payload['method'],
                    remote_path=payload['path'],
                    headers=payload.get('headers', {}),
                    data=payload.get('data')
                )
                status = 'SUCCESS' if response is not None else 'FAILURE'
                error_message = None if status == 'SUCCESS' else "CVE check failed."
                result = {'status': status, 'error_message': error_message}
            else:
                if file_type == 'svg':
                    generator = self.svg_generator
                elif file_type == 'css':
                    generator = self.css_generator
                else:
                    raise ValueError(f"Unsupported file type: {file_type}")

                local_payload_path = generator.generate(payload_name, params)
                filename_only = os.path.basename(local_payload_path)
                remote_path = f"{remote_target_dir}/{file_type}/{payload_name}/{filename_only}"

                upload_success = self.webdav_client.upload_file(local_payload_path, remote_path)
                status = 'SUCCESS' if upload_success else 'FAILURE'
                error_message = None if upload_success else "Upload failed."
                result = {'status': status, 'error_message': error_message}

        except Exception as e:
            self.app_logger.error(f"Error during test {file_type}/{payload_name}: {e}", exc_info=True)
            result = {'status': 'FAILURE', 'error_message': str(e)}

        full_result = {
            'timestamp': datetime.datetime.now().isoformat(),
            'file_type': file_type,
            'payload_name': payload_name,
            'params': params,
            **result
        }
        self.results.append(full_result)
        self.app_logger.info(f"Test completed for {file_type}/{payload_name}. Status: {full_result['status']}")
        return full_result

    def get_all_available_tests(self):
        tests = []
        for pt in self.svg_generator.get_available_payloads(): tests.append(f"svg/{pt}")
        for pt in self.css_generator.get_available_payloads(): tests.append(f"css/{pt}")
        for pt in self.cve_generator.get_payload_functions(): tests.append(f"cve/{pt}")
        return tests

    def generate_report(self):
        """Generates a detailed security report in Markdown format."""
        if not self.results:
            self.app_logger.warning("No test results to generate report.")
            return None

        timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        report_filename = f"report_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.md"
        report_path = os.path.join(self.report_dir, report_filename)

        total_tests = len(self.results)
        success_count = sum(1 for r in self.results if r['status'] == 'SUCCESS')
        failure_count = total_tests - success_count

        report_content = f"""
# WebDAV Security Assessment Report

- **Target URL:** `{self.config['webdav_url']}`
- **Report Generated:** `{timestamp}`

---

## 1. Executive Summary

A total of **{total_tests}** security tests were performed.
- **Successful Exploits / Vulnerabilities Found:** <font color='red'>{success_count}</font>
- **Failed / Not Vulnerable:** <font color='green'>{failure_count}</font>

This report details the findings from the automated security scan. Each test result is documented below.

---

## 2. Detailed Test Results

"""
        for res in self.results:
            status_color = "red" if res['status'] == 'SUCCESS' else "green"
            report_content += f"""
### Test: `{res['file_type']}/{res['payload_name']}`
- **Timestamp:** {res['timestamp']}
- **Status:** <font color='{status_color}'>**{res['status']}**</font>
"""
            if res.get('params'):
                report_content += f"- **Parameters:** `{json.dumps(res['params'])}`\n"
            if res.get('error_message'):
                report_content += f"- **Details:** `{res['error_message']}`\n"
            report_content += "\n---\n"

        report_content += """
## 3. Security Recommendations

Based on common WebDAV security best practices, consider the following actions to mitigate risks:

- **Use Strong Authentication:** Ensure that all access to the WebDAV server requires strong, unique credentials. Avoid default or easily guessable passwords.
- **Implement Principle of Least Privilege:** Users should only have the minimum permissions necessary for their tasks (e.g., read-only access if they do not need to write files).
- **Enable TLS/SSL:** All communication with the WebDAV server should be encrypted using TLS 1.2 or higher to prevent eavesdropping and man-in-the-middle attacks.
- **Regularly Patch and Update:** Keep the WebDAV server software (e.g., Apache, IIS, Nginx) and the underlying operating system patched and up-to-date to protect against known vulnerabilities.
- **Limit Access:** Restrict access to the WebDAV server to trusted IP addresses or networks whenever possible.
- **Monitor and Log Activity:** Implement comprehensive logging to monitor who is accessing the server, what files are being accessed, and from where. Regularly review logs for suspicious activity.

"""
        try:
            with open(report_path, "w", encoding='utf-8') as f:
                f.write(report_content)
            self.app_logger.info(f"Detailed report generated at {report_path}")
            return report_path
        except IOError as e:
            self.app_logger.error(f"Failed to write report to {report_path}: {e}")
            return None

if __name__ == '__main__':
    logging.basicConfig(level=logging.DEBUG)
    config = {'webdav_url': 'http://localhost:8080', 'output_dir': './test_output'}
    tester = WebDAVSecurityTester(config)
    print("Available tests:", tester.get_all_available_tests())
    tester.run_test('cve', 'CVE-2017-7269')
    tester.generate_report()
