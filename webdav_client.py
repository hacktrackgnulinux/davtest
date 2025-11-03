import os
import logging
import requests
from requests.auth import HTTPBasicAuth
import time
import uuid

logger = logging.getLogger(__name__)
if not logger.handlers:
    logging.basicConfig(level=logging.INFO, format='%(asctime)s - [%(levelname)s] %(name)s: %(message)s')

class WebDAVClient:
    """Client for interacting with WebDAV servers."""

    def __init__(self, base_url, username=None, password=None, timeout=30, verify_ssl=True):
        self.base_url = base_url.rstrip('/')
        self.timeout = timeout
        self.session = requests.Session()
        if username and password:
            self.session.auth = HTTPBasicAuth(username, password)
        self.session.verify = verify_ssl
        self.session.headers.update({'User-Agent': 'EnhancedWebDAVSecurityTester/1.0.0'})
        logger.info(f"WebDAVClient initialized for target: {self.base_url}")
        if not verify_ssl:
            logger.warning("SSL certificate verification is disabled.")
            requests.packages.urllib3.disable_warnings(requests.packages.urllib3.exceptions.InsecureRequestWarning)

    def _construct_url(self, remote_path):
        return f"{self.base_url}/{remote_path.lstrip('/')}"

    def make_request(self, method, remote_path, **kwargs):
        url = self._construct_url(remote_path)
        logger.debug(f"Making {method} request to {url}")
        try:
            response = self.session.request(method, url, timeout=self.timeout, **kwargs)
            response.raise_for_status()
            return response
        except requests.exceptions.HTTPError as e:
            logger.error(f"HTTP Error for {method} {url}: {e.response.status_code} {e.response.reason}")
        except requests.exceptions.ConnectionError as e:
            logger.error(f"Connection Error for {method} {url}: {e}")
        except requests.exceptions.Timeout as e:
            logger.error(f"Timeout for {method} {url}: {e}")
        except requests.exceptions.RequestException as e:
            logger.error(f"Request Exception for {method} {url}: {e}")
        return None

    def list_directory(self, remote_path='/', depth='1'):
        headers = {'Depth': depth, 'Content-Type': 'application/xml; charset="utf-8"'}
        propfind_body = """<?xml version="1.0" encoding="utf-8" ?>
<D:propfind xmlns:D="DAV:"><D:prop><D:displayname/>
<D:resourcetype/><D:getcontentlength/><D:getlastmodified/></D:prop></D:propfind>"""
        response = self.make_request('PROPFIND', remote_path, headers=headers, data=propfind_body.encode('utf-8'))
        return response.text if response is not None and response.status_code == 207 else None

    def upload_file(self, local_path, remote_path):
        if not os.path.exists(local_path) or not os.path.isfile(local_path):
            logger.error(f"Local file not found or is not a file: {local_path}")
            return False
        with open(local_path, 'rb') as f:
            content = f.read()
        response = self.make_request('PUT', remote_path, data=content)
        return response is not None and response.status_code in [200, 201, 204]

    def download_file(self, remote_path, local_save_path=None):
        response = self.make_request('GET', remote_path)
        if response is None:
            return None
        if local_save_path:
            try:
                os.makedirs(os.path.dirname(local_save_path), exist_ok=True)
                with open(local_save_path, 'wb') as f:
                    f.write(response.content)
                logger.info(f"File content saved to '{local_save_path}'")
            except IOError as e:
                logger.error(f"IOError saving downloaded file to '{local_save_path}': {e}")
        return response.content

    def delete_file(self, remote_path):
        response = self.make_request('DELETE', remote_path)
        return response is not None and response.status_code in [200, 202, 204]

if __name__ == '__main__':
    logging.basicConfig(level=logging.DEBUG)
    TEST_WEBDAV_URL = os.environ.get("TEST_WEBDAV_URL")
    if not TEST_WEBDAV_URL:
        logger.warning("TEST_WEBDAV_URL environment variable not set. Skipping live tests.")
    else:
        client = WebDAVClient(TEST_WEBDAV_URL)
        test_dir = "webdav_client_test_files"
        os.makedirs(test_dir, exist_ok=True)
        test_file = os.path.join(test_dir, "test.txt")
        with open(test_file, "w") as f:
            f.write("test")

        remote_path = f"test_dir_{uuid.uuid4().hex[:6]}/test_file.txt"

        if client.upload_file(test_file, remote_path):
            logger.info("Upload successful")
            content = client.download_file(remote_path)
            if content:
                logger.info(f"Downloaded content: {content.decode()}")
            if client.delete_file(remote_path.split('/')[0]):
                logger.info("Cleanup successful")

        import shutil
        shutil.rmtree(test_dir)
