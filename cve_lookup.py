import requests
import logging

logger = logging.getLogger(__name__)

class CVELookup:
    """A class to look up CVEs using the NVD API."""

    def __init__(self):
        self.base_url = "https://services.nvd.nist.gov/rest/json/cves/2.0"

    def search(self, keyword):
        """
        Search for CVEs using a keyword.

        Args:
            keyword (str): The keyword to search for.

        Returns:
            dict: The CVE search results.
        """
        params = {'keywordSearch': keyword}
        try:
            response = requests.get(self.base_url, params=params)
            response.raise_for_status()
            return response.json()
        except requests.exceptions.RequestException as e:
            logger.error(f"CVE lookup failed: {e}")
            return None
