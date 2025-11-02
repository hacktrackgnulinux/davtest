import logging

logger = logging.getLogger(__name__)

class PayloadMapper:
    """Maps CVEs to the EWT's existing payload generators."""

    def __init__(self):
        self.mapping = {
            'svg': ['svg', 'xss', 'cross-site scripting'],
            'css': ['css', 'style', 'cascade'],
            'url': ['url', 'shortcut', 'rce']
        }

    def map(self, cve_description):
        """
        Map a CVE description to a payload type.

        Args:
            cve_description (str): The CVE description.

        Returns:
            str: The most appropriate payload type, or None if no match is found.
        """
        cve_description = cve_description.lower()
        for payload_type, keywords in self.mapping.items():
            for keyword in keywords:
                if keyword in cve_description:
                    logger.info(f"Mapped CVE to payload type: {payload_type}")
                    return payload_type
        logger.warning("Could not map CVE to a payload type.")
        return None
