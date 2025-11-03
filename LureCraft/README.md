# LureCraft

LureCraft is an OSINT-driven Phishing and Dropper Framework.

## Description

This project is designed to assist with offensive security engagements by automating the process of gathering intelligence on a target organization and using that intelligence to craft and deliver convincing phishing lures.

## Core Components (MVP)

*   **OSINT Engine:** A tool to parse large datasets (e.g., LinkedIn data) to identify potential targets within a specific company.
*   **Payload Server:** A simple web server to host payloads and log download attempts.

## Setup

1.  **Install Dependencies:**
    ```bash
    python3 -m venv venv
    source venv/bin/activate
    pip install -r requirements.txt
    ```

## Usage

### 1. OSINT Engine (`linkedin_parser.py`)

This script parses a large JSON file containing LinkedIn data to find employees of a specific company. It uses a streaming parser, so it can handle files of any size with minimal memory usage.

**Arguments:**

*   `--data-file`: Path to the large LinkedIn JSON data file.
*   `--company`: Name of the target company to filter by.
*   `--output-file`: Path for the resulting CSV file.

**Example:**

```bash
python linkedin_parser.py --data-file /path/to/your/linkedin_data.json --company "CyberCorp" --output-file cybercorp_employees.csv
```
This will produce a `cybercorp_employees.csv` file containing the names and job titles of all employees whose company name includes "CyberCorp".

### 2. Payload Server (`payload_server.py`)

This is a simple Flask-based web server that serves files from a `payloads/` directory and logs all download attempts.

**Setup:**

1.  Create a directory named `payloads` in the `LureCraft` project root.
2.  Place any files you want to serve (e.g., `malicious.url`, `payload.exe`) inside this directory.

**Running the Server:**

```bash
python payload_server.py
```
The server will start on `0.0.0.0:8080` by default.

**Accessing a Payload:**

You can download a payload by navigating to `http://<server_ip>:8080/download/<filename>`.

**Example:**

```bash
# From another machine
curl http://192.168.1.10:8080/download/test_payload.txt
```

All download attempts are logged to `payload_server.log` and printed to the console.
