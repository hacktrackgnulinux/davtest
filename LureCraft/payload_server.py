from flask import Flask, request, send_from_directory, abort
import logging
import os

# --- Configuration ---
PAYLOADS_DIR = 'payloads'
LOG_FILE = 'payload_server.log'
HOST = '0.0.0.0'
PORT = 8080
# ---------------------

app = Flask(__name__)

# --- Logging Setup ---
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(message)s',
    handlers=[
        logging.FileHandler(LOG_FILE),
        logging.StreamHandler()
    ]
)
# ---------------------

@app.route('/download/<path:filename>')
def download_file(filename):
    """
    Serves a file from the PAYLOADS_DIR and logs the request.
    """
    # Log the request details
    log_message = (
        f"Request for '{filename}' from IP: {request.remote_addr} "
        f"- User-Agent: {request.headers.get('User-Agent')}"
    )
    logging.info(log_message)

    try:
        # Securely send the file from the specified directory
        return send_from_directory(
            PAYLOADS_DIR,
            filename,
            as_attachment=True  # This prompts the user to download the file
        )
    except FileNotFoundError:
        logging.warning(f"File not found: {filename}")
        abort(404)
    except Exception as e:
        logging.error(f"Server error while serving {filename}: {e}")
        abort(500)

@app.route('/')
def index():
    """
    A simple index page to confirm the server is running.
    """
    logging.info(f"Index page accessed from IP: {request.remote_addr}")
    return "LureCraft Payload Server is running."

if __name__ == '__main__':
    if not os.path.exists(PAYLOADS_DIR):
        print(f"[!] Payloads directory '{PAYLOADS_DIR}' not found. Please create it.")
    else:
        print(f"[+] LureCraft Payload Server starting...")
        print(f"[+] Serving files from: {os.path.abspath(PAYLOADS_DIR)}")
        print(f"[+] Logging to: {LOG_FILE} and console")
        print(f"[+] Server running at http://{HOST}:{PORT}")
        app.run(host=HOST, port=PORT)
