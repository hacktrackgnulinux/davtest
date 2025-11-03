from flask import Flask, jsonify, request
import threading
import json
from waitress import serve
from functools import wraps
import ssl
import os
import sys
import subprocess
import platform

from LureCraft.snare.snare import Snare
from LureCraft.lateral_movement.scanner import NetworkScanner
from LureCraft.lateral_movement.artifact_finder import ArtifactFinder

app = Flask(__name__)

# This would be a secret token configured on the agent
C2_TOKEN = "your-secret-token"

def token_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        token = None
        if 'Authorization' in request.headers:
            token = request.headers['Authorization'].replace('Bearer ', '')

        if not token or token != C2_TOKEN:
            return jsonify({'message': 'Token is missing or invalid!'}), 401

        return f(*args, **kwargs)
    return decorated

def run_in_background(target, *args, **kwargs):
    """Helper to run a function in a background thread."""
    thread = threading.Thread(target=target, args=args, kwargs=kwargs)
    thread.daemon = True
    thread.start()
    return thread

@app.route('/commands/run_snare', methods=['POST'])
@token_required
def run_snare():
    """Endpoint to run the Snare module."""
    snare = Snare(dev_mode=True)
def run_snare():
    """Endpoint to run the Snare module."""
    # This is a simplified implementation. A real agent would handle job control.
    snare = Snare(dev_mode=True) # Assuming dev_mode for testing
    snare.run_checks()
    return jsonify(json.loads(snare.to_json()))

@app.route('/commands/scan_network', methods=['POST'])
@token_required
def scan_network():
    """Endpoint to run the network scanner."""
    data = request.get_json()
    if not data or 'subnet' not in data:
        return jsonify({"error": "Subnet not provided"}), 400

    scanner = NetworkScanner()
    results = scanner.scan_subnet(data['subnet'])
    return jsonify(results)

@app.route('/commands/find_artifacts', methods=['POST'])
@token_required
def find_artifacts():
    """Endpoint to run the artifact finder."""
    finder = ArtifactFinder()
    finder.find_all()
    return jsonify(json.loads(finder.to_json()))

@app.route('/c2/shutdown', methods=['POST'])
@token_required
def shutdown():
    """Endpoint to shut down the agent."""
    def do_shutdown():
        # This is a simplified shutdown. A real agent might need to clean up resources.
        print("[!] Agent shutting down...")
        os._exit(0)

    # Use a thread to avoid blocking the response
    threading.Thread(target=do_shutdown).start()
    return jsonify({"message": "Agent shutdown initiated."})
@app.route('/c2/migrate', methods=['POST'])
@token_required
def migrate_c2():
    """Endpoint to migrate the C2 server to a new host and port."""
    data = request.get_json()
    new_host = data.get('host')
    new_port = data.get('port')

    if not new_host or not new_port:
        return jsonify({"error": "New host and port are required for migration"}), 400

    def shutdown_and_restart():
        print(f"[*] Migrating C2 to {new_host}:{new_port}...")

        # Build the command to restart the agent
        new_args = [sys.executable] + sys.argv + ['--host', new_host, '--port', str(new_port)]

        if platform.system() == "Windows":
            # On Windows, use subprocess.Popen with DETACHED_PROCESS
            subprocess.Popen(new_args, creationflags=subprocess.DETACHED_PROCESS, close_fds=True)
        else:
            # On Unix-like systems, os.execl is a good choice
            os.execl(sys.executable, *new_args)

    # Use a thread to avoid blocking the response
    threading.Thread(target=shutdown_and_restart).start()

    return jsonify({"message": f"C2 migration initiated to {new_host}:{new_port}"})

def start_agent(host='0.0.0.0', port=8888, token=None, use_tls=False):
    """Starts the C2 agent server using Waitress with optional TLS."""
    global C2_TOKEN
    if token:
        C2_TOKEN = token

    protocol = "https" if use_tls else "http"
    print(f"[*] Starting C2 agent on {protocol}://{host}:{port}")

    if use_tls:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain('cert.pem', 'key.pem')
        serve(app, host=host, port=port, ssl_context=context)
    else:
        serve(app, host=host, port=port)

if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser(description="C2 Agent")
    parser.add_argument('--host', default='0.0.0.0', help='Host to bind the agent to.')
    parser.add_argument('--port', type=int, default=8888, help='Port to run the agent on.')
    parser.add_argument('--token', default='your-secret-token', help='Authentication token for the C2.')
    parser.add_argument('--tls', action='store_true', help='Enable TLS for the C2 server.')
    args = parser.parse_args()

    start_agent(host=args.host, port=args.port, token=args.token, use_tls=args.tls)
def start_agent(host='0.0.0.0', port=8888):
    """Starts the C2 agent server."""
    print(f"[*] Starting C2 agent on http://{host}:{port}")
    app.run(host=host, port=port)

if __name__ == '__main__':
    start_agent()
