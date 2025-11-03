from flask import Flask, jsonify, request
import threading
import json

from LureCraft.snare.snare import Snare
from LureCraft.lateral_movement.scanner import NetworkScanner
from LureCraft.lateral_movement.artifact_finder import ArtifactFinder

app = Flask(__name__)

def run_in_background(target, *args, **kwargs):
    """Helper to run a function in a background thread."""
    thread = threading.Thread(target=target, args=args, kwargs=kwargs)
    thread.daemon = True
    thread.start()
    return thread

@app.route('/commands/run_snare', methods=['POST'])
def run_snare():
    """Endpoint to run the Snare module."""
    # This is a simplified implementation. A real agent would handle job control.
    snare = Snare(dev_mode=True) # Assuming dev_mode for testing
    snare.run_checks()
    return jsonify(json.loads(snare.to_json()))

@app.route('/commands/scan_network', methods=['POST'])
def scan_network():
    """Endpoint to run the network scanner."""
    data = request.get_json()
    if not data or 'subnet' not in data:
        return jsonify({"error": "Subnet not provided"}), 400

    scanner = NetworkScanner()
    results = scanner.scan_subnet(data['subnet'])
    return jsonify(results)

@app.route('/commands/find_artifacts', methods=['POST'])
def find_artifacts():
    """Endpoint to run the artifact finder."""
    finder = ArtifactFinder()
    finder.find_all()
    return jsonify(json.loads(finder.to_json()))

def start_agent(host='0.0.0.0', port=8888):
    """Starts the C2 agent server."""
    print(f"[*] Starting C2 agent on http://{host}:{port}")
    app.run(host=host, port=port)

if __name__ == '__main__':
    start_agent()
