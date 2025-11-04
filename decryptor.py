import argparse
from ransomware_simulator import RansomwareSimulator

def main():
    """
    Main entry point for the decryptor tool.
    """
    parser = argparse.ArgumentParser(
        description="Decryptor Tool for Ransomware Simulation",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
This tool restores files that were 'encrypted' by the ransomware simulator.
It uses the same hardcoded key to reverse the XOR cipher and removes the ransom notes.
Run this tool on an affected machine to clean up after a training exercise.
"""
    )
    parser.add_argument("directory", help="The directory to start the decryption process from.")
    args = parser.parse_args()

    print("[+] Initializing decryptor...")
    simulator = RansomwareSimulator()

    simulator.crypt_directory(args.directory, decrypt=True)

    print("\n[+] Decryption complete.")
    print("[*] All targeted files should now be restored.")

if __name__ == "__main__":
    main()
