import argparse
import sys
import logging
import random
import string
import time

from impacket.dcerpc.v5.dcomrt import DCOMConnection, NULL
from impacket.dcerpc.v5.dcom import wmi
from impacket import smbconnection

class WMIEXEC:
    def __init__(self, command, username, password, domain, hashes, target, share='ADMIN$'):
        self.__command = command
        self.__username = username
        self.__password = password
        self.__domain = domain
        self.__lmhash, self.__nthash = ('', '')
        if hashes:
            self.__lmhash, self.__nthash = hashes.split(':')
        self.__target = target
        self.__share = share
        self.__output_filename = ''.join(random.choice(string.ascii_letters + string.digits) for _ in range(8)) + '.txt'
        self.__smb_connection = None

    def __get_output_remote(self):
        try:
            self.__smb_connection = smbconnection.SMBConnection(self.__target, self.__target, sess_port=445)
            self.__smb_connection.login(self.__username, self.__password, self.__domain, self.__lmhash, self.__nthash)

            print(f"[*] Reading output from \\\\{self.__target}\\{self.__share}\\{self.__output_filename}")

            output_buffer = []
            fh = self.__smb_connection.get_file(self.__share, self.__output_filename, callback=output_buffer.append)

            print("[+] Command output:")
            print(b"".join(output_buffer).decode('utf-8', errors='ignore'))

        except Exception as e:
            logging.error(f"Error reading output file: {str(e)}")
        finally:
            if self.__smb_connection:
                print(f"[*] Deleting temporary file \\\\{self.__target}\\{self.__share}\\{self.__output_filename}")
                self.__smb_connection.delete_file(self.__share, self.__output_filename)

    def set_command(self, command):
        self.__command = command

    def run(self):
        dcom = DCOMConnection(self.__target, self.__username, self.__password, self.__domain, self.__lmhash, self.__nthash, oxidResolver=True)
        try:
            iInterface = dcom.get_dcom_interface(wmi.CLSID_WbemLevel1Login)
            iWbemLevel1Login = wmi.IWbemLevel1Login(iInterface)
            iWbemServices = iWbemLevel1Login.NTLMLogin('//./root/cimv2', NULL, NULL)
            iWbemLevel1Login.RemRelease()

            win32Process, _ = iWbemServices.GetObject('Win32_Process')

            # Redirect output to a temporary file on the ADMIN$ share
            redirected_command = f"cmd.exe /C {self.__command} > \\\\127.0.0.1\\{self.__share}\\{self.__output_filename} 2>&1"

            print(f"[*] Executing command: {self.__command}")
            return_value = win32Process.Create(redirected_command, None, None)

            if return_value[0] == 0:
                print(f"[+] Command executed successfully. Process ID: {return_value[1]}")
                time.sleep(2) # Give the command time to execute and write output
                self.__get_output_remote()
            else:
                print(f"[-] Failed to execute command. Error code: {return_value[0]}")

        except Exception as e:
            logging.error(str(e))
        finally:
            dcom.disconnect()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description="Execute commands on a remote machine using WMI.")
    parser.add_argument('target', help="Target IP address or hostname")
    parser.add_argument('-u', '--username', required=True, help="Username for authentication (e.g., domain\\user)")
    parser.add_argument('-p', '--password', help="Password for authentication")
    parser.add_argument('-H', '--hashes', help="NTLM hashes for authentication (lmhash:nthash)")
    parser.add_argument('command', help="Command to execute on the target")
    args = parser.parse_args()

    if not args.password and not args.hashes:
        print("[-] Either password or hashes must be provided.", file=sys.stderr)
        sys.exit(1)

    domain = ''
    username = args.username
    if '\\' in args.username:
        domain, username = args.username.split('\\', 1)

    executor = WMIEXEC(args.command, username, args.password, domain, args.hashes, args.target)
    executor.run()
