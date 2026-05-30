import subprocess
import platform
import argparse
import sys

# Attempt to import Scapy for the active scan feature.
# We use a try-except block so the script doesn't completely crash 
# if you only want to read the local cache and haven't installed Scapy yet.
try:
    from scapy.all import ARP, Ether, srp
    HAS_SCAPY = True
except ImportError:
    HAS_SCAPY = False

def active_scan(target_ip_range):
    """
    Performs an active network scan by sending ARP requests.
    Requires Scapy and usually administrative/root privileges.
    """
    if not HAS_SCAPY:
        print("[!] Error: The 'scapy' library is required for active scanning.")
        print("[*] Install it using: pip install scapy")
        sys.exit(1)

    print(f"[*] Starting active ARP scan on {target_ip_range}...\n")
    
    try:
        # Create ARP request and Ethernet broadcast frames
        arp_request = ARP(pdst=target_ip_range)
        broadcast_frame = Ether(dst="ff:ff:ff:ff:ff:ff")
        packet = broadcast_frame / arp_request
        
        # Send packet and capture responses (timeout prevents hanging)
        answered_list = srp(packet, timeout=2, verbose=False)[0]
        
        print(f"{'IP Address':<20} MAC Address")
        print("-" * 40)
        
        if not answered_list:
            print("No devices found or scan timed out.")
            return

        for sent_packet, received_packet in answered_list:
            print(f"{received_packet.psrc:<20} {received_packet.hwsrc}")
            
    except PermissionError:
        print("[!] Permission Denied: Active ARP scanning usually requires administrator/root privileges.")
        print("[*] Try running the script with 'sudo' (Linux/macOS) or as Administrator (Windows).")
    except Exception as e:
        print(f"[!] An error occurred during the scan: {e}")

def read_local_cache():
    """
    Reads the operating system's local ARP cache passively.
    Does not require external libraries or special privileges.
    """
    print("[*] Fetching local ARP cache...\n")
    current_os = platform.system()
    
    # Set the appropriate command based on the OS
    if current_os == "Windows":
        command = ["arp", "-a"]
    else: # Linux / macOS
        command = ["arp", "-n"]
        
    try:
        result = subprocess.run(command, capture_output=True, text=True, check=True)
        print(result.stdout)
    except subprocess.CalledProcessError as e:
        print(f"[!] Failed to execute ARP command: {e}")
    except FileNotFoundError:
        print("[!] The 'arp' command was not found on this system.")

def main():
    # Set up the argument parser for the command line
    parser = argparse.ArgumentParser(
        description="A simple Python tool for active ARP scanning and passive cache reading.",
        epilog="Example: python arp_tool.py --scan 192.168.1.1/24"
    )
    
    # Add mutually exclusive group so you can't run both at the exact same time
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("-c", "--cache", action="store_true", help="Read the local ARP cache passively")
    group.add_argument("-s", "--scan", metavar="IP_RANGE", help="Perform an active ARP scan on a target subnet (e.g., 192.168.1.0/24)")

    args = parser.parse_args()

    if args.cache:
        read_local_cache()
    elif args.scan:
        active_scan(args.scan)

if __name__ == "__main__":
    main()
