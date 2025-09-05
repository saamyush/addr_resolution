import socket
from datetime import datetime
from scapy.all import ARP, Ether, srp
from tqdm import tqdm
from mac_vendor_lookup import MacLookup
import netifaces
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich import print
from time import sleep
import pyfiglet

console = Console()

def show_banner():
    """Display startup banner."""
    banner_text = pyfiglet.figlet_format("ARP Scanner")
    console.print(f"[bold cyan]{banner_text}[/bold cyan]")
    console.print("[bold green]Starting network scan...[/bold green]\n")
    sleep(2)  # Pause so user can see the banner

def get_local_subnet():
    """Auto-detect the subnet of the active network interface."""
    try:
        iface = netifaces.gateways()['default'][netifaces.AF_INET][1]
        ip_info = netifaces.ifaddresses(iface)[netifaces.AF_INET][0]
        ip = ip_info['addr']
        return f"{ip.rsplit('.', 1)[0]}.0/24"
    except Exception:
        console.print("[bold red][!] Could not auto-detect subnet, using fallback 192.168.1.0/24[/bold red]")
        return "192.168.1.0/24"

def scan_network(network):
    """Perform ARP scan on the given subnet."""
    arp = ARP(pdst=network)
    ether = Ether(dst="ff:ff:ff:ff:ff:ff")
    packet = ether / arp

    console.print(f"[bold green][+] Scanning subnet: {network}[/bold green]")
    result = srp(packet, timeout=2, verbose=0)[0]

    devices = []
    for sent, received in tqdm(result, desc="Scanning devices", unit="device"):
        device = {
            'ip': received.psrc,
            'mac': received.hwsrc,
        }

        # Hostname
        try:
            device['hostname'] = socket.gethostbyaddr(received.psrc)[0]
        except socket.herror:
            device['hostname'] = "Unknown"

        # Vendor
        try:
            device['vendor'] = MacLookup().lookup(received.hwsrc)
        except Exception:
            device['vendor'] = "Unknown"

        devices.append(device)

    return devices

def display_devices(devices):
    """Display devices in a rich table in terminal."""
    if not devices:
        console.print(Panel("[bold red]No devices found in the network[/bold red]"))
        return

    table = Table(title="Devices Detected in Network", show_lines=True)
    table.add_column("IP", style="cyan", justify="center")
    table.add_column("MAC", style="magenta", justify="center")
    table.add_column("Hostname", style="green", justify="center")
    table.add_column("Vendor", style="yellow", justify="center")

    for d in devices:
        table.add_row(d['ip'], d['mac'], d['hostname'], d['vendor'])

    console.print(table)

if __name__ == "__main__":
    show_banner()
    network = get_local_subnet()
    devices = scan_network(network)
    display_devices(devices)
