import socket
import time 
from getmac import get_mac_address
from scapy.layers.l2 import Ether , ARP
from scapy.sendrecv import srp
from manuf.manuf import MacParser
from colorama import Fore, Style, init
from scapy.all import IP,ICMP,sr1


init(autoreset=True)


mac_parser=MacParser(update=False)


def get_local_ip():
    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)

    try:
        s.connect(("8.8.8.8",7070))
        return s.getsockname()[0]
    finally:
        s.close()

def get_mac():
    try:
        return get_mac_address()
    except Exception:
        return None
        

def get_subnet(ip):
    sub= ip.split(".")
    sub[3] = "0"
    return ".".join(sub) + "/24"


def arp_scan(subnet):
    packet = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=subnet)

    answered, unanswered = srp(packet, timeout=2, verbose=False)
    devices = []

    for sent, received in answered:
        ip = received.psrc
        mac = received.hwsrc
        devices.append({"ip": ip, "mac": mac})

    def sort_devices_by_ip(device):
        ip_parts = device["ip"].split(".")
        return tuple(int(part) for part in ip_parts)

    devices.sort(key=sort_devices_by_ip)

    return devices


def get_host_name_by_ip(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except:
        return None
    

def get_vendor(mac):
    long_name = mac_parser.get_manuf_long(mac)
    if long_name:
        return long_name
    short = mac_parser.get_manuf(mac)
    if short:
        return short
    return "Unknown"




def print_results(devices, local_ip):
    print(Fore.CYAN + f"{'IP':<15} {'MAC':<18} {'VENDOR':<20} {'HOSTNAME'}")
    print(Fore.CYAN + "-"*70)

    for d in devices:
        ip = d["ip"]
        mac = d["mac"]

        vendor = get_vendor(mac)
        hostname = get_host_name_by_ip(ip) or "-"

        line_color = Fore.WHITE
        tag = ""

        if ip == local_ip:
            line_color = Fore.GREEN
            tag = "  <-- THIS IS ME"

        if vendor == "Unknown":
            line_color = Fore.RED

        print(line_color + f"{ip:<15} {mac:<18} {vendor:<20} {hostname}{tag}")
        

def save_results_to_txt(devices, local_ip, duration):
    with open("results.txt", "w", encoding="utf-8") as f:
        f.write(f"Scan completed: {len(devices)} devices found ({duration:.2f}s)\n\n")
        f.write(f"{'IP':<15} {'MAC':<18} {'VENDOR':<20} {'HOSTNAME'}\n")
        f.write("-"*70 + "\n")

        for d in devices:
            ip = d["ip"]
            mac = d["mac"]
            vendor = get_vendor(mac)
            hostname = get_host_name_by_ip(ip) or "-"

            tag = ""
            if ip == local_ip:
                tag = "  <-- THIS IS ME"

            f.write(f"{ip:<15} {mac:<18} {vendor:<20} {hostname}{tag}\n")


def main():
    local_ip=get_local_ip()
    subnet=get_subnet(local_ip)

    start=time.perf_counter()
    devices=arp_scan(subnet)
    end=time.perf_counter()

    duration=end-start

    print(Style.BRIGHT+ Fore.MAGENTA+ f"\nScan completed: {len(devices)} devices found ({duration:.2f}s)\n")


    print_results(devices,local_ip)

    save_results_to_txt(devices,local_ip,duration)

    print("\n\nResults saved as results.txt")


if __name__=="__main__":

    main()