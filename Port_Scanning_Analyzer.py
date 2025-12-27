#!/usr/bin/env python3
"""
Port Scanning Analyzer
Identifies open ports and common services on target hosts
Simulates TCP SYN and UDP scanning behaviors
"""

import socket
import concurrent.futures
from typing import List, Dict, Tuple
import time
from dataclasses import dataclass
from enum import Enum

class ScanType(Enum):
    TCP_SYN = "TCP SYN"
    UDP = "UDP"

@dataclass
class PortResult:
    port: int
    state: str
    service: str
    protocol: str

# Common port to service mapping
COMMON_SERVICES = {
    20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp",
    53: "dns", 67: "dhcp", 68: "dhcp", 69: "tftp", 80: "http",
    110: "pop3", 123: "ntp", 135: "msrpc", 139: "netbios-ssn",
    143: "imap", 161: "snmp", 162: "snmptrap", 389: "ldap",
    443: "https", 445: "microsoft-ds", 465: "smtps", 514: "syslog",
    587: "submission", 636: "ldaps", 993: "imaps", 995: "pop3s",
    1433: "ms-sql-s", 1521: "oracle", 3306: "mysql", 3389: "ms-wbt-server",
    5432: "postgresql", 5900: "vnc", 6379: "redis", 8080: "http-proxy",
    8443: "https-alt", 27017: "mongodb"
}

# Top 100 most common ports (simplified list)
TOP_100_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995,
    1723, 3306, 3389, 5900, 8080, 8443, 20, 69, 161, 162, 389, 636, 514,
    873, 902, 1433, 1521, 2049, 2121, 3268, 5432, 5631, 5800, 6000, 6001,
    8000, 8008, 8009, 8081, 9100, 9999, 27017, 49152, 49153, 49154
]

class PortScanner:
    def __init__(self, timeout: float = 1.0, max_workers: int = 50):
        self.timeout = timeout
        self.max_workers = max_workers
        self.results: Dict[str, List[PortResult]] = {}
    
    def tcp_syn_scan(self, host: str, port: int) -> PortResult:
        """
        Simulate TCP SYN scan (connect scan in practice)
        Real SYN scan requires raw sockets and root privileges
        """
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            result = sock.connect_ex((host, port))
            sock.close()
            
            if result == 0:
                service = COMMON_SERVICES.get(port, "unknown")
                return PortResult(port, "open", service, "tcp")
            else:
                return PortResult(port, "closed", "", "tcp")
        except socket.gaierror:
            return PortResult(port, "error", "DNS resolution failed", "tcp")
        except socket.timeout:
            return PortResult(port, "filtered", "timeout", "tcp")
        except Exception as e:
            return PortResult(port, "error", str(e), "tcp")
    
    def udp_scan(self, host: str, port: int) -> PortResult:
        """
        Simulate UDP scan
        UDP scanning is unreliable without ICMP port unreachable messages
        """
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(self.timeout)
            
            # Send empty UDP packet
            sock.sendto(b'', (host, port))
            
            try:
                data, addr = sock.recvfrom(1024)
                service = COMMON_SERVICES.get(port, "unknown")
                sock.close()
                return PortResult(port, "open", service, "udp")
            except socket.timeout:
                # No response could mean open|filtered
                service = COMMON_SERVICES.get(port, "unknown")
                sock.close()
                return PortResult(port, "open|filtered", service, "udp")
        except Exception as e:
            return PortResult(port, "error", str(e), "udp")
    
    def scan_port(self, host: str, port: int, scan_type: ScanType) -> PortResult:
        """Scan a single port"""
        if scan_type == ScanType.TCP_SYN:
            return self.tcp_syn_scan(host, port)
        else:
            return self.udp_scan(host, port)
    
    def scan_host(self, host: str, ports: List[int], scan_type: ScanType) -> List[PortResult]:
        """Scan multiple ports on a host using thread pool"""
        print(f"\n[*] Scanning {host} with {scan_type.value} scan...")
        print(f"[*] Scanning {len(ports)} ports...")
        
        results = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            future_to_port = {
                executor.submit(self.scan_port, host, port, scan_type): port 
                for port in ports
            }
            
            for future in concurrent.futures.as_completed(future_to_port):
                result = future.result()
                if result.state in ["open", "open|filtered"]:
                    results.append(result)
        
        return sorted(results, key=lambda x: x.port)
    
    def compare_scans(self, host: str, tcp_ports: List[int], udp_ports: List[int]):
        """Compare TCP and UDP scans"""
        print(f"\n{'='*80}")
        print(f"PORT SCANNING ANALYSIS FOR: {host}")
        print(f"{'='*80}")
        
        # TCP SYN Scan
        start = time.time()
        tcp_results = self.scan_host(host, tcp_ports, ScanType.TCP_SYN)
        tcp_time = time.time() - start
        
        # UDP Scan
        start = time.time()
        udp_results = self.scan_host(host, udp_ports, ScanType.UDP)
        udp_time = time.time() - start
        
        # Store results
        self.results[host] = tcp_results + udp_results
        
        # Display results
        print(f"\n{'='*80}")
        print(f"RESULTS FOR {host}")
        print(f"{'='*80}")
        
        print(f"\n[TCP SYN SCAN] - {len(tcp_results)} open ports found ({tcp_time:.2f}s)")
        if tcp_results:
            print(f"\n{'PORT':<8} {'STATE':<15} {'SERVICE':<20} {'PROTOCOL':<10}")
            print("-" * 80)
            for result in tcp_results:
                print(f"{result.port:<8} {result.state:<15} {result.service:<20} {result.protocol:<10}")
        else:
            print("No open TCP ports found.")
        
        print(f"\n[UDP SCAN] - {len(udp_results)} open/filtered ports found ({udp_time:.2f}s)")
        if udp_results:
            print(f"\n{'PORT':<8} {'STATE':<15} {'SERVICE':<20} {'PROTOCOL':<10}")
            print("-" * 80)
            for result in udp_results:
                print(f"{result.port:<8} {result.state:<15} {result.service:<20} {result.protocol:<10}")
        else:
            print("No open/filtered UDP ports found.")
    
    def generate_report(self):
        """Generate comprehensive report table"""
        print(f"\n{'='*80}")
        print("COMPREHENSIVE PORT SCAN REPORT")
        print(f"{'='*80}\n")
        
        for host, results in self.results.items():
            print(f"\nHost: {host}")
            print(f"Total open/filtered ports: {len(results)}")
            print(f"\n{'PORT':<8} {'PROTOCOL':<10} {'STATE':<15} {'SERVICE':<20}")
            print("-" * 80)
            
            for result in results:
                print(f"{result.port:<8} {result.protocol:<10} {result.state:<15} {result.service:<20}")
            
            # Group by service
            services = {}
            for result in results:
                if result.service not in services:
                    services[result.service] = []
                services[result.service].append(result.port)
            
            print(f"\n[SERVICE SUMMARY]")
            for service, ports in sorted(services.items()):
                port_list = ", ".join(map(str, ports))
                print(f"  {service:<20} → {port_list}")


def main():
    """Main execution"""
    print("PORT SCANNING ANALYZER")
    print("=" * 80)
    
    # Configuration
    target_host = input("Enter target host (e.g., scanme.nmap.org, localhost): ").strip()
    
    if not target_host:
        target_host = "localhost"
    
    print("\nScan options:")
    print("1. Top 50 ports (quick scan)")
    print("2. Top 100 ports (common ports)")
    print("3. Custom port range")
    
    choice = input("Select option (1-3): ").strip()
    
    scanner = PortScanner(timeout=1.0, max_workers=50)
    
    if choice == "1":
        tcp_ports = TOP_100_PORTS[:50]
        udp_ports = [53, 67, 68, 69, 123, 161, 162, 514]
    elif choice == "2":
        tcp_ports = TOP_100_PORTS
        udp_ports = [53, 67, 68, 69, 123, 161, 162, 514, 520, 1900]
    elif choice == "3":
        start = int(input("Start port: "))
        end = int(input("End port: "))
        tcp_ports = list(range(start, end + 1))
        udp_ports = []
    else:
        print("Invalid choice, using top 50 ports")
        tcp_ports = TOP_100_PORTS[:50]
        udp_ports = [53, 67, 68, 69, 123, 161, 162, 514]
    
    print(f"\n[*] Starting scan of {target_host}")
    print(f"[*] TCP ports: {len(tcp_ports)}, UDP ports: {len(udp_ports)}")
    
    start_time = time.time()
    scanner.compare_scans(target_host, tcp_ports, udp_ports)
    total_time = time.time() - start_time
    
    scanner.generate_report()
    
    print(f"\n{'='*80}")
    print(f"[*] Scan completed in {total_time:.2f} seconds")
    print(f"{'='*80}\n")
    
    # Analysis notes
    print("\n[ANALYSIS NOTES]")
    print("- TCP SYN scan: Uses connect() method (full TCP handshake)")
    print("- Real SYN scan requires raw sockets and elevated privileges")
    print("- UDP scan: Unreliable without ICMP responses (shows open|filtered)")
    print("- Firewalls may drop packets causing 'filtered' or 'timeout' states")
    print("- Full port scan (1-65535) would take significantly longer")
    print("- Service detection is based on standard port assignments")


if __name__ == "__main__":
    main()