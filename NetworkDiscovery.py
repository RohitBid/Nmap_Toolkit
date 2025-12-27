#!/usr/bin/env python3
"""
Network Discovery Tool
Discovers live hosts in a subnet using nmap and generates comprehensive reports
"""

import subprocess
import argparse
import sys
import os
from datetime import datetime
import json
import xml.etree.ElementTree as ET

class NetworkDiscovery:
    def __init__(self, target, output_dir="scan_results"):
        self.target = target
        self.output_dir = output_dir
        self.timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        self.base_filename = f"{output_dir}/scan_{self.timestamp}"
        
        # Create output directory if it doesn't exist
        os.makedirs(output_dir, exist_ok=True)
    
    def check_nmap(self):
        """Check if nmap is installed"""
        try:
            subprocess.run(['nmap', '--version'], 
                         capture_output=True, 
                         check=True)
            return True
        except (subprocess.CalledProcessError, FileNotFoundError):
            print("[ERROR] nmap is not installed or not in PATH")
            print("Install with: sudo apt-get install nmap (Linux) or brew install nmap (macOS)")
            return False
    
    def run_discovery_scan(self):
        """Run nmap host discovery scan with multiple techniques"""
        print(f"[*] Starting network discovery scan on {self.target}")
        print(f"[*] Timestamp: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"[*] Output files: {self.base_filename}.*")
        print()
        
        # Build nmap command
        # -sn: Ping scan (no port scan)
        # -PE: ICMP echo request
        # -PR: ARP ping (for local network)
        # -O: OS detection (requires sudo)
        # --osscan-guess: Aggressive OS guessing
        # -oA: Output in all formats (normal, XML, grepable)
        # -oX: XML output
        # --webxml: Reference to nmap XSL stylesheet
        
        cmd = [
            'nmap',
            '-sn',           # Host discovery only
            '-PE',           # ICMP Echo request
            '-PR',           # ARP ping for local networks
            '--osscan-guess', # Aggressive OS guessing
            '-v',            # Verbose output
            '-oA', self.base_filename,  # Output all formats
            self.target
        ]
        
        # Check if running as root for OS detection
        if os.geteuid() == 0:
            cmd.insert(2, '-O')  # Add OS detection if root
            print("[*] Running with root privileges - OS detection enabled")
        else:
            print("[*] Running without root privileges - OS detection disabled")
            print("[*] Run with sudo for OS detection: sudo python3 script.py")
        
        print(f"[*] Command: {' '.join(cmd)}")
        print()
        
        try:
            # Run nmap scan
            result = subprocess.run(cmd, 
                                  capture_output=True, 
                                  text=True, 
                                  timeout=300)
            
            if result.returncode == 0:
                print("[+] Scan completed successfully!")
                print()
                print(result.stdout)
                return True
            else:
                print(f"[ERROR] Scan failed with return code {result.returncode}")
                print(result.stderr)
                return False
                
        except subprocess.TimeoutExpired:
            print("[ERROR] Scan timed out after 5 minutes")
            return False
        except Exception as e:
            print(f"[ERROR] Scan failed: {e}")
            return False
    
    def parse_xml_results(self):
        """Parse XML output and extract key information"""
        xml_file = f"{self.base_filename}.xml"
        
        if not os.path.exists(xml_file):
            print(f"[WARNING] XML file not found: {xml_file}")
            return None
        
        try:
            tree = ET.parse(xml_file)
            root = tree.getroot()
            
            hosts = []
            for host in root.findall('host'):
                host_info = {}
                
                # Get host status
                status = host.find('status')
                if status is not None:
                    host_info['status'] = status.get('state')
                
                # Get IP address
                address_elem = host.find("address[@addrtype='ipv4']")
                if address_elem is not None:
                    host_info['ip'] = address_elem.get('addr')
                
                # Get MAC address and vendor
                mac_elem = host.find("address[@addrtype='mac']")
                if mac_elem is not None:
                    host_info['mac'] = mac_elem.get('addr')
                    host_info['vendor'] = mac_elem.get('vendor', 'Unknown')
                
                # Get hostname
                hostnames = host.find('hostnames')
                if hostnames is not None:
                    hostname = hostnames.find('hostname')
                    if hostname is not None:
                        host_info['hostname'] = hostname.get('name')
                
                # Get OS detection
                os_elem = host.find('os')
                if os_elem is not None:
                    osmatch = os_elem.find('osmatch')
                    if osmatch is not None:
                        host_info['os'] = osmatch.get('name')
                        host_info['os_accuracy'] = osmatch.get('accuracy')
                
                hosts.append(host_info)
            
            return hosts
            
        except Exception as e:
            print(f"[ERROR] Failed to parse XML: {e}")
            return None
    
    def generate_report(self):
        """Generate a human-readable HTML report"""
        hosts = self.parse_xml_results()
        
        if not hosts:
            print("[WARNING] No hosts found to generate report")
            return
        
        html_file = f"{self.base_filename}_report.html"
        
        html_content = f"""<!DOCTYPE html>
<html>
<head>
    <title>Network Discovery Report</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 20px; background: #f5f5f5; }}
        h1 {{ color: #333; border-bottom: 3px solid #4CAF50; padding-bottom: 10px; }}
        .summary {{ background: white; padding: 20px; border-radius: 5px; margin: 20px 0; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }}
        table {{ width: 100%; border-collapse: collapse; background: white; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }}
        th {{ background: #4CAF50; color: white; padding: 12px; text-align: left; }}
        td {{ padding: 10px; border-bottom: 1px solid #ddd; }}
        tr:hover {{ background: #f5f5f5; }}
        .up {{ color: #4CAF50; font-weight: bold; }}
        .metadata {{ color: #666; font-size: 0.9em; }}
    </style>
</head>
<body>
    <h1>Network Discovery Report</h1>
    <div class="summary">
        <p class="metadata"><strong>Target:</strong> {self.target}</p>
        <p class="metadata"><strong>Scan Date:</strong> {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
        <p class="metadata"><strong>Total Hosts Found:</strong> {len(hosts)}</p>
    </div>
    
    <table>
        <tr>
            <th>Status</th>
            <th>IP Address</th>
            <th>MAC Address</th>
            <th>Vendor</th>
            <th>Hostname</th>
            <th>OS</th>
        </tr>
"""
        
        for host in hosts:
            status = '<span class="up">UP</span>' if host.get('status') == 'up' else host.get('status', 'N/A')
            ip = host.get('ip', 'N/A')
            mac = host.get('mac', 'N/A')
            vendor = host.get('vendor', 'N/A')
            hostname = host.get('hostname', 'N/A')
            os = host.get('os', 'N/A')
            if host.get('os_accuracy'):
                os += f" ({host.get('os_accuracy')}% accuracy)"
            
            html_content += f"""
        <tr>
            <td>{status}</td>
            <td>{ip}</td>
            <td>{mac}</td>
            <td>{vendor}</td>
            <td>{hostname}</td>
            <td>{os}</td>
        </tr>
"""
        
        html_content += """
    </table>
</body>
</html>
"""
        
        with open(html_file, 'w') as f:
            f.write(html_content)
        
        print(f"[+] HTML report generated: {html_file}")
        
        # Also generate JSON report
        json_file = f"{self.base_filename}_report.json"
        with open(json_file, 'w') as f:
            json.dump({
                'scan_info': {
                    'target': self.target,
                    'timestamp': datetime.now().isoformat(),
                    'total_hosts': len(hosts)
                },
                'hosts': hosts
            }, f, indent=2)
        
        print(f"[+] JSON report generated: {json_file}")
        
        # Print summary to console
        print("\n" + "="*70)
        print("DISCOVERY SUMMARY")
        print("="*70)
        print(f"Total hosts discovered: {len(hosts)}")
        print("\nHost Details:")
        for host in hosts:
            print(f"\n  IP: {host.get('ip', 'N/A')}")
            if 'mac' in host:
                print(f"  MAC: {host.get('mac')} ({host.get('vendor', 'Unknown')})")
            if 'hostname' in host:
                print(f"  Hostname: {host.get('hostname')}")
            if 'os' in host:
                print(f"  OS: {host.get('os')} ({host.get('os_accuracy', 'N/A')}% accuracy)")

def main():
    parser = argparse.ArgumentParser(
        description='Network Discovery Tool - Discover live hosts in a subnet',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python3 network_discovery.py 192.168.1.0/24
  sudo python3 network_discovery.py 192.168.1.0/24  (for OS detection)
  python3 network_discovery.py 10.0.0.0/24 -o custom_output
        """
    )
    
    parser.add_argument('target', 
                       help='Target subnet (e.g., 192.168.1.0/24)')
    parser.add_argument('-o', '--output-dir', 
                       default='scan_results',
                       help='Output directory for scan results (default: scan_results)')
    
    args = parser.parse_args()
    
    # Create scanner instance
    scanner = NetworkDiscovery(args.target, args.output_dir)
    
    # Check if nmap is installed
    if not scanner.check_nmap():
        sys.exit(1)
    
    # Run discovery scan
    if scanner.run_discovery_scan():
        # Generate reports
        scanner.generate_report()
        print(f"\n[+] All results saved to: {scanner.output_dir}/")
    else:
        print("\n[ERROR] Scan failed. Check the output above for details.")
        sys.exit(1)

if __name__ == "__main__":
    main()