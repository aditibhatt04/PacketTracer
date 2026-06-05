# PacketAnalyzer

A high-performance **network packet sniffer** built in C++ using **libpcap** and **Npcap** on Windows. Captures, parses, and analyzes real-time network traffic with BPF filtering and live statistics.

## Features

### ✅ Stage 1 — Interface Discovery
- Lists all available network interfaces
- User-friendly interface selection
- Automatic device enumeration via Npcap

### ✅ Stage 2 — Real-Time Packet Capture
- Captures live packets from selected interface
- Parses Ethernet, IP, TCP, and UDP headers
- Displays source/destination MAC addresses
- Shows IP addresses and protocol types
- Extracts TCP/UDP port information

### ✅ Stage 3 — BPF Filtering
- Applied BPF filter: `ip and (tcp or udp)`
- Reduces noise by filtering only IP TCP/UDP traffic
- Eliminates ARP, DNS queries, ICMP, and other protocols
- Improves performance by processing only relevant packets

### ✅ Stage 4 — Live Statistics
- Real-time packet counting
- Protocol breakdown: TCP, UDP, HTTP, HTTPS, DNS
- Automatic statistics report every 10 packets
- Final summary statistics on exit
- Categorizes traffic by port number:
  - **HTTP** — Port 80
  - **HTTPS** — Port 443
  - **DNS** — Port 53

## Technical Stack

| Component | Version/Details |
|-----------|-----------------|
| **Language** | C++17 |
| **Build System** | CMake 3.10+ |
| **Packet Library** | Npcap 1.13+ (Windows libpcap) |
| **Compiler** | MinGW-W64 GCC 16.1.0 |
| **OS** | Windows 10/11 |

## Architecture

```
PacketAnalyzer
├── Npcap SDK (C:\npcap-sdk)
│   ├── Include/
│   │   └── pcap.h (libpcap headers)
│   └── Lib/x64/
│       ├── wpcap.lib (Windows pcap library)
│       └── Packet.lib (Npcap driver interface)
├── CMakeLists.txt (Build configuration)
└── main.cpp (Source code)
    ├── Header structs (Ethernet, IP, TCP, UDP)
    ├── Packet handler callback
    ├── Statistics tracking
    ├── BPF filter compilation & setup
    └── Main capture loop
```

## Header Structures Parsed

### Ethernet Frame
```c
struct EthernetHeader {
    u_char  dst[6];      // Destination MAC
    u_char  src[6];      // Source MAC
    u_short type;        // Protocol type (0x0800 = IPv4)
};
```

### IPv4 Header
```c
struct IPHeader {
    u_char  ver_ihl;     // Version (4 bits) + Header Length (4 bits)
    u_char  tos;         // Type of Service
    u_short total_length;
    // ... fragmentation fields ...
    u_char  protocol;    // 6=TCP, 17=UDP, 1=ICMP
    u_short checksum;
    u_char  src_ip[4];   // Source IP address
    u_char  dst_ip[4];   // Destination IP address
};
```

### TCP Header
```c
struct TCPHeader {
    u_short src_port;    // Source port
    u_short dst_port;    // Destination port
    u_int   seq;         // Sequence number
    u_int   ack;         // Acknowledgment number
    u_char  data_offset; // Header length
    u_char  flags;       // SYN, ACK, FIN, RST, etc.
    u_short window;
    u_short checksum;
    u_short urgent;
};
```

### UDP Header
```c
struct UDPHeader {
    u_short src_port;    // Source port
    u_short dst_port;    // Destination port
    u_short length;      // Payload length
    u_short checksum;
};
```

## Sample Output

```
Available interfaces:
1. WAN Miniport (Network Monitor)
2. WAN Miniport (IPv6)
3. WAN Miniport (IP)
4. Realtek 8852CE WiFi 6E PCI-E NIC
5. Microsoft Wi-Fi Direct Virtual Adapter #2
6. Microsoft Wi-Fi Direct Virtual Adapter
7. Adapter for loopback traffic capture
8. TAP-Windows Adapter V9
9. Realtek PCIe GbE Family Controller

Enter interface number: 4
✓ Filter applied: "ip and (tcp or udp)"
Sniffing on: Realtek 8852CE WiFi 6E PCI-E NIC
Press Ctrl+C to stop. Stats print every 10 packets.

[#1] 192.168.29.178 → 140.82.112.21 | TTL:128 | TCP 56502 → 443 [HTTPS] flags:SYN 
[#2] 140.82.112.21 → 192.168.29.178 | TTL:38 | TCP 443 → 56502 [HTTPS] flags:SYN ACK 
[#3] 192.168.29.178 → 140.82.112.21 | TTL:128 | TCP 56502 → 443 [HTTPS] flags:ACK 
[#4] 192.168.29.178 → 140.82.112.21 | TTL:128 | TCP 56502 → 443 [HTTPS] flags:ACK 
[#5] 140.82.112.21 → 192.168.29.178 | TTL:38 | TCP 443 → 56502 [HTTPS] flags:ACK 

╔══════════ PACKET STATISTICS ══════════╗
  Total   : 10
  TCP     : 10
  UDP     : 0
  HTTP    : 0  (port 80)
  HTTPS   : 10  (port 443)
  DNS     : 0  (port 53)
  Other   : 0
╚════════════════════════════════════════╝
```

## Installation & Build

### Prerequisites

1. **Npcap SDK** — Extract to `C:\npcap-sdk`
   - Download from: https://npcap.com/dist/
   - Ensure both `Include/` and `Lib/x64/` folders exist

2. **CMake** — Version 3.10 or later
   - Download: https://cmake.org/download/

3. **MinGW-W64 GCC** — With C++17 support
   - Download: https://www.mingw-w64.org/

4. **Git** (optional) — For version control
   - Download: https://git-scm.com/

### Build Steps

```bash
# Navigate to project directory
cd C:\PacketAnalyzer

# Create build directory
mkdir build
cd build

# Configure with CMake
cmake .. -G "MinGW Makefiles"

# Build
cmake --build .

# Run
.\PacketAnalyzer.exe
```

## Usage

1. Run the program:
   ```bash
   cd C:\PacketAnalyzer\build
   .\PacketAnalyzer.exe
   ```

2. Select interface number (e.g., 4 for WiFi)

3. The sniffer will capture 200 packets and display:
   - Live packet information
   - TCP/UDP port details
   - Protocol identification (HTTP, HTTPS, DNS)
   - TCP flags (SYN, ACK, FIN, RST)

4. Statistics print automatically every 10 packets

5. Press `Ctrl+C` to stop, or wait for 200-packet limit

## Code Walkthrough

### Main Capture Loop
```cpp
// Compile BPF filter
struct bpf_program fp;
char filter[] = "ip and (tcp or udp)";
pcap_compile(handle, &fp, filter, 0, net);
pcap_setfilter(handle, &fp);

// Start packet capture (100 packets)
pcap_loop(handle, 200, packet_handler, nullptr);
```

### Packet Handler Callback
```cpp
void packet_handler(u_char* user, const struct pcap_pkthdr* header, const u_char* data) {
    stats.total++;
    
    // Parse Ethernet
    EthernetHeader* eth = (EthernetHeader*)data;
    
    // Skip non-IP packets
    if (ntohs(eth->type) != 0x0800) return;
    
    // Parse IP header
    IPHeader* ip = (IPHeader*)(data + 14);
    
    // Handle TCP or UDP
    if (ip->protocol == 6) {
        // TCP handling
    } else if (ip->protocol == 17) {
        // UDP handling
    }
    
    // Print every 10 packets
    if (stats.total % 10 == 0) print_stats();
}
```

## Performance Characteristics

- **Promiscuous Mode**: Enabled (captures all traffic on the link)
- **Snapshot Length**: 65536 bytes (full packet capture)
- **Timeout**: 1000ms packet timeout
- **Packets Captured**: 200 per run
- **Filter Overhead**: Minimal (kernel-level BPF filtering)

## Troubleshooting

### Program exits immediately
- Ensure **Npcap** is installed on your system
- Verify SDK path: `C:\npcap-sdk\Lib\x64\` contains `wpcap.lib` and `Packet.lib`

### "Failed to open device"
- Run as **Administrator** (required for packet capture)
- WiFi interface may require elevation

### No packets captured
- Check that the selected interface is active
- Browser must be generating traffic
- BPF filter `"ip and (tcp or udp)"` eliminates non-IP traffic

### Character encoding issues
- The statistics box uses Unicode box-drawing characters
- Terminal must support UTF-8 encoding

## Network Protocol Knowledge

### TCP Three-Way Handshake
```
[#1] Client → Server: SYN
[#2] Server → Client: SYN ACK
[#3] Client → Server: ACK
```

### DNS Query
- Protocol: UDP
- Port: 53
- Typical use: Domain name resolution

### HTTPS/TLS
- Protocol: TCP
- Port: 443
- Security: Encrypted payload (application layer)

## Future Enhancements

- [ ] Payload hexdump display
- [ ] Packet filtering by IP/port
- [ ] JSON export statistics
- [ ] Persistent logging to file
- [ ] Graphical UI (Qt/wxWidgets)
- [ ] DNS query domain extraction
- [ ] Certificate information from TLS handshake

## License

This project is provided as-is for educational purposes.

## Author

**Aditi Bhatt**  
Created: June 2026

## References

- [libpcap Documentation](https://www.tcpdump.org/papers/sniffing-faq.html)
- [Npcap (Windows pcap)](https://npcap.com/)
- [Berkeley Packet Filter (BPF) Syntax](https://www.tcpdump.org/papers/sniffing-faq.html#filter-syntax)
- [TCP/IP Header Formats (RFC 791, RFC 793)](https://tools.ietf.org/html/rfc791)

---

**Status**: ✅ All 4 Stages Complete

| Stage | Feature | Status |
|-------|---------|--------|
| 1 | Interface Discovery | ✅ |
| 2 | Real-time Packet Capture | ✅ |
| 3 | BPF Filtering | ✅ |
| 4 | Live Statistics | ✅ |
