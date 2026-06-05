#define HAVE_REMOTE
#include <pcap.h>
#include <iostream>
#include <winsock2.h>

// ── Stats counter ──────────────────────────────────────────
struct Stats {
    int total = 0;
    int tcp   = 0;
    int udp   = 0;
    int http  = 0;
    int https = 0;
    int dns   = 0;
    int other = 0;
};
Stats stats;

// ── Header structs ─────────────────────────────────────────
struct EthernetHeader {
    u_char  dst[6];
    u_char  src[6];
    u_short type;
};

struct IPHeader {
    u_char  ver_ihl;
    u_char  tos;
    u_short total_length;
    u_short id;
    u_short flags_offset;
    u_char  ttl;
    u_char  protocol;
    u_short checksum;
    u_char  src_ip[4];
    u_char  dst_ip[4];
};

struct TCPHeader {
    u_short src_port;
    u_short dst_port;
    u_int   seq;
    u_int   ack;
    u_char  data_offset;
    u_char  flags;
    u_short window;
    u_short checksum;
    u_short urgent;
};

struct UDPHeader {
    u_short src_port;
    u_short dst_port;
    u_short length;
    u_short checksum;
};

// ── Print stats every 10 packets ───────────────────────────
void print_stats() {
    printf("\n╔══════════ PACKET STATISTICS ══════════╗\n");
    printf("  Total   : %d\n", stats.total);
    printf("  TCP     : %d\n", stats.tcp);
    printf("  UDP     : %d\n", stats.udp);
    printf("  HTTP    : %d  (port 80)\n",  stats.http);
    printf("  HTTPS   : %d  (port 443)\n", stats.https);
    printf("  DNS     : %d  (port 53)\n",  stats.dns);
    printf("  Other   : %d\n", stats.other);
    printf("╚════════════════════════════════════════╝\n\n");
    fflush(stdout);
}

// ── Packet handler ─────────────────────────────────────────
void packet_handler(u_char* user, const struct pcap_pkthdr* header, const u_char* data) {
    stats.total++;

    // Ethernet
    EthernetHeader* eth = (EthernetHeader*)data;
    if (ntohs(eth->type) != 0x0800) return; // skip non-IP

    // IP
    IPHeader* ip = (IPHeader*)(data + 14);
    int ip_header_len = (ip->ver_ihl & 0x0F) * 4;

    printf("[#%d] %d.%d.%d.%d → %d.%d.%d.%d | TTL:%d | ",
        stats.total,
        ip->src_ip[0], ip->src_ip[1], ip->src_ip[2], ip->src_ip[3],
        ip->dst_ip[0], ip->dst_ip[1], ip->dst_ip[2], ip->dst_ip[3],
        ip->ttl);

    const u_char* transport = data + 14 + ip_header_len;

    if (ip->protocol == 6) {
        // TCP
        stats.tcp++;
        TCPHeader* tcp = (TCPHeader*)transport;
        int src = ntohs(tcp->src_port);
        int dst = ntohs(tcp->dst_port);

        printf("TCP %d → %d ", src, dst);

        if (src == 80  || dst == 80)  { stats.http++;  printf("[HTTP]");  }
        if (src == 443 || dst == 443) { stats.https++; printf("[HTTPS]"); }

        // Print TCP flags
        printf(" flags:");
        if (tcp->flags & 0x02) printf("SYN ");
        if (tcp->flags & 0x10) printf("ACK ");
        if (tcp->flags & 0x01) printf("FIN ");
        if (tcp->flags & 0x04) printf("RST ");

    } else if (ip->protocol == 17) {
        // UDP
        stats.udp++;
        UDPHeader* udp = (UDPHeader*)transport;
        int src = ntohs(udp->src_port);
        int dst = ntohs(udp->dst_port);

        printf("UDP %d → %d ", src, dst);
        if (src == 53 || dst == 53) { stats.dns++; printf("[DNS]"); }

    } else {
        stats.other++;
        printf("Protocol:%d", ip->protocol);
    }

    printf("\n");
    fflush(stdout);

    // Print stats every 10 packets
    if (stats.total % 10 == 0) print_stats();
}

// ── Main ───────────────────────────────────────────────────
int main() {
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_if_t* alldevs;

    if (pcap_findalldevs(&alldevs, errbuf) == -1) {
        printf("Error: %s\n", errbuf);
        return 1;
    }

    // List interfaces
    pcap_if_t* dev = alldevs;
    int i = 0;
    printf("Available interfaces:\n");
    for (; dev != nullptr; dev = dev->next) {
        printf("%d. ", ++i);
        if (dev->description) printf("%s", dev->description);
        else printf("%s", dev->name);
        printf("\n");
    }

    printf("\nEnter interface number: ");
    int choice; scanf("%d", &choice);

    dev = alldevs;
    for (int j = 1; j < choice; j++) dev = dev->next;

    // Open device
    pcap_t* handle = pcap_open_live(dev->name, 65536, 1, 1000, errbuf);
    if (!handle) {
        printf("Failed to open: %s\n", errbuf);
        return 1;
    }

    // ── Stage 3: Apply BPF filter ──────────────────────────
    // Capture only TCP/UDP traffic (filters out ARP, etc.)
    struct bpf_program fp;
    char filter[] = "ip and (tcp or udp)";
    bpf_u_int32 net = 0;

    if (pcap_compile(handle, &fp, filter, 0, net) == -1) {
        printf("Filter compile error: %s\n", pcap_geterr(handle));
        return 1;
    }
    if (pcap_setfilter(handle, &fp) == -1) {
        printf("Filter set error: %s\n", pcap_geterr(handle));
        return 1;
    }

    printf("\n✓ Filter applied: \"%s\"\n", filter);
    printf("Sniffing on: %s\n", dev->description ? dev->description : dev->name);
    printf("Press Ctrl+C to stop. Stats print every 10 packets.\n\n");
    pcap_freealldevs(alldevs);

    // Capture 200 packets
    pcap_loop(handle, 200, packet_handler, nullptr);

    // Final stats
    printf("\n── Final Report ──\n");
    print_stats();

    pcap_close(handle);
    return 0;
}
