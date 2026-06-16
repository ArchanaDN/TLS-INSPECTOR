import sys
from scapy.all import rdpcap, IP, TCP, Raw

from flow_tracker import FlowTracker


def main():
    if len(sys.argv) != 2:
        print("Usage: python src/main.py <pcap_file>")
        sys.exit(1)

    pcap_file = sys.argv[1]
    packets = rdpcap(pcap_file)

    tracker = FlowTracker()

    for pkt in packets:
        if IP not in pkt or TCP not in pkt:
            continue

        ip = pkt[IP]
        tcp = pkt[TCP]

        payload_len = 0
        payload = b""
        if Raw in pkt:
            payload = bytes(pkt[Raw].load)
            payload_len = len(pkt[Raw].load)

        print(
            f"{ip.src}:{tcp.sport} -> {ip.dst}:{tcp.dport} "
            f"seq={tcp.seq} ack={tcp.ack} "
            f"flags={tcp.flags} payload_len={payload_len}"
        )

        tracker.add_packet(
            src_ip=ip.src,
            src_port=tcp.sport,
            dst_ip=ip.dst,
            dst_port=tcp.dport,
            tcp_flags=int(tcp.flags),
            payload_len=payload_len,
            seq=tcp.seq,
            payload=payload,
        )

    tracker.print_summary()


if __name__ == "__main__":
    main()