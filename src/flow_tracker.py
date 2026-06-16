from dataclasses import dataclass, field
from tcp_reassembler import TCPReassembler


@dataclass(frozen=True)
class FlowKey:
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int


@dataclass
class FlowStats:
    packet_count: int = 0
    byte_count: int = 0
    syn_count: int = 0
    fin_count: int = 0
    rst_count: int = 0
    payload_bytes: int = 0
    seq_numbers: list[int] = field(default_factory=list)
    next_seq: int | None = None
    seen_payload_seqs: set[int] = field(default_factory=set)
    retransmissions: int = 0
    reassembler: TCPReassembler = field(default_factory=TCPReassembler)


class FlowTracker:
    def __init__(self):
        self.flows: dict[FlowKey, FlowStats] = {}

    def add_packet(self, src_ip, src_port, dst_ip, dst_port, tcp_flags, payload_len, seq, payload):
        key = FlowKey(src_ip, src_port, dst_ip, dst_port)

        if key not in self.flows:
            self.flows[key] = FlowStats()

        stats = self.flows[key]
        stats.packet_count += 1
        stats.payload_bytes += payload_len
        stats.seq_numbers.append(seq)

        if payload_len > 0:
            if seq in stats.seen_payload_seqs:
                stats.retransmissions += 1
            else:
                stats.seen_payload_seqs.add(seq)

        if payload:
            stats.reassembler.add_segment(seq, payload)

        seq_consumed = payload_len

        if tcp_flags & 0x02:  # SYN
            seq_consumed += 1

        if tcp_flags & 0x01:
            seq_consumed += 1

        candidate_next_seq = seq + seq_consumed

        if stats.next_seq is None or candidate_next_seq > stats.next_seq:
            stats.next_seq = candidate_next_seq

        if tcp_flags & 0x02:  # SYN
            stats.syn_count += 1
        if tcp_flags & 0x01:  # FIN
            stats.fin_count += 1
        if tcp_flags & 0x04:  # RST
            stats.rst_count += 1

    def print_summary(self):
        for flow, stats in self.flows.items():
            first_seq = stats.seq_numbers[0] if stats.seq_numbers else None
            last_seq = stats.seq_numbers[-1] if stats.seq_numbers else None
            next_seq = stats.next_seq
            rstats = stats.reassembler.stats
            print(
                f"{flow.src_ip}:{flow.src_port} -> "
                f"{flow.dst_ip}:{flow.dst_port} | "
                f"packets={stats.packet_count}, "
                f"payload_bytes={stats.payload_bytes}, "
                f"SYN={stats.syn_count}, "
                f"FIN={stats.fin_count}, "
                f"RST={stats.rst_count}, "
                f"first_seq={first_seq}, "
                f"last_seq={last_seq}, "
                f"next_seq={next_seq}, "
                f"retransmissions={stats.retransmissions}, "
                f"in-order segments: {rstats.in_order_segments}, "
                f"out-of-order segments: {rstats.out_of_order_segments}, "
                f"retransmissions: {rstats.retransmissions}, "
                f"overlapping segments: {rstats.overlapping_segments}, "
                f"first bytes: {stats.reassembler.get_first_bytes_hex()}"
            )