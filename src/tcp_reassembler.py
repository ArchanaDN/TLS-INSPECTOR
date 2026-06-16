from dataclasses import dataclass, field


@dataclass
class ReassemblyStats:
    in_order_segments: int = 0
    out_of_order_segments: int = 0
    retransmissions: int = 0
    overlapping_segments: int = 0
    buffered_segments_flushed: int = 0
    bytes_assembled: int = 0


@dataclass
class TCPReassembler:
    """
    Simple TCP byte-stream reassembler for one direction of a TCP flow.

    It accepts TCP payloads with sequence numbers and builds an ordered byte stream.

    This is intentionally simplified:
    - No window tracking
    - No SYN sequence adjustment yet
    - No FIN handling yet
    - No timeout cleanup yet
    """

    initial_seq: int | None = None
    expected_seq: int | None = None
    stream: bytearray = field(default_factory=bytearray)
    out_of_order: dict[int, bytes] = field(default_factory=dict)
    stats: ReassemblyStats = field(default_factory=ReassemblyStats)
    def __post_init__(self):
        if self.initial_seq is not None:
            self.expected_seq = self.initial_seq

    def add_segment(self, seq: int, payload: bytes) -> None:
        """
        Add a TCP segment payload at the given TCP sequence number.
        """

        if not payload:
            return

        if self.expected_seq is None:
            self.expected_seq = seq

        print(
            f"add_segment(seq={seq}, len={len(payload)}), "
            f"expected_seq={self.expected_seq}"
        )

        # Case 1: Perfectly in-order segment.
        if seq == self.expected_seq:
            self._append_payload(payload)
            self.stats.in_order_segments += 1
            self._flush_out_of_order()
            return

        # Case 2: Segment starts after expected_seq.
        # This means there is a gap, so we buffer it.
        if seq > self.expected_seq:
            self._buffer_segment(seq, payload)
            self.stats.out_of_order_segments += 1
            return

        # Case 3: Segment starts before expected_seq.
        # This could be a retransmission, duplicate, or partial overlap.
        segment_end = seq + len(payload)

        if segment_end <= self.expected_seq:
            # Entire segment is old data.
            self.stats.retransmissions += 1
            return

        # Partial overlap:
        #
        # expected_seq = 100
        # incoming segment: seq=90, len=20, covers [90, 110)
        # bytes [90,100) are old, bytes [100,110) are new.
        overlap = self.expected_seq - seq
        new_payload = payload[overlap:]

        self.stats.overlapping_segments += 1
        self._append_payload(new_payload)
        self._flush_out_of_order()

    def _append_payload(self, payload: bytes) -> None:
        self.stream.extend(payload)
        self.expected_seq += len(payload)
        self.stats.bytes_assembled += len(payload)

    def _buffer_segment(self, seq: int, payload: bytes) -> None:
        """
        Buffer an out-of-order segment.

        If we already have a segment starting at this sequence number,
        keep the longer one.
        """

        existing = self.out_of_order.get(seq)

        if existing is None or len(payload) > len(existing):
            self.out_of_order[seq] = payload

    def _flush_out_of_order(self) -> None:
        """
        After appending in-order data, check whether buffered segments
        now fit exactly at expected_seq.
        """

        while self.expected_seq in self.out_of_order:
            payload = self.out_of_order.pop(self.expected_seq)
            self._append_payload(payload)
            self.stats.buffered_segments_flushed += 1

    def get_stream(self) -> bytes:
        return bytes(self.stream)

    def buffered_segment_count(self) -> int:
        return len(self.out_of_order)

    def get_first_bytes_hex(self, n: int = 32) -> str:
        return self.get_stream()[:n].hex(" ")