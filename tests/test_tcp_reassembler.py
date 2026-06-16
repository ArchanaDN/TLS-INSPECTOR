import sys
from pathlib import Path

sys.path.append(str(Path(__file__).resolve().parents[1] / "src"))

from tcp_reassembler import TCPReassembler


def test_in_order_segments():
    r = TCPReassembler(initial_seq=100)

    r.add_segment(100, b"hello ")
    r.add_segment(106, b"world")

    assert r.get_stream() == b"hello world"
    assert r.expected_seq == 111
    assert r.stats.in_order_segments == 2
    assert r.stats.bytes_assembled == 11


def test_out_of_order_segments():
    r = TCPReassembler(initial_seq=100)

    r.add_segment(106, b"world")
    r.add_segment(100, b"hello ")

    assert r.get_stream() == b"hello world"
    assert r.expected_seq == 111
    assert r.stats.out_of_order_segments == 1
    assert r.stats.buffered_segments_flushed == 1


def test_duplicate_retransmission():
    r = TCPReassembler(initial_seq=100)

    r.add_segment(100, b"hello")
    r.add_segment(100, b"hello")

    assert r.get_stream() == b"hello"
    assert r.expected_seq == 105
    assert r.stats.retransmissions == 1


def test_partial_overlap():
    r = TCPReassembler(initial_seq=100)

    r.add_segment(100, b"hello")
    r.add_segment(103, b"loworld")

    assert r.get_stream() == b"helloworld"
    assert r.expected_seq == 110
    assert r.stats.overlapping_segments == 1


def test_gap_remains_buffered():
    r = TCPReassembler(initial_seq=100)

    r.add_segment(100, b"hello")
    r.add_segment(120, b"later")

    assert r.get_stream() == b"hello"
    assert r.expected_seq == 105
    assert r.buffered_segment_count() == 1


def test_gap_filled_later():
    r = TCPReassembler(initial_seq=100)

    r.add_segment(100, b"hello")
    r.add_segment(111, b" world")
    r.add_segment(105, b" brave")

    assert r.get_stream() == b"hello brave world"
    assert r.expected_seq == 117
    assert r.buffered_segment_count() == 0