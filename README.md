# tls-flow-inspector

A small packet-analysis project to refresh TCP/TLS inspection concepts.

## Current Features

- Reads packets from pcap files
- Tracks TCP flows
- Counts TCP payload bytes
- Detects SYN, FIN, and RST
- Tracks TCP sequence numbers
- Performs basic retransmission detection

## Why this matters

TLS runs over a TCP byte stream, not individual packets. A production TLS inspection engine must understand TCP flow state, retransmissions, out-of-order data, and partial records before it can safely parse TLS metadata.