# TCP Traceroute

***TCP Traceroute*** is a traceroute in Python that probes with TCP SYN packets instead of UDP or ICMP echo. Many networks drop the packets of a classic traceroute but let TCP traffic to ports 80 and 443 through, so SYN probes often reveal hops that the classic tool cannot.

- **Course:** CSCI 6760 Computer Networks, University of Georgia (UGA), Fall 2022 (Project 4), part of my M.S. in Computer Science
- **Stack:** Python, Scapy, raw sockets, threads
- **Team:** individual project

## How it works

```mermaid
sequenceDiagram
    participant T as tcp_traceroute.py
    participant R1 as Router 1
    participant R2 as Router 2
    participant D as Destination
    T->>R1: TCP SYN, TTL = 1
    R1-->>T: ICMP time exceeded (type 11)
    T->>R2: TCP SYN, TTL = 2
    R2-->>T: ICMP time exceeded (type 11)
    T->>D: TCP SYN, TTL = 3
    D-->>T: TCP SYN-ACK (destination reached)
```

1. For each hop the program builds an `IP/TCP` packet with Scapy: the SYN flag set, and a time-to-live (TTL) that starts at 1 and grows by one per hop.
2. The packet leaves through a raw socket (`IPPROTO_RAW`), so the program writes the IP header itself.
3. A router that receives a packet whose TTL has run out discards it and answers with an ICMP "time exceeded" message. That answer reveals the router's address.
4. Two more raw sockets wait for the reply, each in its own thread: one for ICMP (a router on the way), one for TCP (the SYN-ACK of the destination itself).
5. Three probes are sent per hop, each timed in milliseconds. A probe without an answer within five seconds prints `*`.
6. The run stops when the destination answers, or after the maximum number of hops.

## Run it

Needs Linux, Python 3 and root, because raw sockets are privileged.

```bash
pip install -r requirements.txt
sudo python tcp_traceroute.py -t example.com
sudo python tcp_traceroute.py -t example.com -p 443 -m 20
```

| Option | Meaning |
|---|---|
| `-t TARGET` | Domain name or IP address to trace. Required. |
| `-p DST_PORT` | TCP destination port. Default 80. |
| `-m MAX_HOPS` | Maximum number of hops. Default 30. |

The output follows the classic tool: one line per hop, the host name and address of the router, then the latency of each of the three probes.

## Example run

```
$ sudo python tcp_traceroute.py -t example.com -m 16
traceroute to example.com (172.66.147.243), 16 hops max, TCP SYN to port 80
1 my-laptop.mshome.net (172.21.240.1) 0.46 ms 0.33 ms 0.65 ms
2 10.249.162.129 (10.249.162.129) 6.08 ms 2.77 ms 2.02 ms
3 * * *
4 * * *
5 * * *
6 * 172.66.147.243 (172.66.147.243) 7.11 ms *
7 172.66.147.243 (172.66.147.243) 7.54 ms 5.36 ms 9.92 ms
```

Hops 3 to 5 are routers that do not send ICMP "time exceeded" messages, so they show as `* * *`. At hop 6 one of the three probes already reaches the destination, and at hop 7 all three do: the web server answers each SYN with a SYN-ACK, and the trace ends.

The same path traced by this program and by the system's `traceroute -T`, to one address of `www.google.com` on port 443 (the first hop, the local gateway, is left out of both). The same hops answer and the same hops stay silent:

```
$ sudo python tcp_traceroute.py -t 142.251.150.119 -p 443 -m 20
traceroute to 142.251.150.119 (142.251.150.119), 20 hops max, TCP SYN to port 443
...
2 10.249.162.129 (10.249.162.129) 2.46 ms 2.66 ms 38.64 ms
3 * * *
4 * * *
5 142.251.150.119 (142.251.150.119) 5.76 ms 16.05 ms 6.11 ms

$ sudo traceroute -T -p 443 -m 20 142.251.150.119
traceroute to 142.251.150.119 (142.251.150.119), 20 hops max, 60 byte packets
...
 2  10.249.162.129 (10.249.162.129)  2.548 ms *  2.487 ms
 3  * * *
 4  * * *
 5  142.251.150.119 (142.251.150.119)  8.313 ms  8.312 ms  8.146 ms
```

From the packet analysis done for this project (Wireshark on the course VM): the destination's SYN-ACK segments from port 80, the replies that end a trace.

![Wireshark capture of SYN-ACK replies from the destination](./docs/wireshark-syn-ack.png)

## Key takeaways

- How TTL works in practice, and how traceroute turns an error message (ICMP time exceeded) into a measuring tool.
- Raw sockets expose what the kernel normally does for a program: once the program writes the IP header, that work is its own.
- Two listening sockets are needed, because routers on the way answer with ICMP and the destination answers with TCP.
- Both sockets are read in parallel by threads, each with its own timeout.

## Limits

- IPv4 only.
- The destination's SYN-ACK is never completed into a connection; the kernel answers it with a reset.
- A firewall that drops ICMP on the way shows as `* * *` for that hop.
