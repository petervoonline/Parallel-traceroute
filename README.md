# Parallel Traceroute

A traceroute in C++ with Winsock that probes all 30 hops at the same time instead of one at a time. It uses a raw ICMP socket and finishes most traces in well under a second.

## Features

- Sends ICMP echo requests with TTL 1 to 30 all at once and matches replies by the sequence number
- Handles TTL expired, echo reply and other ICMP errors, including IP headers with options
- Up to 3 probes per hop, with each timeout based on the RTT of the closest hops that already replied
- Min heap of retransmission times so the next timeout is always on top
- Reverse DNS lookup for every router, sent to the local DNS server without blocking the trace
- Stops at the first hop that sends an echo reply or an error

## Building

Open `traceroute.sln` in Visual Studio and build for x64, or run:

```
msbuild traceroute.sln /p:Configuration=Release /p:Platform=x64
```

## Usage

```
traceroute.exe <host or IP>
```

Raw sockets need the program to run as administrator. Windows Firewall also has to allow inbound ICMPv4 Time Exceeded messages, otherwise only the last hop replies.

Each line shows the hop, the router name, its IP, the RTT and how many probes were sent. Hops that never replied are shown as `*`.

```
<hop> <name> (<ip>) <rtt> ms (<probes>)
```
