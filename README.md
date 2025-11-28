# Sentinel: High-Performance Network Monitor & Firewall

Sentinel is a production-grade network monitoring and firewall solution leveraging eBPF (Extended Berkeley Packet Filter) and XDP (eXpress Data Path) for high-performance packet processing at the kernel level. It is designed to provide real-time visibility into network traffic and enforce security policies with minimal overhead.

## Overview

Sentinel operates by attaching BPF programs directly to the network driver via XDP, allowing it to process packets before they reach the operating system's network stack. This architecture enables:

*   **Sub-microsecond latency** for packet inspection.
*   **Line-rate throughput** capabilities.
*   **DDoS mitigation** by dropping malicious traffic at the earliest possible point.

The system consists of a kernel-space component written in restricted C and a user-space control plane written in Go. Communication is handled via efficient BPF Ring Buffers and Hash Maps.

## Key Features

### Kernel-Space (eBPF/XDP)
*   **Deep Packet Inspection:** Parses Ethernet, IPv4, TCP, and UDP headers directly in the kernel.
*   **Rate Limiting:** Implements a token-bucket style rate limiter using BPF Hash Maps to track and drop excessive traffic from specific source IPs (default: 10 PPS).
*   **Zero-Copy Telemetry:** Streams packet metadata to user space using BPF Ring Buffers, avoiding expensive memory copies.

### User-Space (Go)
*   **Real-Time Dashboard:** A terminal-based user interface (TUI) built with Bubble Tea that visualizes packet statistics, drop rates, and live logs.
*   **Event Processing:** Asynchronous consumption of ring buffer events with high throughput.
*   **Cross-Platform Architecture:** Designed to run on Linux environments (verified on Ubuntu 24.04 ARM64).

## Architecture

1.  **Ingress:** Packets arrive at the network interface.
2.  **XDP Hook:** The `count_packets` BPF program triggers.
3.  **Parsing & Filtering:**
    *   Headers are parsed to extract Source IP, Port, and Protocol.
    *   Rate limit checks are performed against a BPF Hash Map.
    *   If the limit is exceeded, `XDP_DROP` is returned immediately.
4.  **Telemetry:** Allowed packets generate an event struct which is submitted to the BPF Ring Buffer.
5.  **User Space:** The Go application polls the Ring Buffer, aggregates statistics, and updates the TUI.

## Performance

*   **Throughput:** Capable of handling high packet rates with negligible CPU impact due to XDP offloading.
*   **Latency:** Packet decision logic executes in nanoseconds.
*   **Efficiency:** Drops malicious packets before sk_buff allocation, saving kernel resources.

## Prerequisites

*   **OS:** Linux Kernel 5.10+ (Required for BPF Ring Buffer support).
*   **Dependencies:**
    *   `clang` and `llvm` (for compiling BPF code)
    *   `libbpf-dev`
    *   `make`
    *   `go` (1.20+)

## Installation

1.  **Clone the repository:**
    ```bash
    git clone https://github.com/yourusername/sentinel.git
    cd sentinel
    ```

2.  **Build the project:**
    This command generates the Go bindings for the BPF code and compiles the binary.
    ```bash
    make
    ```

## Usage

Sentinel requires root privileges to attach the XDP program to the network interface.

```bash
sudo ./sentinel
```

By default, it attaches to the `lo` (loopback) interface. To test it, generate traffic in another terminal:

```bash
ping -i 0.1 127.0.0.1
```

### Dashboard Controls
*   **q** or **Ctrl+C**: Detach the XDP program and exit.

## Project Structure

*   `bpf/`: Contains the C source code for the eBPF programs.
*   `headers/`: Helper headers for BPF compilation.
*   `main.go`: The Go user-space application and TUI implementation.
*   `Makefile`: Build automation for BPF generation and Go compilation.

## License

MIT
