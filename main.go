package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/charmbracelet/bubbles/table"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
)

// $BPF_CLANG and $BPF_CFLAGS are set by the Makefile.
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -target native bpf bpf/sentinel.c -- -I./headers -I/usr/include/aarch64-linux-gnu

// PacketEvent must match struct packet_event in bpf/sentinel.c
type PacketEvent struct {
	SrcIP    uint32
	SrcPort  uint16
	Protocol uint8
	_        uint8
	Length   uint32
}

type model struct {
	table        table.Model
	logs         []string
	totalPackets int
	lastUpdate   time.Time
	pps          float64
}

type tickMsg time.Time
type packetMsg PacketEvent

var baseStyle = lipgloss.NewStyle().
	BorderStyle(lipgloss.NormalBorder()).
	BorderForeground(lipgloss.Color("240"))

func (m model) Init() tea.Cmd {
	return tea.Batch(tickCmd(), waitForPackets())
}

func (m model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	var cmd tea.Cmd
	switch msg := msg.(type) {
	case tea.KeyMsg:
		switch msg.String() {
		case "q", "ctrl+c":
			return m, tea.Quit
		}
	case tickMsg:
		return m, tickCmd()
	case packetMsg:
		ip := make(net.IP, 4)
		binary.LittleEndian.PutUint32(ip, msg.SrcIP)

		logEntry := fmt.Sprintf("[%s] IP=%s Port=%d Proto=%d Size=%d",
			time.Now().Format("15:04:05"), ip, msg.SrcPort, msg.Protocol, msg.Length)

		m.logs = append(m.logs, logEntry)
		if len(m.logs) > 10 {
			m.logs = m.logs[1:]
		}

		m.totalPackets++

		// Calculate PPS
		now := time.Now()
		if !m.lastUpdate.IsZero() {
			delta := now.Sub(m.lastUpdate).Seconds()
			if delta > 0 {
				m.pps = 1.0 / delta
			}
		}
		m.lastUpdate = now

		return m, waitForPackets()
	}

	m.table, cmd = m.table.Update(msg)
	return m, cmd
}

func (m model) View() string {
	title := lipgloss.NewStyle().
		Bold(true).
		Foreground(lipgloss.Color("86")).
		Render("🛡️  SENTINEL - Network Monitor & Firewall")

	stats := fmt.Sprintf("Total Packets: %d | PPS: %.1f", m.totalPackets, m.pps)

	logsTitle := lipgloss.NewStyle().
		Bold(true).
		Foreground(lipgloss.Color("205")).
		Render("Recent Packets:")

	logs := ""
	for _, l := range m.logs {
		logs += l + "\n"
	}

	help := lipgloss.NewStyle().
		Foreground(lipgloss.Color("241")).
		Render("Press q or ctrl+c to quit")

	return fmt.Sprintf("%s\n\n%s\n\n%s\n%s\n\n%s",
		title, stats, logsTitle, logs, help)
}

func tickCmd() tea.Cmd {
	return tea.Tick(time.Second, func(t time.Time) tea.Msg {
		return tickMsg(t)
	})
}

var rd *ringbuf.Reader

func waitForPackets() tea.Cmd {
	return func() tea.Msg {
		if rd == nil {
			return nil
		}

		record, err := rd.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) {
				return tea.Quit()
			}
			return nil
		}

		var event PacketEvent
		if err := binary.Read(bytes.NewBuffer(record.RawSample), binary.LittleEndian, &event); err != nil {
			return nil
		}

		return packetMsg(event)
	}
}

func main() {
	// Remove resource limits for kernels < 5.11.
	if err := rlimit.RemoveMemlock(); err != nil {
		log.Fatal("Removing memlock:", err)
	}

	// Load the pre-compiled BPF program and maps into the kernel.
	objs := bpfObjects{}
	if err := loadBpfObjects(&objs, nil); err != nil {
		log.Fatalf("loading objects: %v", err)
	}
	defer objs.Close()

	// Attach the program to the loopback interface.
	ifname := "lo"
	iface, err := net.InterfaceByName(ifname)
	if err != nil {
		log.Fatalf("lookup %s: %v", ifname, err)
	}

	// Attach XDP program
	l, err := link.AttachXDP(link.XDPOptions{
		Program:   objs.CountPackets,
		Interface: iface.Index,
	})
	if err != nil {
		log.Fatalf("could not attach XDP program: %v", err)
	}
	defer l.Close()

	// Initialize RingBuffer reader
	rd, err = ringbuf.NewReader(objs.Events)
	if err != nil {
		log.Fatalf("opening ringbuf reader: %v", err)
	}
	defer rd.Close()

	// Handle Ctrl-C
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-stop
		rd.Close()
	}()

	// Start TUI
	columns := []table.Column{
		{Title: "Metric", Width: 20},
		{Title: "Value", Width: 20},
	}

	rows := []table.Row{
		{"Total Packets", "0"},
		{"PPS", "0"},
	}

	t := table.New(
		table.WithColumns(columns),
		table.WithRows(rows),
		table.WithFocused(false),
		table.WithHeight(7),
	)

	m := model{
		table: t,
		logs:  []string{},
	}

	p := tea.NewProgram(m)
	if _, err := p.Run(); err != nil {
		log.Fatal(err)
	}
}
