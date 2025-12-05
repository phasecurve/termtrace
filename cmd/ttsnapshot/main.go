package main

import (
	"fmt"
	"log"
	"os"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/pcap"
	ifs "github.com/phasecurve/termtrace/internal/interfaces"
)

func CaptureSnapshot(ni *ifs.NetInterface, duration time.Duration) error {
	handle, err := pcap.OpenLive(ni.Name, 65535, true, pcap.BlockForever)
	if err != nil {
		return fmt.Errorf("failed to open interface %s: %v", ni.Name, err)
	}
	defer handle.Close()

	ni.PromiscuousMode = true
	packetSource := gopacket.NewPacketSource(handle, handle.LinkType())
	packets := packetSource.Packets()

	timeout := time.After(duration)
	count := 0

	for {
		select {
		case <-timeout:
			fmt.Printf("Captured %d packets on interface %s\n", count, ni.Name)
			return nil
		case _, ok := <-packets:
			if !ok {
				fmt.Printf("Packet source closed early, captured %d packets\n", count)
				return nil
			}
			count++
		}
	}
}

func CaptureTail(ni *ifs.NetInterface, duration time.Duration, maxTail int) error {
	handle, err := pcap.OpenLive(ni.Name, 65535, true, pcap.BlockForever)
	if err != nil {
		return fmt.Errorf("failed to open interface %s: %v", ni.Name, err)
	}
	defer handle.Close()

	ni.PromiscuousMode = true
	packetSource := gopacket.NewPacketSource(handle, handle.LinkType())
	packets := packetSource.Packets()

	timeout := time.After(duration)
	tail := []gopacket.Packet{}

	for {
		select {
		case <-timeout:
			fmt.Println("=== Tail of captured packets ===")
			for i, pkt := range tail {
				fmt.Printf("%d: %s\n", i+1, pkt)
			}
			return nil
		case pkt, ok := <-packets:
			if !ok {
				return nil
			}
			tail = append(tail, pkt)
			if len(tail) > maxTail {
				tail = tail[1:]
			}
		}
	}
}

func main() {
	if len(os.Args) < 2 {
		fmt.Printf("Usage: %s <interface>\n", os.Args[0])
		os.Exit(1)
	}

	ifaceName := os.Args[1]
	iface := &ifs.NetInterface{Name: ifaceName}
	err := CaptureSnapshot(iface, 5*time.Second)
	CaptureTail(iface, 5*time.Second, 100)

	if err != nil {
		log.Fatalf("Error: %v", err)
	}
	fmt.Printf("PromiscuousMode: %v\n", iface.PromiscuousMode)
}
