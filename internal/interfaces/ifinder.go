package interfaces

import (
	"net"

	"github.com/google/gopacket/pcap"
)

type NetType string

const (
	Loopback NetType = "loopback"
	Wireless NetType = "wireless"
	Ethernet NetType = "ethernet"
)

type NetInterface struct {
	Name            string
	Identifier      int
	NetType         NetType
	MAC             string
	PromiscuousMode bool
}

func Discover() []*NetInterface {
	found := []*NetInterface{}
	is, _ := net.Interfaces()
	for _, i := range is {
		n := &NetInterface{
			Name:       i.Name,
			Identifier: i.Index,
			MAC:        i.HardwareAddr.String(),
			NetType:    mapFlagToNetType(i),
		}
		found = append(found, n)
	}
	return found
}

func mapFlagToNetType(i net.Interface) NetType {
	netType := Ethernet
	if i.Flags&net.FlagLoopback != 0 {
		return Loopback
	} else if len(i.Name) > 0 && i.Name[0] == 'w' {
		return Wireless
	}
	return netType
}

func EnablePromiscuous(iface *NetInterface) error {
	handle, err := pcap.OpenLive(iface.Name, 1024, true, pcap.BlockForever)
	if err != nil {
		return err
	}
	defer handle.Close()
	iface.PromiscuousMode = true
	return nil
}
