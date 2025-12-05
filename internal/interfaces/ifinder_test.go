package interfaces

import (
	"fmt"
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestNetDiscoveryFindsAtLeastOneInterface(t *testing.T) {
	netInterfaces := Discover()
	assert.Greater(t, len(netInterfaces), 0, "should be at least one interface discovered")
}

func TestNetDiscoveryFindsWlp58s0Interface(t *testing.T) {
	found := false
	netInterfaces := Discover()
	for _, i := range netInterfaces {
		if i.Name == "wlp58s0" {
			fmt.Printf("name: %s\n", i.Name)
			found = true
			break
		}
	}
	assert.True(t, found, "wlp58s0 interface should be found")
}

func TestNetInterfaceFieldsArePopulated(t *testing.T) {
	netInterfaces := Discover()
	for _, ni := range netInterfaces {
		assert.NotEmpty(t, ni.Name, "interface Name should not be empty")
		assert.GreaterOrEqual(t, ni.Identifier, 0, "interface Identifier should be >= 0")
		assert.NotNil(t, ni.PromiscuousMode, "PromiscuousMode field should exist")
	}
}

func TestNetInterfaceMACFormat(t *testing.T) {
	netInterfaces := Discover()
	for _, ni := range netInterfaces {
		if ni.MAC != "" {
			assert.Regexp(t, `^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$`, ni.MAC,
				fmt.Sprintf("MAC address of %s should be valid", ni.Name))
		}
	}
}

func TestNetTypeDetection(t *testing.T) {
	netInterfaces := Discover()
	for _, ni := range netInterfaces {
		fmt.Printf("net type: %s\n", ni.NetType)
		allowed := []NetType{Ethernet, Wireless, Loopback}
		assert.Contains(t, allowed, ni.NetType, fmt.Sprintf("NetType of %s should be valid", ni.Name))
	}
}

func TestSpecificInterfaceExists(t *testing.T) {
	netInterfaces := Discover()
	found := false
	for _, ni := range netInterfaces {
		if ni.Name == "wlp58s0" {
			found = true
			break
		}
	}
	assert.True(t, found, "expected interface wlp58s0 should be discovered")
}

func TestDiscoverReturnsNonEmptySlice(t *testing.T) {
	netInterfaces := Discover()
	assert.NotEmpty(t, netInterfaces, "Discover() should return at least one interface")
}

func TestAllIdentifiersUnique(t *testing.T) {
	netInterfaces := Discover()
	seen := make(map[int]bool)
	for _, ni := range netInterfaces {
		assert.False(t, seen[ni.Identifier], "Identifier should be unique per interface")
		seen[ni.Identifier] = true
	}
}

func TestNetTypeMatchesFlags(t *testing.T) {
	netInterfaces := Discover()
	for _, ni := range netInterfaces {
		if ni.NetType == Loopback {
			iface, _ := net.InterfaceByIndex(ni.Identifier)
			assert.True(t, iface.Flags&net.FlagLoopback != 0, "Loopback NetType should match interface flags")
		}
	}
}

func TestMACAddressesValidOrEmpty(t *testing.T) {
	netInterfaces := Discover()
	for _, ni := range netInterfaces {
		if ni.MAC != "" {
			assert.Regexp(t, `^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$`, ni.MAC, "MAC must be valid if present")
		}
	}
}

func TestAtLeastOneNonLoopbackExists(t *testing.T) {
	netInterfaces := Discover()
	hasNonLoopback := false
	for _, ni := range netInterfaces {
		if ni.NetType != "loopback" {
			hasNonLoopback = true
			break
		}
	}
	assert.True(t, hasNonLoopback, "System should have at least one non-loopback interface")
}

func TestPromiscuousModeDefaultFalse(t *testing.T) {
	netInterfaces := Discover()
	for _, ni := range netInterfaces {
		assert.False(t, ni.PromiscuousMode, "PromiscuousMode should default to false before capture")
	}
}

func TestIdentifiersMatchSystemIndexes(t *testing.T) {
	netInterfaces := Discover()
	for _, ni := range netInterfaces {
		iface, err := net.InterfaceByIndex(ni.Identifier)
		assert.NoError(t, err, "Interface index should exist on system")
		assert.Equal(t, iface.Name, ni.Name, "Identifier should map to correct interface name")
	}
}

func TestAllLoopbackSystem(t *testing.T) {
	netInterfaces := Discover()
	allLoopback := true
	for _, ni := range netInterfaces {
		if ni.NetType != "loopback" {
			allLoopback = false
			break
		}
	}
	// Just verify that Discover() still returns valid structs
	for _, ni := range netInterfaces {
		assert.NotEmpty(t, ni.Name)
		assert.GreaterOrEqual(t, ni.Identifier, 0)
	}
	if allLoopback {
		t.Log("Warning: system has only loopback interfaces")
	}
}

func TestEmptyMACAllowed(t *testing.T) {
	netInterfaces := Discover()
	for _, ni := range netInterfaces {
		fmt.Printf("%+v\n", *ni)
	}
	for _, ni := range netInterfaces {
		if ni.MAC == "" {
			assert.Equal(t, ni.NetType, Loopback, "Empty MAC should only appear on loopback/virtual interfaces")
		}
	}
}

func TestNonStandardInterfaceName(t *testing.T) {
	netInterfaces := Discover()
	for _, ni := range netInterfaces {
		assert.NotEmpty(t, ni.NetType, "NetType should always be populated, even for non-standard names")
	}
}

func TestNoNegativeIdentifiers(t *testing.T) {
	netInterfaces := Discover()
	for _, ni := range netInterfaces {
		assert.GreaterOrEqual(t, ni.Identifier, 0, "Identifier should never be negative")
	}
}

func TestPromiscuousModeNeverTrueInitially(t *testing.T) {
	netInterfaces := Discover()
	for _, ni := range netInterfaces {
		assert.False(t, ni.PromiscuousMode)
	}
}

func TestLoopbackFlagDoesNotMarkEthernet(t *testing.T) {
	netInterfaces := Discover()
	for _, ni := range netInterfaces {
		if ni.NetType == "ethernet" {
			iface, _ := net.InterfaceByIndex(ni.Identifier)
			assert.False(t, iface.Flags&net.FlagLoopback != 0)
		}
	}
}
