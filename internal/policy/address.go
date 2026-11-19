package policy

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// ParseAddress normalises "any", a bare IPv4 address, or an IPv4 CIDR into a
// masked prefix. IPv6 is rejected: neither the nftables renderer (`ip saddr`)
// nor the WFP V4 layers can honour it, so accepting it would create exactly the
// silent cross-platform divergence L3 exists to prevent.
func ParseAddress(s string) (netip.Prefix, error) {
	t := strings.TrimSpace(s)
	if t == "" {
		return netip.Prefix{}, fmt.Errorf("address is required (use \"any\" for wildcard)")
	}
	if strings.EqualFold(t, "any") {
		return netip.MustParsePrefix("0.0.0.0/0"), nil
	}
	var p netip.Prefix
	if strings.Contains(t, "/") {
		parsed, err := netip.ParsePrefix(t)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("%q is not a valid CIDR", t)
		}
		p = parsed
	} else {
		addr, err := netip.ParseAddr(t)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("%q is not a valid IP address or CIDR", t)
		}
		p = netip.PrefixFrom(addr, addr.BitLen())
	}
	if !p.Addr().Is4() {
		return netip.Prefix{}, fmt.Errorf("%q: %w", t, errIPv6)
	}
	return p.Masked(), nil
}

// IsAddressFamilyError reports whether err was caused by an unsupported
// address family (IPv6).
func IsAddressFamilyError(err error) bool { return errors.Is(err, errIPv6) }
