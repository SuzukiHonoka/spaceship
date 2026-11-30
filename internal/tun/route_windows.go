//go:build windows

package tun

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"strconv"
	"sync"

	"github.com/SuzukiHonoka/spaceship/v2/internal/netmon"
	"github.com/SuzukiHonoka/spaceship/v2/internal/transport"
)

type windowsRouteController struct {
	deviceName string
	monitor    netmon.Monitor
	prevIf     transport.OutboundInterfaceBinding
	v4Routes   []string
	v6Routes   []string
	excludes   []windowsExcludeRoute
	closeOnce  sync.Once
	closeErr   error
}

// windowsExcludeRoute is a route_exclude_address entry pinned to the physical
// interface so it outranks the TUN's split-default routes.
type windowsExcludeRoute struct {
	ipv6    bool
	prefix  string
	ifIndex uint32
	nextHop netip.Addr
}

func (r windowsExcludeRoute) netshArgs(verb string) []string {
	family := "ipv4"
	if r.ipv6 {
		family = "ipv6"
	}
	args := []string{"interface", family, verb, "route",
		"prefix=" + r.prefix, "interface=" + strconv.FormatUint(uint64(r.ifIndex), 10)}
	if r.nextHop.IsValid() {
		args = append(args, "nexthop="+r.nextHop.String())
	}
	if verb == "add" {
		args = append(args, "metric=0")
	}
	return append(args, "store=active")
}

func setupPlatformAutoRoute(_ context.Context, cfg Config, deviceName string, service *Service) (routeController, error) {
	prevIf := transport.CurrentOutboundInterface()

	mon, err := netmon.NewMonitor(deviceName)
	if err != nil {
		return nil, fmt.Errorf("tun: create windows interface monitor: %w", err)
	}

	var defaultIf netmon.DefaultInterface
	if cfg.OutboundInterface != "" {
		if err := transport.SetOutboundInterface(cfg.OutboundInterface); err != nil {
			_ = mon.Close()
			return nil, err
		}
		defaultIf.Index = transport.OutboundInterfaceIndex()
		if cur, curErr := mon.Current(); curErr == nil && cur.Index == defaultIf.Index {
			defaultIf = cur
		}
	} else {
		cur, curErr := mon.Current()
		if curErr != nil {
			_ = mon.Close()
			return nil, fmt.Errorf("tun: detect windows default interface: %w", curErr)
		}
		defaultIf = cur
		transport.SetOutboundInterfaceIndex(cur.Index)
	}

	ctrl := &windowsRouteController{
		deviceName: deviceName,
		monitor:    mon,
		prevIf:     prevIf,
	}

	hasV4, hasV6 := false, false
	for _, prefix := range cfg.Address {
		addr := prefix.Addr().Unmap()
		if addr.Is4() {
			mask := ipv4PrefixMask(prefix.Bits())
			if out, err := exec.Command("netsh", "interface", "ipv4", "set", "address",
				"name="+deviceName, "source=static",
				"address="+addr.String(), "mask="+mask).CombinedOutput(); err != nil {
				_ = ctrl.Close()
				return nil, fmt.Errorf("tun: set windows ipv4 address %s: %w (%s)", prefix, err, string(out))
			}
			_ = exec.Command("netsh", "interface", "ipv4", "set", "subinterface",
				deviceName, "mtu="+strconv.Itoa(cfg.MTU), "store=active").Run()
			hasV4 = true
		} else if addr.Is6() {
			if out, err := exec.Command("netsh", "interface", "ipv6", "add", "address",
				deviceName, prefix.String()).CombinedOutput(); err != nil {
				_ = ctrl.Close()
				return nil, fmt.Errorf("tun: set windows ipv6 address %s: %w (%s)", prefix, err, string(out))
			}
			_ = exec.Command("netsh", "interface", "ipv6", "set", "subinterface",
				deviceName, "mtu="+strconv.Itoa(cfg.MTU), "store=active").Run()
			hasV6 = true
		}
	}

	// Pin route_exclude_address CIDRs to the physical interface before the
	// split-default routes, so excluded traffic never enters the TUN.
	for _, exc := range cfg.RouteExcludeAddress {
		exc = exc.Masked()
		route := windowsExcludeRoute{
			ipv6:    exc.Addr().Is6(),
			prefix:  exc.String(),
			ifIndex: defaultIf.Index,
		}
		if route.ipv6 {
			route.nextHop = defaultIf.Gateway6
		} else {
			route.nextHop = defaultIf.Gateway4
		}
		if out, err := exec.Command("netsh", route.netshArgs("add")...).CombinedOutput(); err != nil {
			_ = ctrl.Close()
			return nil, fmt.Errorf("tun: add windows exclude route %s: %w (%s)", exc, err, string(out))
		}
		ctrl.excludes = append(ctrl.excludes, route)
	}

	if hasV4 {
		for _, cidr := range []string{"0.0.0.0/1", "128.0.0.0/1"} {
			if out, err := exec.Command("netsh", "interface", "ipv4", "add", "route",
				cidr, deviceName, "metric=0", "store=active").CombinedOutput(); err != nil {
				_ = ctrl.Close()
				return nil, fmt.Errorf("tun: add windows ipv4 route %s: %w (%s)", cidr, err, string(out))
			}
			ctrl.v4Routes = append(ctrl.v4Routes, cidr)
		}
	}
	if hasV6 {
		for _, cidr := range []string{"::/1", "8000::/1"} {
			if out, err := exec.Command("netsh", "interface", "ipv6", "add", "route",
				cidr, deviceName, "metric=0", "store=active").CombinedOutput(); err != nil {
				_ = ctrl.Close()
				return nil, fmt.Errorf("tun: add windows ipv6 route %s: %w (%s)", cidr, err, string(out))
			}
			ctrl.v6Routes = append(ctrl.v6Routes, cidr)
		}
	}

	if err := mon.Start(func(next netmon.DefaultInterface) {
		if cfg.OutboundInterface == "" && next.Index != 0 {
			transport.SetOutboundInterfaceIndex(next.Index)
		}
		if service != nil {
			service.ResetNetwork()
		}
	}); err != nil {
		_ = ctrl.Close()
		return nil, fmt.Errorf("tun: start windows interface monitor: %w", err)
	}

	return ctrl, nil
}

func ipv4PrefixMask(bits int) string {
	var m uint32
	if bits > 0 {
		m = ^uint32(0) << (32 - bits)
	}
	addr := netip.AddrFrom4([4]byte{byte(m >> 24), byte(m >> 16), byte(m >> 8), byte(m)})
	return addr.String()
}

func (c *windowsRouteController) Close() error {
	c.closeOnce.Do(func() {
		var errs []error
		if c.monitor != nil {
			errs = append(errs, c.monitor.Close())
		}
		for _, cidr := range c.v4Routes {
			_ = exec.Command("netsh", "interface", "ipv4", "delete", "route", cidr, c.deviceName, "store=active").Run()
		}
		for _, cidr := range c.v6Routes {
			_ = exec.Command("netsh", "interface", "ipv6", "delete", "route", cidr, c.deviceName, "store=active").Run()
		}
		for _, route := range c.excludes {
			_ = exec.Command("netsh", route.netshArgs("delete")...).Run()
		}
		transport.RestoreOutboundInterface(c.prevIf)
		c.closeErr = errors.Join(errs...)
	})
	return c.closeErr
}
