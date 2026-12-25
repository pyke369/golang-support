package acl

import (
	"errors"
	"net"
	"net/netip"
	"strings"
)

func Forward(remote, forward string, trusted []string) (out string, err error) {
	if forward = strings.TrimSpace(forward); forward == "" {
		return remote, nil
	}
	host, port := remote, ""
	if value1, value2, err := net.SplitHostPort(remote); err == nil {
		host, port = value1, value2
	}
	pass, err := CIDR(host, trusted)
	if err != nil {
		return "", err
	}
	if !pass {
		return remote, nil
	}

	values := strings.Split(forward, ",")
	if len(values) > 10 {
		return "", errors.New("acl: malformed forward")
	}
	for index := len(values) - 1; index >= 0; index-- {
		value := strings.TrimSpace(values[index])
		if addr, err := netip.ParseAddr(value); err != nil {
			return "", errors.New("acl: malformed forward")

		} else {
			value = addr.Unmap().WithZone("").String()
		}
		pass, err := CIDR(value, trusted)
		if err != nil {
			return "", err
		}
		if !pass {
			out = value
			break

		} else if index == 0 {
			out = value
		}
	}

	if out == "" {
		out = remote

	} else if port != "" {
		out = net.JoinHostPort(out, port)
	}

	return
}
