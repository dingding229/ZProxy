package manager

import (
	"bytes"
	"encoding/json"
	"reflect"

	"zproxy/internal/agent/nft"
	"zproxy/internal/core"
	"zproxy/internal/wire"
)

func onlyHysteria2CertChanged(a, b wire.InboundSpec) bool {
	if a.Tag != b.Tag || a.Protocol != wire.ProtoHysteria2 || b.Protocol != wire.ProtoHysteria2 ||
		a.Listen != b.Listen || a.Port != b.Port || a.AccessLog != b.AccessLog {
		return false
	}
	var sa, sb wire.Hysteria2Settings
	if err := json.Unmarshal(a.Settings, &sa); err != nil {
		return false
	}
	if err := json.Unmarshal(b.Settings, &sb); err != nil {
		return false
	}
	sa.CertPEM, sa.KeyPEM = "", ""
	sb.CertPEM, sb.KeyPEM = "", ""
	return sa == sb
}

func collectPortHops(inbounds map[string]*managedInbound) []nft.PortHopRule {
	var hops []nft.PortHopRule
	for _, cur := range inbounds {
		if cur.spec.Protocol != wire.ProtoHysteria2 {
			continue
		}
		var hs wire.Hysteria2Settings
		if err := json.Unmarshal(cur.spec.Settings, &hs); err != nil {
			continue
		}
		if hs.PortHopStart > 0 && hs.PortHopEnd >= hs.PortHopStart {
			hops = append(hops, nft.PortHopRule{
				Tag:        cur.spec.Tag,
				PortStart:  hs.PortHopStart,
				PortEnd:    hs.PortHopEnd,
				TargetPort: cur.spec.Port,
			})
		}
	}
	return hops
}

func sameNonUserSpec(a, b wire.InboundSpec) bool {
	if a.Tag != b.Tag || a.Protocol != b.Protocol || a.Listen != b.Listen || a.Port != b.Port || a.AccessLog != b.AccessLog {
		return false
	}
	return jsonBytesEqual(a.Settings, b.Settings)
}

func jsonBytesEqual(a, b []byte) bool {
	a = bytes.TrimSpace(a)
	b = bytes.TrimSpace(b)
	if bytes.Equal(a, b) {
		return true
	}
	var ca, cb bytes.Buffer
	if json.Compact(&ca, a) != nil || json.Compact(&cb, b) != nil {
		return false
	}
	return bytes.Equal(ca.Bytes(), cb.Bytes())
}

func sameUsers(a, b []wire.UserCred) bool {
	return reflect.DeepEqual(a, b)
}

func toCoreUsers(creds []wire.UserCred) []core.User {
	out := make([]core.User, 0, len(creds))
	for _, c := range creds {
		out = append(out, core.User{
			ID:          c.ID,
			Name:        c.Name,
			Username:    c.Username,
			Password:    c.Password,
			UUID:        c.UUID,
			Key:         c.Key,
			PSK:         c.PSK,
			Port:        c.Port,
			RateUpBps:   c.RateUpBps,
			RateDownBps: c.RateDownBps,
			MaxConns:    c.MaxConns,
		})
	}
	return out
}
