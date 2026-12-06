// Package configbuild 根据数据库中的节点、入站与用户数据生成下发给 Agent 的 ConfigApply。
package configbuild

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"

	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

// Input 包含生成单个节点 ConfigApply 所需的全部输入数据，用于纯函数 Build。
type Input struct {
	Revision     int64
	Inbounds     []store.Inbound
	Users        []store.User
	InboundUsers map[int64]map[int64]bool // inbound_id -> set of user_id
	SnellPorts   map[int64]map[int64]int  // inbound_id -> user_id -> port
	Outbound     *wire.OutboundSpec
	Log          *wire.LogSpec
}

// BuildForNode 从数据库读取节点配置并生成 wire.ConfigApply。
func BuildForNode(ctx context.Context, st *store.Store, nodeID int64) (wire.ConfigApply, error) {
	node, err := st.GetNode(ctx, nodeID)
	if err != nil {
		return wire.ConfigApply{}, fmt.Errorf("configbuild: get node %d: %w", nodeID, err)
	}
	inbounds, err := st.ListEnabledInboundsByNode(ctx, nodeID)
	if err != nil {
		return wire.ConfigApply{}, fmt.Errorf("configbuild: list inbounds: %w", err)
	}
	users, err := st.ListEnabledUsers(ctx)
	if err != nil {
		return wire.ConfigApply{}, fmt.Errorf("configbuild: list users: %w", err)
	}
	inbUsers, err := st.ListInboundUserIDsByNode(ctx, nodeID)
	if err != nil {
		return wire.ConfigApply{}, fmt.Errorf("configbuild: list inbound users: %w", err)
	}
	snellPorts, err := st.ListSnellPortsByNode(ctx, nodeID)
	if err != nil {
		return wire.ConfigApply{}, fmt.Errorf("configbuild: list snell ports: %w", err)
	}
	outbound := &wire.OutboundSpec{BlockPrivateIP: true}
	if v, err := st.GetSetting(ctx, "block_private_ip"); err == nil && v == "false" {
		outbound.BlockPrivateIP = false
	}
	return Build(Input{
		Revision:     node.Revision,
		Inbounds:     inbounds,
		Users:        users,
		InboundUsers: inbUsers,
		SnellPorts:   snellPorts,
		Outbound:     outbound,
	}), nil
}

// Build 是纯函数：把入站和用户映射为 wire.ConfigApply。
func Build(in Input) wire.ConfigApply {
	out := wire.ConfigApply{
		Revision: in.Revision,
		Inbounds: make([]wire.InboundSpec, 0, len(in.Inbounds)),
		Outbound: wire.OutboundSpec{BlockPrivateIP: true},
		Log:      wire.LogSpec{Level: "info", AccessLogKeepDays: 7},
	}
	if in.Outbound != nil {
		out.Outbound = *in.Outbound
	}
	if in.Log != nil {
		out.Log = *in.Log
	}

	for _, inb := range in.Inbounds {
		if !inb.Enabled {
			continue
		}
		listen := inb.Listen
		if listen == "" {
			listen = "::"
		}
		settings := json.RawMessage(inb.SettingsJSON)
		if len(settings) == 0 {
			settings = json.RawMessage("{}")
		}
		port := inb.Port
		if inb.Protocol == wire.ProtoSnell {
			port = 0
		}

		var ssMethod string
		if inb.Protocol == wire.ProtoSS2022 {
			var s wire.SS2022Settings
			if err := json.Unmarshal(settings, &s); err == nil {
				ssMethod = s.Method
			}
		}

		allowed := in.InboundUsers[inb.ID]
		ports := in.SnellPorts[inb.ID]
		creds := make([]wire.UserCred, 0)
		for _, u := range in.Users {
			if !u.Enabled {
				continue
			}
			if !inb.AllUsers && !allowed[u.ID] {
				continue
			}
			cred, ok := mapUserCred(inb.Protocol, ssMethod, u, ports)
			if !ok {
				continue
			}
			creds = append(creds, cred)
		}

		out.Inbounds = append(out.Inbounds, wire.InboundSpec{
			Tag:       inb.Tag,
			Protocol:  inb.Protocol,
			Listen:    listen,
			Port:      port,
			Settings:  settings,
			Users:     creds,
			AccessLog: inb.AccessLog,
		})
	}
	return out
}

func mapUserCred(protocol, ssMethod string, u store.User, snellPorts map[int64]int) (wire.UserCred, bool) {
	c := wire.UserCred{
		ID:   u.ID,
		Name: u.Name,
	}
	switch protocol {
	case wire.ProtoSocks5:
		c.Username = u.SocksUser
		c.Password = u.SocksPass
	case wire.ProtoVLESSReality:
		c.UUID = u.UUID
	case wire.ProtoSS2022:
		k, err := DeriveSS2022UserKey(u.SSKey, ssMethod)
		if err != nil {
			return wire.UserCred{}, false
		}
		c.Key = k
	case wire.ProtoAnyTLS:
		c.Password = u.AnyTLSPass
	case wire.ProtoSnell:
		port := snellPorts[u.ID]
		if port <= 0 {
			return wire.UserCred{}, false
		}
		c.PSK = u.SnellPSK
		c.Port = port
	default:
		return wire.UserCred{}, false
	}
	return c, true
}

// SS2022KeySize 返回多用户 SS2022 加密方式对应的密钥字节长度。
func SS2022KeySize(method string) (int, error) {
	switch method {
	case "2022-blake3-aes-128-gcm":
		return 16, nil
	case "2022-blake3-aes-256-gcm":
		return 32, nil
	default:
		return 0, fmt.Errorf("configbuild: unsupported ss2022 method %q", method)
	}
}

// DeriveSS2022UserKey 按入站加密方式截取用户的 32 字节 SS2022 密钥（aes-128 取前 16 字节，aes-256 取 32 字节）。
func DeriveSS2022UserKey(rawKey, method string) (string, error) {
	wantLen, err := SS2022KeySize(method)
	if err != nil {
		return "", err
	}
	decoded, err := base64.StdEncoding.DecodeString(rawKey)
	if err != nil {
		return "", fmt.Errorf("configbuild: invalid base64 ss2022 key: %w", err)
	}
	if len(decoded) < wantLen {
		return "", fmt.Errorf("configbuild: ss2022 key too short: got %d bytes, need %d", len(decoded), wantLen)
	}
	return base64.StdEncoding.EncodeToString(decoded[:wantLen]), nil
}
