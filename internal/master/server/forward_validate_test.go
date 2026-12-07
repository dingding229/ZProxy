package server

import (
	"testing"

	"zproxy/internal/wire"
)

func TestValidateForward(t *testing.T) {
	validBase := func() forwardInput {
		return forwardInput{
			Name:        "web-proxy",
			Listen:      "",
			Port:        8080,
			Network:     wire.ForwardNetTCP,
			Targets:     []wire.ForwardTarget{{Addr: "10.0.0.2:80", Weight: 1}},
			Balance:     wire.BalanceRoundRobin,
			HealthCheck: false,
			ConnLog:     true,
			UDPIdleSec:  0,
			Remark:      "test",
		}
	}

	cases := []struct {
		name     string
		mutate   func(*forwardInput)
		nodeAddr string
		wantErr  bool
		check    func(t *testing.T, v validatedForward)
	}{
		{
			name:    "valid default listen and balance",
			mutate:  func(in *forwardInput) { in.Listen = ""; in.Balance = "" },
			wantErr: false,
			check: func(t *testing.T, v validatedForward) {
				if v.Listen != "::" {
					t.Errorf("listen = %q, want ::", v.Listen)
				}
				if v.Balance != wire.BalanceRoundRobin {
					t.Errorf("balance = %q, want roundrobin", v.Balance)
				}
			},
		},
		{
			name:    "valid ipv6 target and udp_idle_sec",
			mutate:  func(in *forwardInput) { in.Network = wire.ForwardNetTCPUDP; in.Targets = []wire.ForwardTarget{{Addr: "[2001:db8::1]:443", Weight: 50}}; in.UDPIdleSec = 120 },
			wantErr: false,
		},
		{
			name:    "valid domain target",
			mutate:  func(in *forwardInput) { in.Targets = []wire.ForwardTarget{{Addr: "backend.example.com:8443", Weight: 0}} },
			wantErr: false,
		},
		{
			name: "valid failover with 2 targets and health_check",
			mutate: func(in *forwardInput) {
				in.Balance = wire.BalanceFailover
				in.HealthCheck = true
				in.Targets = []wire.ForwardTarget{{Addr: "10.0.0.2:80", Weight: 1}, {Addr: "10.0.0.3:80", Weight: 1}}
			},
			wantErr: false,
		},
		{
			name:    "empty name",
			mutate:  func(in *forwardInput) { in.Name = "   " },
			wantErr: true,
		},
		{
			name:    "invalid listen ip",
			mutate:  func(in *forwardInput) { in.Listen = "example.com" },
			wantErr: true,
		},
		{
			name:    "port zero",
			mutate:  func(in *forwardInput) { in.Port = 0 },
			wantErr: true,
		},
		{
			name:    "port too large",
			mutate:  func(in *forwardInput) { in.Port = 65536 },
			wantErr: true,
		},
		{
			name:    "invalid network",
			mutate:  func(in *forwardInput) { in.Network = "icmp" },
			wantErr: true,
		},
		{
			name:    "empty targets",
			mutate:  func(in *forwardInput) { in.Targets = nil },
			wantErr: true,
		},
		{
			name: "too many targets",
			mutate: func(in *forwardInput) {
				in.Targets = make([]wire.ForwardTarget, 17)
				for i := range in.Targets {
					in.Targets[i] = wire.ForwardTarget{Addr: "10.0.0.2:80"}
				}
			},
			wantErr: true,
		},
		{
			name:    "invalid target missing port",
			mutate:  func(in *forwardInput) { in.Targets = []wire.ForwardTarget{{Addr: "10.0.0.2"}} },
			wantErr: true,
		},
		{
			name:    "invalid target unbracketed ipv6",
			mutate:  func(in *forwardInput) { in.Targets = []wire.ForwardTarget{{Addr: "2001:db8::1:80"}} },
			wantErr: true,
		},
		{
			name:    "invalid target bracketed ipv4",
			mutate:  func(in *forwardInput) { in.Targets = []wire.ForwardTarget{{Addr: "[10.0.0.2]:80"}} },
			wantErr: true,
		},
		{
			name:    "invalid target malformed numeric domain",
			mutate:  func(in *forwardInput) { in.Targets = []wire.ForwardTarget{{Addr: "1.2.3.4.5:80"}} },
			wantErr: true,
		},
		{
			name:    "weight negative",
			mutate:  func(in *forwardInput) { in.Targets = []wire.ForwardTarget{{Addr: "10.0.0.2:80", Weight: -1}} },
			wantErr: true,
		},
		{
			name:    "weight over 100",
			mutate:  func(in *forwardInput) { in.Targets = []wire.ForwardTarget{{Addr: "10.0.0.2:80", Weight: 101}} },
			wantErr: true,
		},
		{
			name:    "invalid balance",
			mutate:  func(in *forwardInput) { in.Balance = "random" },
			wantErr: true,
		},
		{
			name: "failover without health_check",
			mutate: func(in *forwardInput) {
				in.Balance = wire.BalanceFailover
				in.HealthCheck = false
				in.Targets = []wire.ForwardTarget{{Addr: "10.0.0.2:80"}, {Addr: "10.0.0.3:80"}}
			},
			wantErr: true,
		},
		{
			name: "failover with 1 target",
			mutate: func(in *forwardInput) {
				in.Balance = wire.BalanceFailover
				in.HealthCheck = true
				in.Targets = []wire.ForwardTarget{{Addr: "10.0.0.2:80"}}
			},
			wantErr: true,
		},
		{
			name:    "udp_idle_sec too small",
			mutate:  func(in *forwardInput) { in.UDPIdleSec = 5 },
			wantErr: true,
		},
		{
			name:    "udp_idle_sec too large",
			mutate:  func(in *forwardInput) { in.UDPIdleSec = 3601 },
			wantErr: true,
		},
		{
			name:    "self loop loopback with wildcard listen",
			mutate:  func(in *forwardInput) { in.Listen = "::"; in.Port = 8080; in.Targets = []wire.ForwardTarget{{Addr: "127.0.0.1:8080"}} },
			wantErr: true,
		},
		{
			name:    "self loop exact listen ip",
			mutate:  func(in *forwardInput) { in.Listen = "10.0.0.1"; in.Port = 8080; in.Targets = []wire.ForwardTarget{{Addr: "10.0.0.1:8080"}} },
			wantErr: true,
		},
		{
			name:     "self loop node address",
			mutate:   func(in *forwardInput) { in.Port = 8080; in.Targets = []wire.ForwardTarget{{Addr: "node1.example.com:8080"}} },
			nodeAddr: "node1.example.com",
			wantErr:  true,
		},
		{
			name:     "same host different port is not self loop",
			mutate:   func(in *forwardInput) { in.Port = 8080; in.Targets = []wire.ForwardTarget{{Addr: "127.0.0.1:9090"}} },
			nodeAddr: "127.0.0.1",
			wantErr:  false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := validBase()
			tc.mutate(&in)
			v, code, msg := validateForward(in, tc.nodeAddr)
			if tc.wantErr {
				if code == "" {
					t.Fatalf("expected validation error, got nil (validated=%+v)", v)
				}
				return
			}
			if code != "" {
				t.Fatalf("unexpected validation error: %s: %s", code, msg)
			}
			if tc.check != nil {
				tc.check(t, v)
			}
		})
	}
}
