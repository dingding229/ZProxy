package manager

import (
	"context"
	"io"
	"log/slog"
	"testing"

	"zproxy/internal/core"
	"zproxy/internal/core/fdpass"
)

type fakeBaseInbound struct {
	tag    string
	closed bool
}

func (f *fakeBaseInbound) Tag() string                     { return f.tag }
func (f *fakeBaseInbound) Start(context.Context) error     { return nil }
func (f *fakeBaseInbound) UpdateUsers([]core.User) error   { return nil }
func (f *fakeBaseInbound) Close() error                    { f.closed = true; return nil }

type fakeReusePortInbound struct {
	fakeBaseInbound
	stopped bool
}

func (f *fakeReusePortInbound) StopAccepting() error { f.stopped = true; return nil }

type fakePreparerStopperInbound struct {
	fakeReusePortInbound
	prepared bool
}

func (f *fakePreparerStopperInbound) PrepareSwitchover() error {
	f.prepared = true
	return f.StopAccepting()
}

type fakeExporterInbound struct {
	fakeReusePortInbound
}

func (f *fakeExporterInbound) ExportListeners() ([]fdpass.ExportedFD, error) { return nil, nil }

func TestPrepareSwitchoverPreservesReusePortAndPreparesShadowTLS(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	m := New(t.TempDir(), log)
	defer m.Close()

	exporter := &fakeExporterInbound{fakeReusePortInbound: fakeReusePortInbound{fakeBaseInbound: fakeBaseInbound{tag: "socks5"}}}
	xray := &fakeReusePortInbound{fakeBaseInbound: fakeBaseInbound{tag: "vless-xray"}}
	stls := &fakePreparerStopperInbound{fakeReusePortInbound: fakeReusePortInbound{fakeBaseInbound: fakeBaseInbound{tag: "ss-stls"}}}
	plain := &fakeBaseInbound{tag: "plain-non-exporter"}

	m.mu.Lock()
	m.inbounds["socks5"] = &managedInbound{inbound: exporter}
	m.inbounds["vless-xray"] = &managedInbound{inbound: xray}
	m.inbounds["ss-stls"] = &managedInbound{inbound: stls}
	m.inbounds["plain-non-exporter"] = &managedInbound{inbound: plain}
	m.mu.Unlock()

	m.PrepareSwitchover()

	if exporter.stopped || exporter.closed {
		t.Fatalf("exporter inbound must not be stopped/closed in PrepareSwitchover")
	}
	if xray.stopped || xray.closed {
		t.Fatalf("SO_REUSEPORT AcceptStopper-only inbound (Xray) must not be stopped in PrepareSwitchover")
	}
	if !stls.prepared || !stls.stopped {
		t.Fatalf("ShadowTLS inbound implementing PrepareSwitchover must be prepared before child start")
	}
	if !plain.closed {
		t.Fatalf("plain non-exporter non-stopper inbound must be closed in PrepareSwitchover")
	}

	m.mu.Lock()
	_, hasXray := m.inbounds["vless-xray"]
	_, hasExporter := m.inbounds["socks5"]
	_, hasSTLS := m.inbounds["ss-stls"]
	_, hasPlain := m.inbounds["plain-non-exporter"]
	m.mu.Unlock()

	if !hasXray || !hasExporter {
		t.Fatalf("expected xray and exporter to remain in m.inbounds")
	}
	if hasSTLS || hasPlain {
		t.Fatalf("expected prepared/closed inbounds removed from m.inbounds for RecoverSwitchover")
	}
}
