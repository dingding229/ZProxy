package server

import (
	"context"
	"log/slog"
	"net/http"
	"time"
	"zproxy/internal/master/config"
	"zproxy/internal/master/configbuild"
	"zproxy/internal/master/hub"
	"zproxy/internal/master/ipgeo"
	"zproxy/internal/master/mod/certs"
	"zproxy/internal/master/mod/ipcontrol"
	"zproxy/internal/master/mod/routing"
	"zproxy/internal/master/store"
)

func (s *Server) certHTTP() *certs.HTTP {
	h := &certs.HTTP{HTTPHooks: s.httpHooks(), Store: s.store.CertsRepository(), ParseIDParam: parseIDParam, Certs: s.certs}
	if s.hub != nil {
		h.Hub = s.hub
	}
	return h
}
func (s *Server) routingHTTP() *routing.HTTP {
	h := &routing.HTTP{HTTPHooks: s.httpHooks(), Store: s.store.RoutingRepository(), ParseIDParam: parseIDParam, ServerErrorWithCode: s.serverErrorWithCode, RoutingCrypto: s.routingCrypto, WarpClient: s.warpClient, WarpMgr: s.warpMgr, GeoSvc: s.geoSvc, ApplyChange: s.applyChange, ValidateHTTPURL: validateHTTPURL, ErrOutboundLoop: configbuild.ErrOutboundLoop, ErrNodeOffline: hub.ErrNodeOffline,
		Status: func(id int64) (routing.NodeStatus, bool) {
			st, ok := s.hub.Status(id)
			return routing.NodeStatus{Online: st.Online, Heartbeat: st.Heartbeat}, ok
		}}
	if s.hub != nil {
		h.Hub = s.hub
	}
	return h
}

const AgentIPListPathPrefix = ipcontrol.AgentIPListPathPrefix

type ipBlockManager = ipcontrol.BlockManager
type ipListManager = ipcontrol.ListManager

func transport(h *hub.Hub) ipcontrol.Transport {
	if h == nil {
		return nil
	}
	return h
}
func newIPBlockManager(cfg *config.Config, st *store.Store, h *hub.Hub, log *slog.Logger, now func() time.Time) *ipBlockManager {
	return ipcontrol.NewBlockManager(hub.ErrNodeOffline, cfg, st.IPControlRepository(), transport(h), log, now)
}
func newIPListManager(st *store.Store, h *hub.Hub, g *ipgeo.Service, dataDir string, log *slog.Logger, now func() time.Time) *ipListManager {
	return ipcontrol.NewListManager(st.IPControlRepository(), transport(h), g, dataDir, log, now)
}

// ipSources 使用与当前推送相同的节点快照。nil 仍由 sourceIndex 加载。
func (s *Server) ipSources(ctx context.Context, nodes []ipcontrol.Node) (ipcontrol.SourceIndex, error) {
	var raw []store.Node
	if nodes != nil {
		raw = make([]store.Node, len(nodes))
		for i, n := range nodes {
			raw[i] = store.Node{ID: n.ID, Name: n.Name, Enabled: n.Enabled, Address: n.Address, RelayAddress: n.RelayAddress, ReportedIPv4: n.ReportedIPv4, ReportedIPv6: n.ReportedIPv6, EgressIPs: n.EgressIPs, LocalAddrsJSON: n.LocalAddrsJSON}
		}
	}
	idx, err := s.sourceIndex(ctx, raw)
	if err != nil {
		return nil, err
	}
	out := make(ipcontrol.SourceIndex, len(idx))
	for ip, v := range idx {
		out[ip] = ipcontrol.Source{SourceKind: v.SourceKind, SourceName: v.SourceName}
	}
	return out, nil
}
func (s *Server) ipHTTP() *ipcontrol.HTTP {
	return &ipcontrol.HTTP{HTTPHooks: s.httpHooks(), Store: s.store.IPControlRepository(), ParseIDParam: parseIDParam, ServerErrorWithCode: s.serverErrorWithCode, MaxQueryPage: maxQueryPage, Hub: transport(s.hub), Log: s.log, IPGeo: s.ipgeo, IPList: s.ipList, IPBlock: s.ipBlock, SourceIndex: s.ipSources, StatusPageEnabled: s.StatusPageEnabled, WriteFake404: s.writeFake404,
		AuthenticateAgentNode: func(r *http.Request) (ipcontrol.Node, bool) {
			node, ok := s.authenticateAgentNode(r)
			return store.IPControlNode(node), ok
		},
		Kicks: func(ctx context.Context) []ipcontrol.KickedIPResponse {
			raw := s.hub.ListKickedIPs(ctx)
			out := make([]ipcontrol.KickedIPResponse, len(raw))
			for i, k := range raw {
				out[i] = ipcontrol.KickedIPResponse{UserID: k.UserID, IP: k.IP, ExpiresAt: k.ExpiresAt}
			}
			return out
		}}
}
