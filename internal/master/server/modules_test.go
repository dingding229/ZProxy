package server

import (
	"net/http"
	"zproxy/internal/master/mod/ipcontrol"
	"zproxy/internal/master/mod/routing"
	"zproxy/internal/master/store"
)

type outboundDTO = routing.OutboundDTO
type lookupListHit = ipcontrol.LookupListHit
type lookupKnownUser = ipcontrol.LookupKnownUser
type KickedIPResponse = ipcontrol.KickedIPResponse
type ipListPreviewUser = ipcontrol.IPListPreviewUser

var listAppliesToNode = ipcontrol.ListAppliesToNode

func (s *Server) handleListIPBlocks(w http.ResponseWriter, r *http.Request) {
	s.ipHTTP().HandleListIPBlocks(w, r)
}
func buildAllowList(settings store.IPBlockSettings, nodes []store.Node, ext ...store.ExtEntrySourceIPs) []string {
	var entries []ipcontrol.External
	for _, e := range ext {
		entries = append(entries, ipcontrol.External{EntryName: e.EntryName, Host: e.Host, SourceIPs: e.SourceIPs})
	}
	return ipcontrol.BuildAllowList(settings, store.IPControlNodes(nodes), entries...)
}
