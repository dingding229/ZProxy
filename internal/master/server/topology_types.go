package server

import "zproxy/internal/master/store"

// ---------- GET /api/topology ----------

type topologyPartialNodeDTO struct {
	NodeID int64  `json:"node_id"`
	Name   string `json:"name"`
	Reason string `json:"reason"`
}

type topologyAlertDTO struct {
	Code string `json:"code"`
	Text string `json:"text"`
}

type topologyServerDTO struct {
	ID           int64              `json:"id"`
	Name         string             `json:"name"`
	CountryCode  string             `json:"country_code"`
	Address      string             `json:"address"`
	Online       bool               `json:"online"`
	LastSeen     int64              `json:"last_seen"`
	AgentVersion string             `json:"agent_version"`
	CPUPercent   *float64           `json:"cpu_percent"`
	MemPercent   *float64           `json:"mem_percent"`
	UpBps        *int64             `json:"up_bps"`
	DownBps      *int64             `json:"down_bps"`
	Connections  *int               `json:"connections"`
	Role         string             `json:"role"` // entry | relay | landing | standalone
	Depth        int                `json:"depth"`
	Alerts       []topologyAlertDTO `json:"alerts"`
	CanProbe     bool               `json:"can_probe"`
}

type topologyLinkFromDTO struct {
	ServerID     *int64  `json:"server_id"`
	ExtEntryID   *int64  `json:"ext_entry_id"`
	Port         *int    `json:"port"`
	OutboundName *string `json:"outbound_name"`
}

type topologyLinkToDTO struct {
	ServerID  *int64 `json:"server_id"`
	Host      string `json:"host"`
	Port      *int   `json:"port"`
	InboundID *int64 `json:"inbound_id"`
	ForwardID *int64 `json:"forward_id"`
}

type topologyLinkTargetDTO struct {
	Addr      string   `json:"addr"`
	OK        *bool    `json:"ok"`
	Error     *string  `json:"error"`
	LatencyMs *float64 `json:"latency_ms"`
	CheckedAt *int64   `json:"checked_at"`
}

type topologyLinkDTO struct {
	ID           string                  `json:"id"`   // fwd:<id> | out:<id> | ext:<id>
	Kind         string                  `json:"kind"` // relay | forward | chain_outbound | ext_entry
	Name         string                  `json:"name"`
	Enabled      bool                    `json:"enabled"`
	From         topologyLinkFromDTO     `json:"from"`
	To           topologyLinkToDTO       `json:"to"`
	Network      string                  `json:"network"` // tcp | udp | tcp_udp
	Balance      *string                 `json:"balance"` // round_robin | weighted | null
	ListenIP     *string                 `json:"listen_ip"`
	EgressIP     *string                 `json:"egress_ip"`
	Status       string                  `json:"status"` // ok | degraded | down | unknown | disabled
	Reason       *string                 `json:"reason"`
	ReasonText   *string                 `json:"reason_text"`
	LatencyMs    *float64                `json:"latency_ms"`
	LossPercent  *float64                `json:"loss_percent"`
	JitterMs     *float64                `json:"jitter_ms"`
	MetricSource *string                 `json:"metric_source"` // health | probe | manual | null
	UpBps        *int64                  `json:"up_bps"`
	DownBps      *int64                  `json:"down_bps"`
	Connections  *int                    `json:"connections"`
	CheckedAt    *int64                  `json:"checked_at"`
	Targets      []topologyLinkTargetDTO `json:"targets"`
	SubNodeIDs   []int64                 `json:"sub_node_ids"`
	UserCount    int                     `json:"user_count"`
}

type topologyPathHopDTO struct {
	ServerID   *int64  `json:"server_id"`
	ExtEntryID *int64  `json:"ext_entry_id"`
	LinkID     *string `json:"link_id"`
	Port       *int    `json:"port"`
}

type topologyPathDTO struct {
	SubNodeID int64                `json:"sub_node_id"`
	Name      string               `json:"name"`
	Kind      string               `json:"kind"` // direct | relay | external
	Hops      []topologyPathHopDTO `json:"hops"`
}

// topologyExtEntryDTO 描述无 Agent 的外部转发入口，附着在目标服务器上展示。
type topologyExtEntryDTO struct {
	ID             int64   `json:"id"`
	Name           string  `json:"name"`
	Host           string  `json:"host"`
	Port           int     `json:"port"`
	TargetServerID int64   `json:"target_server_id"`
	TargetLinkID   *string `json:"target_link_id"`
	TargetPort     int     `json:"target_port"`
}

type topologySummaryDTO struct {
	ServersOnline    int    `json:"servers_online"`
	ServersTotal     int    `json:"servers_total"`
	LinksOK          int    `json:"links_ok"`
	LinksDegraded    int    `json:"links_degraded"`
	LinksDown        int    `json:"links_down"`
	LinksUnknown     int    `json:"links_unknown"`
	AffectedSubNodes int    `json:"affected_sub_nodes"`
	LandingBps       *int64 `json:"landing_bps"`
	Connections      int    `json:"connections"`
}

type topologyResponseDTO struct {
	CollectedAt  int64                    `json:"collected_at"`
	Stale        bool                     `json:"stale"`
	PartialNodes []topologyPartialNodeDTO `json:"partial_nodes"`
	Servers      []topologyServerDTO      `json:"servers"`
	Links        []topologyLinkDTO        `json:"links"`
	Paths        []topologyPathDTO        `json:"paths"`
	ExtEntries   []topologyExtEntryDTO    `json:"ext_entries"`
	Summary      topologySummaryDTO       `json:"summary"`
}

// ---------- GET /api/topology/sources ----------

type topologyUserSourceDTO struct {
	IP          *string `json:"ip"`
	CountryCode string  `json:"country_code"`
	Region      string  `json:"region"`
	ISP         string  `json:"isp"`
	Connections *int    `json:"connections"`
	Bps         *int64  `json:"bps"`
	FirstStart  *int64  `json:"first_start"`
	LastSeenAt  *int64  `json:"last_seen_at"`
	Kind        string  `json:"kind"` // live | recent | unknown_relay | hidden_ext
	SubNodeIDs  []int64 `json:"sub_node_ids"`
}

type topologyUserRouteDTO struct {
	FirstServerID   int64    `json:"first_server_id"`
	LandingServerID int64    `json:"landing_server_id"`
	LinkIDs         []string `json:"link_ids"`
	Ambiguous       bool     `json:"ambiguous"`
	Connections     int      `json:"connections"`
	Bps             *int64   `json:"bps"`
}

type topologyUserSourcesDTO struct {
	UserID      int64                   `json:"user_id"`
	Username    string                  `json:"username"`
	Connections int                     `json:"connections"`
	Bps         *int64                  `json:"bps"`
	Via         string                  `json:"via"` // direct | relay | ext_entry | mixed
	Sources     []topologyUserSourceDTO `json:"sources"`
	Routes      []topologyUserRouteDTO  `json:"routes"`
}

type topologySourcesResponseDTO struct {
	CollectedAt      int64                    `json:"collected_at"`
	PartialNodes     []topologyPartialNodeDTO `json:"partial_nodes"`
	TotalConnections int                      `json:"total_connections"`
	TotalBps         *int64                   `json:"total_bps"`
	Users            []topologyUserSourcesDTO `json:"users"`
}

// ---------- GET /api/topology/destinations ----------

type topologyDestinationItemDTO struct {
	Host             string  `json:"host"`
	Connections      int     `json:"connections"`
	Bps              *int64  `json:"bps"`
	LandingServerIDs []int64 `json:"landing_server_ids"`
}

type topologyDestinationOtherDTO struct {
	Connections int    `json:"connections"`
	Bps         *int64 `json:"bps"`
}

type topologyDestinationsResponseDTO struct {
	CollectedAt  int64                        `json:"collected_at"`
	PartialNodes []topologyPartialNodeDTO     `json:"partial_nodes"`
	Items        []topologyDestinationItemDTO `json:"items"`
	Other        topologyDestinationOtherDTO  `json:"other"`
}

// ---------- GET /api/topology/links/{id} ----------

type topologyLinkConnDTO struct {
	ID         string `json:"id"`
	NodeID     int64  `json:"node_id"`
	InboundTag string `json:"inbound_tag"`
	UserID     int64  `json:"user_id"`
	Username   string `json:"username"`
	Network    string `json:"network"`
	Source     string `json:"source"`
	Dest       string `json:"dest"`
	Up         uint64 `json:"up"`
	Down       uint64 `json:"down"`
	UpBps      *int64 `json:"up_bps"`
	DownBps    *int64 `json:"down_bps"`
	Start      int64  `json:"start"`
}

type topologyLinkSubNodeDTO struct {
	ID      int64  `json:"id"`
	Name    string `json:"name"`
	Kind    string `json:"kind"`
	Visible bool   `json:"visible"`
}

type topologyLinkUserDTO struct {
	UserID   int64  `json:"user_id"`
	Username string `json:"username"`
}

type topologyLinkProbeSeriesDTO struct {
	Hour1  []store.ProbeResultRow `json:"1h"`
	Hour24 []store.ProbeResultRow `json:"24h"`
}

type topologyLinkDetailResponseDTO struct {
	CollectedAt  int64                      `json:"collected_at"`
	PartialNodes []topologyPartialNodeDTO   `json:"partial_nodes"`
	Link         topologyLinkDTO            `json:"link"`
	SiblingLinks []topologyLinkDTO          `json:"sibling_links"`
	ProbeSeries  topologyLinkProbeSeriesDTO `json:"probe_series"`
	Connections  []topologyLinkConnDTO      `json:"connections"`
	SubNodes     []topologyLinkSubNodeDTO   `json:"sub_nodes"`
	Users        []topologyLinkUserDTO      `json:"users"`
}

// ---------- POST /api/topology/links/{id}/probe ----------

type topologyLinkProbeTargetDTO struct {
	Addr      string   `json:"addr"`
	Success   int      `json:"success"`
	Failed    int      `json:"failed"`
	OK        bool     `json:"ok"`
	MinMs     *float64 `json:"min_ms"`
	AvgMs     *float64 `json:"avg_ms"`
	MaxMs     *float64 `json:"max_ms"`
	Error     *string  `json:"error"`
	CheckedAt int64    `json:"checked_at"`
}

type topologyLinkProbeResponseDTO struct {
	LinkID      string                       `json:"link_id"`
	CheckedAt   int64                        `json:"checked_at"`
	Status      string                       `json:"status"`
	Reason      *string                      `json:"reason"`
	ReasonText  *string                      `json:"reason_text"`
	LatencyMs   *float64                     `json:"latency_ms"`
	LossPercent *float64                     `json:"loss_percent"`
	JitterMs    *float64                     `json:"jitter_ms"`
	Targets     []topologyLinkProbeTargetDTO `json:"targets"`
}
