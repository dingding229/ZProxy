import type {
  TopologyExtEntry,
  TopologyLink,
  TopologyLinkKind,
  TopologyLinkStatus,
  TopologyServer,
} from '../../api/topology'

export interface MergedTopologyEdge {
  key: string // `${fromServerId}->${toServerId}`
  fromServerId: number
  toServerId: number
  links: TopologyLink[]
  primary: TopologyLink
  status: TopologyLinkStatus
  totalUpBps: number | null
  totalDownBps: number | null
  totalBps: number | null
  totalConns: number | null
}

export interface TopologyColumn {
  key: string
  tier: number
  title: string
  servers: TopologyServer[]
  x: number
  w: number
  headerY: number
  minY: number
  maxY: number
}

export interface LayoutNodeRect {
  serverId: number
  server: TopologyServer
  colIdx: number
  x: number
  y: number
  w: number
  h: number
  cx: number
  cy: number
}

export interface LayoutPoint {
  x: number
  y: number
}

export interface LayoutLabelBox {
  x: number
  y: number
  w: number
  h: number
  text: string
  fullText: string
}

export interface LayoutEdgeGeom {
  edge: MergedTopologyEdge
  // Consecutive cubic Béziers: start, control 1, control 2, end.
  curves: [LayoutPoint, LayoutPoint, LayoutPoint, LayoutPoint][]
  isSkip: boolean
  labelBox: LayoutLabelBox
}

export interface TopologyGraphLayout {
  columns: TopologyColumn[]
  nodeRects: Map<number, LayoutNodeRect>
  edgeGeoms: LayoutEdgeGeom[]
  bounds: { maxX: number; maxY: number }
  cardW: number
  gutter: number
}

export interface TopologyFilterState {
  search: string
  onlyAbnormal: boolean
  status: 'all' | TopologyLinkStatus
  kind: 'all' | TopologyLinkKind
  traceSubNodeId: number | null
}

export type TopologySelection =
  | { kind: 'server'; serverId: number }
  | { kind: 'ext'; extEntryId: number }
  | { kind: 'edge'; edgeKey: string; activeLinkId: string }
  | { kind: 'link'; linkId: string }
  | { kind: 'user'; userId: number }

export interface TopologyRegionGroup {
  key: string
  countryCode: string
  regionLabel: string
  connections: number
  bps: number | null
  userIds: number[]
}

export interface TopologyLayoutOptions {
  compact?: boolean
  hintServerIds?: Set<number>
  extTargetLinksByServer?: Map<number, TopologyLink[]>
  measureTextPx?: (text: string, bold: boolean) => number
}

export interface ResolvedEdgeDisplay {
  status: TopologyLinkStatus
  labelBox: LayoutLabelBox
  isUserRelated: boolean
}

export type ExtEntriesByServer = Map<number, TopologyExtEntry[]>
