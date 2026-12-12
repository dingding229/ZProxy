package manager

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"zproxy/internal/agent/geodata"
	obmgr "zproxy/internal/core/outbound/manager"
	"zproxy/internal/core/router"
	"zproxy/internal/wire"
)

func (m *Manager) Router() *router.Router    { return m.router }
func (m *Manager) Outbounds() *obmgr.Manager { return m.outbounds }

// SetConnLimits 配置代理内核全局和单用户活跃连接上限（TCP 与 UDP 分别计数）。
func (m *Manager) SetConnLimits(maxGlobal, maxPerUser int) {
	if m.router != nil {
		m.router.SetConnLimits(maxGlobal, maxPerUser)
	}
}

// SetGeoDownloader 配置主控地址与 HTTP 客户端，用于按哈希下载 /dl/geodata/*.dat。
func (m *Manager) SetGeoDownloader(masterURL string, hc *http.Client) {
	m.geoCache.Store(geodata.NewCache(m.dataDir, masterURL, hc, m.log))
}

// compileAndSwapRoutingLocked 编译当前 RoutingSpec + 已缓存的按需 geo 数据，并原子替换 Router 匹配器。
// 若 geo 文件正在后台下载，先用已有缓存（或空 geo）编译，下载完成后由回调自动热替换。
func (m *Manager) compileAndSwapRoutingLocked(ctx context.Context) (errs []wire.InboundError, fatal bool) {
	spec := m.lastRouting
	if spec == nil {
		m.router.SetCompiledRouter(nil)
		if m.outbounds != nil {
			m.outbounds.SetReferencedTags(nil)
		}
		return nil, false
	}

	needSites, needIPs := router.CollectRequiredGeo(spec)
	var geoSet *router.GeoDataSet

	if len(needSites) > 0 || len(needIPs) > 0 {
		geoSet = &router.GeoDataSet{}
		geoCache := m.geoCache.Load()
		onReady := func() {
			m.mu.Lock()
			reloadErrs, reloadFatal := m.compileAndSwapRoutingLocked(ctx)
			clearedWarn := false
			if !reloadFatal && len(reloadErrs) == 0 && len(m.lastApplyRes.Errors) > 0 {
				kept := m.lastApplyRes.Errors[:0]
				for _, e := range m.lastApplyRes.Errors {
					if e.Tag == "routing" && strings.Contains(e.Error, "downloading,") {
						clearedWarn = true
						continue
					}
					kept = append(kept, e)
				}
				if clearedWarn {
					m.lastApplyRes.Errors = kept
				}
			}
			m.mu.Unlock()
			if reloadFatal || len(reloadErrs) > 0 {
				m.log.Warn("routing hot-reload after geodata ready had errors", "fatal", reloadFatal, "errors", reloadErrs)
			} else if clearedWarn {
				m.notifyRuntimeWarnChange()
			}
		}

		if len(needSites) > 0 {
			var sitePath string
			var ready bool
			if geoCache != nil && m.lastGeoData != nil && m.lastGeoData.GeoSite != nil {
				sitePath, ready = geoCache.ResolvePath(ctx, "geosite", m.lastGeoData.GeoSite, onReady)
			}
			if sitePath != "" {
				sites, err := router.LoadGeoSiteSelective(sitePath, needSites)
				if err != nil {
					errs = append(errs, wire.InboundError{Tag: "routing", Error: fmt.Sprintf("warning: load geosite failed: %v", err)})
				} else {
					geoSet.Sites = sites
				}
			} else if !ready {
				errs = append(errs, wire.InboundError{Tag: "routing", Error: "warning: geosite downloading, geosite rules temporarily inactive"})
			}
		}

		if len(needIPs) > 0 {
			var ipPath string
			var ready bool
			if geoCache != nil && m.lastGeoData != nil && m.lastGeoData.GeoIP != nil {
				ipPath, ready = geoCache.ResolvePath(ctx, "geoip", m.lastGeoData.GeoIP, onReady)
			}
			if ipPath != "" {
				ips, err := router.LoadGeoIPSelective(ipPath, needIPs)
				if err != nil {
					errs = append(errs, wire.InboundError{Tag: "routing", Error: fmt.Sprintf("warning: load geoip failed: %v", err)})
				} else {
					geoSet.IPs = ips
				}
			} else if !ready {
				errs = append(errs, wire.InboundError{Tag: "routing", Error: "warning: geoip downloading, geoip rules temporarily inactive"})
			}
		}
	}

	compiled, err := router.CompileRouting(spec, geoSet, m.lastDNS)
	if err != nil {
		return append(errs, wire.InboundError{Tag: "routing", Error: err.Error()}), true
	}
	m.router.SetCompiledRouter(compiled)
	if m.outbounds != nil {
		m.outbounds.SetReferencedTags(compiled.ReferencedOutbounds())
	}
	return errs, false
}
