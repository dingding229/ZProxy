package alerts

import "encoding/json"

// EventSystemError 系统错误告警事件类型（LOG1）。
const EventSystemError = "system_error"

func init() {
	spec := EventSpec{
		Type:            EventSystemError,
		Category:        "system",
		Label:           "系统错误",
		Description:     "首次出现的 Error 级问题，或 10 分钟内同一问题超过 20 次时告警（同一问题每天最多一条）",
		DefaultEnabled:  false,
		DefaultCooldown: 1440,
		DefaultThresh:   json.RawMessage(`{}`),
		ThresholdKind:   "none",
	}
	eventSpecs = append(eventSpecs, spec)
	eventSpecByType[spec.Type] = spec
}
