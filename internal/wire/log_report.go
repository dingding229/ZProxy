package wire

// LogReportItem 表示 Agent 上报的一条聚合后的 Warn/Error 日志。
type LogReportItem struct {
	Level     string `json:"level"`               // warn | error
	Component string `json:"component,omitempty"` // 组件/操作名
	Message   string `json:"message"`             // 脱敏后的消息
	Count     int64  `json:"count"`               // 周期内合并次数
	FirstAt   int64  `json:"first_at"`            // unix 秒
	LastAt    int64  `json:"last_at"`             // unix 秒
	Detail    string `json:"detail,omitempty"`    // ≤8KB 脱敏后的字段/堆栈
}

// LogReport 是 Agent 定期（每 10 秒）向主控上报的聚合错误/警告批次（LOG1）。
type LogReport struct {
	Items   []LogReportItem `json:"items"`
	Dropped uint64          `json:"dropped,omitempty"`
}
