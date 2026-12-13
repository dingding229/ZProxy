// Package deploy 嵌入部署模板（供主控生成 Agent 安装脚本使用）。
package deploy

import _ "embed"

//go:embed agent/zproxy-agent.service
var AgentSystemdUnit string

//go:embed agent/zproxy-agent.openrc
var AgentOpenRCScript string

//go:embed agent/zproxy-agent.procd
var AgentProcdScript string
