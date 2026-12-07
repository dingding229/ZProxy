# SS3：SS2022 增删用户热更新不再打断在途连接

负责会话：T6　依赖：M3、S2　允许修改契约：否

## 背景
`internal/core/proto/ss2022/ss2022.go` 的 `UpdateUsers` 每次新建一个 `MultiService` 并用 atomic.Pointer 整表替换，
因为 sing-shadowsocks 的 `MultiService.UpdateUsersWithPasswords` 内部不加锁。
S2 稳定性测试（2 小时，期间持续增删用户）里出现 30 次在途短连接断开（0.069%）。
替换会丢掉防重放过滤器和 UDP 会话映射；TCP 是否也受影响要查清。

## 任务
1. **先定位根因**：写一个可稳定复现的单元测试或基准，在持续 UpdateUsers 的同时跑 TCP 短连接和 UDP 往返，确认断开究竟发生在 TCP 握手、TCP 中途，还是 UDP 会话上，并在报告里写明。
2. **修复**，目标：增删用户时其他用户的 TCP 连接（握手中和已建立的）、UDP 会话都不断开；被删用户的新连接被拒绝。可选方案（自行评估，报告里说明取舍）：
   - 保留单个 MultiService，用读写锁或 copy-on-write 包住用户表，读侧不持锁跑整条连接；
   - 继续整表替换，但把 UDP 会话、防重放状态迁移到新实例，或让旧实例处理完已开始的 UDP 会话；
   - 必要时在本包内自行实现 2022 多用户 EIH 查表（不 fork 上游）。
   不得关闭防重放和时间戳校验。
3. chacha20 每用户端口模式（`perUserMode`）同样检查：增删一个用户不应影响其他端口的连接。
4. 单元测试必须通过 `-race`（`CGO_ENABLED=1 scripts/dev/go.sh test -race ./internal/core/proto/ss2022/...`）。
5. 回归：`scripts/dev/regress.sh m3 a1`；再跑缩短版稳定性测试（`scripts/dev/soak.sh`，时长按脚本参数设为 20 分钟以上），报告修复前后的断开次数。
6. 更新代码中的「已知限制」注释。

## 验收
- 复现测试在修复前失败、修复后通过；
- race 单测、m3、a1 通过；
- 缩短版稳定性测试中，SS2022 因热更新导致的断开为 0（报告贴统计）。
