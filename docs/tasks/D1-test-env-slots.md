# 任务单 D1：测试环境多槽位（渐进式改造）

执行会话：后端（318abb29）。

## 背景
- 8 个会话共用一套 `zproxy-dev` 环境，每个 e2e 都要先拿 `.devdata/env.lock` 这一把锁，排队经常 5–6 个。
- 容器名、端口、数据目录在大约 90 处写死。
- 其他会话**正在**改各自的 e2e 脚本，所以不能一次性改写全部脚本。

## 为什么改脚本是安全的
远端是 rsync 同步过去的，rsync 先写临时文件再 rename。正在运行的 bash 持有的是旧 inode，所以本地改脚本不会影响正在跑的 e2e。

## 设计：渐进式迁移
1. **槽位参数化**：
   - `env.sh` 增加 `ZPROXY_SLOT`。槽位 0 的命名与现在**完全一致**：`zproxy-dev-*`、18080 等端口、`.devdata/`；
   - 槽位 N（1..2）：
     - compose 项目名、容器名、网络名改为 `zproxy-devN-*`；
     - 端口整体加 `N*1000`：18080 → 19080 / 20080，Agent 端口段同理。**先确认目标端口在服务器上空闲**（`ss -tlnp`）；
     - 数据目录 `.devdata/slotN/`。
   - `env.sh` 导出一组变量，例如 `DEV_MASTER`、`DEV_AGENT`、`DEV_AGENT2`、`DEV_WEB`、`DEV_NET`、`MASTER_PORT`、`AGENT_PORT_BASE`、`DEVDATA`。
   - `compose.yml` 用环境变量插值，槽位 0 的默认值等于现状。
2. **锁变成槽位池**：
   - 每个槽位一把锁 `.devdata/env.lock`（槽位 0）、`.devdata/slotN/env.lock`；
   - 脚本声明自己是否支持槽位：`ZPROXY_SLOT_AWARE=1`，在 source env.sh 之前设置：
     - **已改造**的脚本：依次尝试空闲槽位（优先 1、2，再到 0），拿到哪个就用哪个；
     - **未改造**的脚本：只能用槽位 0，行为和现在一样。
   - `env.owner` 按槽位分别记录持有者；
   - 新增 `scripts/dev/slots.sh`：列出每个槽位的持有者和已运行时长。
3. **本单改造范围**：
   - `env.sh`、`up.sh`、`down.sh`、`envlock.sh`、`compose.yml`；
   - 以及当前**没有会话在改**的 e2e：m1、m2、m3、m4、m4b、m5、a1、h1、f1、f1b、f3、f4、p1、e3、e4、d2。
   - 其他 e2e（x1、x2、m6、m7、m8、e2、f2）留给对应会话在下一次改动时迁移。在 `docs/dev-slots.md` 里写一份迁移指南：替换哪些写死的名字和端口，一般只要几分钟。
4. **e2e 自己额外起的容器**（`zproxy-x2-nginx`、`zproxy-e4-pebble` 等）也要带上槽位后缀，避免两个槽位同时跑同一个 e2e 时撞名。
5. **镜像**：各槽位共用同一个 dev 镜像。镜像构建（`docker build`）用单独的 `.devdata/build.lock` 串行，构建期间不占槽位锁。

## 规则
- 只操作 `zproxy-` 前缀的资源。槽位用到的新端口先确认空闲，并写进 `docs/dev-slots.md`。
- **槽位 0 的行为必须和现在完全一致**。验证方法：未改造的脚本照常跑通。
- 不改 Go 代码、`web/`、wire。

## 验证
1. 槽位 1 跑 e2e-m1 的同时，槽位 2 跑 e2e-m3，槽位 0 跑一个未改造的 e2e（比如 e2e-m6），三者都通过；
2. 你改造过的每一个 e2e，在槽位 1 上都单独通过一次；
3. 某个槽位的 e2e 被中途 kill 后，锁能释放，下一个任务能拿到这个槽位；
4. 服务器上的资源（内存、CPU）：三个槽位同时运行时的峰值写进报告，判断 3 个槽位是否合适。

## 交付
按 AGENTS.md §4 格式交付。另外附上：
- `docs/dev-slots.md`（用法、端口表、迁移指南）；
- 并发跑的计时对比。
