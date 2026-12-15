# GEOFIX：IP 归属地国家准确度修复

工作区：/Volumes/SSD/项目/ZProxy/.wt/w47（分支 geofix，基于 main 40e89e0）。

## 问题与实测
国家字段只取自 ip2region，境外 IP 的国家判断偏差大。规划者用云厂商自己公布的归属清单抽样 26376 个 IPv4 实测：

| 样本 | ip2region（现用） | DB-IP Country Lite |
|---|---|---|
| DigitalOcean | 73.0% | 99.7% |
| Vultr | 81.8% | 99.7% |
| Linode | 100% | 100% |
| AWS EC2 | 95.4% | 96.8% |
| GCP | 96.2% | 99.7% |
| 合计 | 90.3% | 98.9% |
| 其中港台日新韩 | 88.6% | 98.6% |

ip2region 典型错误：德国/新加坡/印度/荷兰/英国机房 IP 显示成美国。ip2region 对中国大陆的省市、运营商仍然有用，保留。

## 方案
国家以 DB-IP Country Lite 为准；ip2region 只补充省市/运营商。上游就是已经在用的 sapics/ip-location-db（CC BY 4.0，界面已有 DB-IP 署名），不引入新依赖、不用 GeoLite2。

## 要求
1. 数据：新增 `dbip-country-ipv4.csv`、`dbip-country-ipv6.csv`（格式 `start,end,CC`）。
   - `scripts/fetch-ipgeo.sh`、`checksums.txt` 固定到某个 commit 并写入实际 SHA-256；Docker 镜像和 `.devdata/ipgeo-cache` 的生成流程同步。
   - 在线更新 `update.go` 同时下载这两个文件，校验、原子切换、回滚与现有文件一致；country 与 asn 用同一个仓库 commit 取，避免版本不齐。
2. 查询 `lookupInDataset`：
   - country_code 取 DB-IP；国家名用 `countryCodeToName` 生成中文名（HK/MO/TW 用现有的港澳台名称），不再用 ip2region 的「中国」配香港代码。
   - ip2region 的国家码（经现有港澳台细分后）与 DB-IP 一致时，保留其省/市/运营商；不一致时丢弃省/市/运营商，不能出现「德国 · 圣何塞」。
   - DB-IP 未命中时才回退到 ip2region 的国家。ASN 逻辑不变。
3. 所有用到国家的地方口径一致：`ExtractCountryRanges`（按国家的 IP 名单）、`ListCountries`、节点地区自动识别、入站自动名称、在线 IP、订阅泄露检测、流量维度、端口守卫。`ExtractCountryRanges` 要按「DB-IP 优先、未命中回退 ip2region」计算，与逐 IP 查询结果一致；已有的国家名单在数据版本变化后要能重新编译。
4. 兼容：
   - 正式环境 `dataDir/ipgeo/<version>/` 里已有旧版下载数据，没有 country 文件，而且会优先于镜像内置数据加载。升级后必须立即生效：旧目录缺 country 文件时，country 从镜像内置数据补上，或整体改用内置数据；不能因为旧目录继续用 ip2region 的国家，也不能报不可用。回滚到这样的旧版本时同样处理。
   - 查询 LRU 缓存在切换数据后清空。
5. 内存：国家表要紧凑（v4 约 36.7 万段；国家码用 uint8/uint16 索引，合并相邻同国区间，v6 也要合并），保持现有的懒加载。报告里给出加载前后的常驻内存对比，增量控制在 15 MiB 以内；超过就改为从文件二分查找。
6. 设置页 IP 归属地卡片：数据源列表加上「DB-IP Country Lite」（版本、日期、许可），说明文字改成国家来自 DB-IP、省市与运营商来自 ip2region。
7. 测试：
   - 单测：DB-IP 与 ip2region 冲突取 DB-IP 并丢弃省市；一致时保留省市；未命中回退；港澳台名称与代码；v6；ExtractCountryRanges 与逐 IP 查询抽样一致；旧版下载目录缺文件时的补齐；更新与回滚；`-race`。
   - 准确度回归：放一份小的固定样本（从 DigitalOcean、Vultr、GCP 公布的清单各取几十条网段与国家，注明来源和日期，覆盖 US/DE/NL/GB/SG/JP/HK/TW/IN），用真实数据文件跑，要求国家准确率 ≥ 97%；单测环境没有真实数据文件时跳过，但在报告里贴一次真实运行的结果。
8. 文档：API.md / DESIGN.md 中 IP 归属地数据源说明同步；CHANGELOG `## [Unreleased]` 下「### 修复」加一条。不写版本号，不改 package.json。

## 验收（都在测试服务器上通过脚本执行）
- `go.sh vet/build`、`CGO_ENABLED=1 scripts/dev/go.sh test -race ./...`
- `web.sh install`、`run lint`、`run build`、`node --test tests/*.test.mjs`
- 镜像构建成功，容器内 `/api/ipgeo/lookup` 实查若干样本正确；涉及 IP 名单、订阅泄露、入站名称的 e2e 套件与 `regress.sh ui` 通过

不要提交 git；不要改 wire/core/00001_init.sql；不要把任何用户或生产节点的 IP 写进代码、样本或报告。按 AGENTS.md 格式交付报告。
