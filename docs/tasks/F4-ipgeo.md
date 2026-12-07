# 任务单 F4：IP 归属地（合并 Forward-Go）

先读 `docs/design/forward-merge.md`。参考 Forward-Go 的以下文件（clone 到 `/tmp` 阅读，不复制代码）：
- `backend/internal/ipgeo/`；
- `scripts/fetch-ip-data.sh`。

规则：
- **不改 `internal/wire/` 和 `web/`。**
- 只在主控侧实现，Agent 不涉及。

## 1. 数据源
| 用途 | 数据 | 许可证 | 说明 |
|---|---|---|---|
| 地区 | ip2region xdb v4 / v6 | Apache-2.0 | 国家 / 省 / 市 / 运营商，中文 |
| ASN | DB-IP「IP to ASN Lite」CSV | CC BY 4.0 | ASN 号和组织名 |

- **读取方式**：xdb 格式自己实现读取，就是文件头、向量索引和二分查找，几十行。如果必须引入 `github.com/lionsoul2014/ip2region/binding/golang`，在报告里说明理由。ASN 的 CSV 自己解析成排序区间，查询用二分。**不引入 maxminddb。**
- **数据来源和更新**：
  - D2 镜像构建时下载固定版本，校验 sha256，放到 `/usr/share/zproxy/ipgeo/`。Dockerfile 只加一个下载阶段，与 T5 的 D2 协调：D2 已交付就直接改；没交付就把下载脚本写成 `scripts/fetch-ipgeo.sh`，在报告里说明，由 Claude 合并。
  - 可选在线更新：`POST /api/ipgeo/update` 从上游拉取最新版本，经过校验和格式验证后，原子切换到数据目录下的 `ipgeo/<version>/`，保留上一个版本用于回滚。默认关闭；设置项 `ipgeo.auto_update` 打开后每周检查一次。
- **许可证和署名**：`GET /api/ipgeo/info` 返回数据源、版本、日期、许可证、链接，前端会在设置页显示署名（CC BY 4.0 要求署名）。

## 2. 查询接口
- `POST /api/ipgeo/lookup` `{ips: [...]}`，最多 500 个。返回 `{results: {"<ip>": {country, region, city, isp, asn, as_org, private: bool}}}`。
  - 私有地址、回环地址、CGNAT（100.64.0.0/10）直接标记 `private`，不查库。
  - 非法 IP 忽略。
- 查询在内存里完成，用 LRU 缓存 10,000 条。数据没加载时返回 503 `ipgeo_unavailable`，接口本身不报错崩溃。
- **不改**现有接口的返回结构：前端拿到 IP 列表后批量调用 lookup。这样归属地和各业务接口解耦。

## 3. 测试
- 单元测试（`-race`）：
  - xdb 读取：用小的测试库文件（自己构造，或者截取上游的一小段，并注明来源）；
  - ASN 区间查找；
  - 私有地址判断；
  - LRU；
  - 更新的原子切换和回滚；
  - 并发查询。
- `scripts/dev/e2e-f4.sh`（测试环境有锁）：
  - 查询 `8.8.8.8`、`1.1.1.1`、`114.114.114.114`、`2001:4860:4860::8888` 和一个私网地址，结果字段合理；
  - 查询 501 个 IP 返回 400；
  - 删除数据目录后返回 503。

## 4. 交付
按 AGENTS.md §4 格式交付。另外附上：
- 数据体积（内存占用、磁盘占用）；
- 单次查询耗时；
- 给前端的字段说明（交给 T2）。
