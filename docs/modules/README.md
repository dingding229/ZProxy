# 主控模块说明目录

按[模块化拆分方案](../plans/modularization.md)，每次迁移一个模块时，在 `internal/master/mod/<模块名>/README.md` 维护下列内容，并在这里添加链接。B0 已建立共享数据库层 `internal/platform/db`。

- [ops：审计、事件、运行问题与告警](../../internal/master/mod/ops/README.md)（B1）
- [certs：证书与 DNS 凭据](../../internal/master/mod/certs/README.md)（B2）
- [routing：出站、分流、WARP 与地理数据](../../internal/master/mod/routing/README.md)（B2）
- [ipcontrol：IP 名单、封禁与候选](../../internal/master/mod/ipcontrol/README.md)（B2）
- [auth：管理员认证与会话](../../internal/master/mod/auth/README.md)（B3）
- [users：用户、端口、批量操作与门户](../../internal/master/mod/users/README.md)（B3）

## README 模板

以下以 `extsub` 为填写示例；落地时换成模块的真实名称、接口和测试清单。没有的项目写「无」。

```markdown
# extsub

## 职责
负责外部订阅的拉取、解析和缓存。说明不由本模块负责的相邻功能。

## 数据表
- 独占写入：user_ext_sources、user_ext_cache。列出全部表及各自用途。
- 跨模块只读：逐表列出所属模块、查询入口及必须联表的原因。普通读取优先调用所属模块的 API。
- 迁移：列出对应 migrations/sqlite 文件，沿用全局 goose 顺序。

## 对外接口
逐项列出 api.go 暴露的类型、函数和方法，标明调用方、参数语义、错误与事务边界。列出 HTTP 路由、权限及相关 wire 消息（如有）。

## 依赖
逐项列出共享包、依赖模块及使用的 api.go 符号，说明由 app 如何注入。不要直接导入其他模块的内部包。

## 验证
- 单测：scripts/dev/go.sh test -count=1 ./internal/master/mod/extsub/...
- 竞态：CGO_ENABLED=1 scripts/dev/go.sh test -race -count=1 ./internal/master/mod/extsub/...
- e2e：scripts/dev/regress.sh extentry1 subn1 subl1
- 列出每项 e2e 覆盖的场景、前置条件及必须人工验证的事项。
```

所有命令从仓库根目录执行，编译和测试只在测试服务器容器内运行。日常修改先跑本模块的测试；改动共享层、跨模块接口或准备发布时，另跑完整验收和升级测试。

边界与 SQL 写表基线：`scripts/dev/go.sh test -v -run Arch ./internal/archtest/`。默认报告模式；在运行 Go 测试的容器内设置 `ZPROXY_ARCH_ENFORCE=1` 才会因边界违规失败。SQL 报告是静态线索，并不代替对动态 SQL 和跨模块事务的人工核对。
