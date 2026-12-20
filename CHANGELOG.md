# CHANGELOG

本项目为按功能描述干净重写的独立实现，与 VPN Gate 官方及任何既有同类项目无隶属关系。版本号指本仓库自身的发布。

## v2.1 — 2026-12-20

补齐 v2 缺失项，安全口径不变：

- 控制台批量测速：单节点 + 批量（当前显示），只调用回环 Clash/Mihomo API，并发上限 4、进度显示、组外/报告外节点跳过、无 Clash 时只读禁用；secret 不进页面源码与日志；`--clash-api` 非回环拒绝，新增 `--clash-group`、`--speed-timeout-ms`。对真实 Mihomo 未端到端实测（mock 验证）。
- 三语 README：新增 `README.en.md`、`README.ja.md`，三版顶部互链，安全口径与未实测清单一致。
- 测试扩覆盖至 15 个文件：新增控制台测速（mock Clash）、网关可靠性、harvest 状态快照、移动端、解析边界、密码 YAML 安全/公开主机校验、池增厚与质量档位、风险评分与 UR 守卫、Worker mock、残留回归；`run_all.py` 全过、0 skip。
- 集成验证：JP/KR 双池真名单生成、harvest `--skip-openvpn-test` 真跑生成、build_mobile 真生成、install `--dry-run`、doctor `--offline`、compose YAML 解析与 Dockerfile 静态检查（本机无 docker，未构建镜像，已标注）。

## v2 — 2026-12-20

吸收同类方案 v0.8 公开功能描述中的能力面，安全口径保持并收紧（见 `SECURITY.md`）。全部文字、模板与实现为原创，未复制既有项目的文档、模板或代码。

### 新增

- 第五形态：Docker 网关（`templates/Dockerfile.gateway` + `templates/docker-compose.yaml`），容器内跑 Mihomo + 收割器，宿主机只暴露入口端口与数据卷。
- 多国/双池：`build_pool.py`（及刷新脚本）支持 `--preset JP,KR` / `--countries JP,KR`，每国独立成组、每国钉死组 fail-closed，不跨国借节点；单国 `--country` 保持兼容。网关收割器每实例一个国家，多国跑多实例。
- 质量档位 `--quality clean|balanced|fast`（默认 `balanced`）：已有证据内排序取舍；薄池降级明示，backup 补位规则不变，IP 属性无证据仍记 `unknown`。
- 网关可靠性：`harvest.py --watchdog` 看门狗、`--recovery-seconds` 判死/恢复观察窗口、`--verify-exit-ip` 经 HTTPS 验证出口 IP；新配置校验通过才热重载，失败回滚上一份可用配置。
- 一键部署 `scripts/install.sh`（`--dry-run` 只打印计划不落盘、`--doctor` 环境自检、`--apply` 执行部署、下载校验 SHA256、失败回滚）与独立自检 `scripts/doctor.py`。
- 本地控制台 `scripts/console.py`：只绑 `127.0.0.1`、token 鉴权、只读优先，拒绝非回环绑定。
- 移动端：`MOBILE.md` + `scripts/build_mobile.py` + 模板 `templates/gateway-mobile.yaml`、`templates/mobile-fronts.yaml`；网关现代字段模板 `templates/gateway-modern.yaml`。
- 可选 IP 风险评分 `--risk-scoring`：默认关，开启须自备 key 且接口 HTTPS，无 key/非 HTTPS 拒绝；禁止明文 ip-api 类接口。
- 可选 URnetwork 兜底 `--ur-fallback-file`：默认关，实际走兜底时明示降级，钉死组永不走兜底，凭据只存本地 `0600` 文件。
- 订阅自动刷新 `scripts/refresh_subscription.sh`：重跑生成并原子替换，失败保留旧文件。
- 文档：新增 `SECURITY.md`（敏感动作/数据流向/防护清单）、`MOBILE.md`、本文件；README/SKILL 扩充五形态、多国、档位与新脚本说明。
- 测试：新增 `tests/` 离线测试集与 `tests/run_all.py` 汇总运行（恶意 OpenVPN 清洗、HTTPS 降级拒绝、风险评分拒绝、多国结构、控制台 token/host 拒绝、install `--dry-run` 不落盘、移动端/doctor 自检、文档话术与明文链接扫描）。

### 口径与声明

- 存活口径写死：只认官方名单在册 + 用户实测出口 IP；本机 TCP 检查可能假阳性，不作证据。
- Worker、网关、Docker、移动端接法未做端到端实测，文档中明确标注并给出自验步骤。
- 生成文件权限 `0600`、原子写入；刷新失败保留上一份可用配置。
- `examples/us-airport-merge.yaml` 为 2026-12-11 快照，已过期，仅作结构参考；双池示例文件为 `examples/jp-kr-airport-merge.yaml`（生成后补入，见 `examples/README.md`）。

## v1 — 2026-12-11

首个干净重写安全修复版，共 14 个文件、四种形态。

### 内容

- 四形态：机场合并、境外小机网关、海外直连订阅、Cloudflare Worker 前置，共用同一套池逻辑与分组语义（`前置 / 家宽优选 / 家宽备胎 / 家宽出口 / 总出口`）。
- 脚本：`scripts/build_pool.py`（生成池与配置）、`scripts/harvest.py`（网关收割器）、`scripts/deploy_worker.py`（Worker 部署），均带离线 `--self-test`。
- 模板：四形态 Mihomo 配置模板（占位符 + 文档段假 IP，不可直接用）。
- 示例：`examples/us-airport-merge.yaml`，2026-12-11 公开清单快照的美国机场合并案例（订阅为占位符）。

### 安全修复（相对朴素实现）

- 清单 HTTPS-only：证书校验、拒绝降级、无明文兜底。
- OpenVPN 配置白名单清洗，剔除 `script-security/up/down/plugin/management/route/redirect-gateway/client-connect/learn-address/iproute` 等危险指令；测活强制 `--script-security 0` + `--route-nopull` 并降权。
- 禁用明文 ip-api 类质量接口；IP 住宅/干净属性无证据记 `unknown`，不编造；public-vpn 只作备胎，主池不足才补位并标注。
- 钉死入口 fail-closed，判死才切换并留日志。
- 秘密只留本地生成文件与环境变量，模板只用占位符；生成 YAML 不入库。
- DNS fake-ip + DoH 经家宽出口防泄漏；Mihomo 版本下限 `>= 1.19.34`。
- Worker 与网关形态未端到端实测，文档明确标注。
