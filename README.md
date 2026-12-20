# vpngate-home-fixed

[中文](README.md) | [English](README.en.md) | [日本語](README.ja.md)

把 VPN Gate 公开志愿者节点整理成志愿者节点出口池配置：分组、备胎、失效切换；网关形态可定时实测。志愿者可能随时停止托管，节点没有固定到期日，可能几小时也可能更久。国家任选，单国默认 `US`，也可多国/双池（见下）。

本仓库是按功能描述**干净重写**的独立实现（文档、模板与脚本均为原创表述），与 VPN Gate 官方及任何既有同类项目**无隶属关系**。除 `examples/` 下标注日期的公开清单快照案例（订阅为占位符）外，仓库不含节点数据；不含用户订阅、令牌或私密凭据，模板只用占位符与文档段假 IP（`203.0.113.x`）。案例中的证书/客户端密钥是 VPN Gate 公开清单发布的公共客户端凭据，不是用户私密凭据。案例快照会过期，正式使用请重新生成（见 [examples/README.md](examples/README.md)）。

v2 在 v1 四形态基础上吸收了同类方案 v0.8 公开功能描述中的能力（第五形态 Docker 网关、多国双池、质量档位、网关看门狗、一键部署与自检、本地控制台、移动端配置、可选风险评分与可选兜底出口、订阅自动刷新），但安全口径不变且更严，差异见下文「与原版的差异」与 [SECURITY.md](SECURITY.md)。

## 功能要点

- HTTPS 拉取志愿者节点清单（证书校验、拒绝降级、无明文兜底）。
- OpenVPN 配置白名单重构：只保留连接必需字段，危险指令一律剔除；测活隔离参数 + 降权。
- 节点分级：IP 住宅/干净属性无可靠证据时全部记 `unknown`，不编造；public-vpn 默认作备胎，主池不足 `--min-main` 时才补位，补位不改变其属性标注。
- 生成 Mihomo（`>= 1.19.34`）配置：组名 `前置 / 家宽优选 / 家宽备胎 / 家宽出口 / 总出口`，DNS fake-ip + DoH 经家宽出口防泄漏，规则 `MATCH,总出口`。组名沿用 v1 命名，不代表已证实的住宅属性。
- 单国、多国、双池：`--country JP` 单国；`--preset JP,KR` 或 `--countries JP,KR` 多国，每国独立成组、钉死组 fail-closed，不跨国混池兜底。
- 质量档位 `--quality clean|balanced|fast`（默认 `balanced`）：在已有证据内排序取舍；池子太薄时按档位规则降级并在输出中明示，backup 补位规则不变。档位只影响排序与取舍，不产生新的 IP 属性结论。
- 生成文件权限 `0600`、原子写入；刷新失败保留上一份可用配置，不用空池覆盖。

## 五形态对照表

| 形态 | 你需要已有 | 链路 | 刷新方式 | 适合谁 |
|---|---|---|---|---|
| 1 机场合并 | 机场订阅 | 本机 → 机场（前置）→ 志愿者节点（最终出口） | 本机重跑 `build_pool.py --mode airport`，或 `refresh_subscription.sh` | 大陆已有机场、想换志愿者节点出口 |
| 2 境外小机网关 | 境外小机（VPS） | 客户端 → SS 入口（自动 + 每国钉死）→ 志愿者节点 | 收割器定时轮次 + 看门狗 | 多设备共用、入口地址不变（出口仍会换） |
| 3 海外直连订阅 | 海外直连环境 + 托管位置 | 客户端 → 志愿者节点（无前置） | 定时刷新托管链接 | 人在海外、图简单 |
| 4 Worker 前置 | Cloudflare 账号 + 自有域名 | 本机 → VLESS+WS Worker（前置）→ 志愿者节点 | 本机重跑 `--mode worker --tcp-only` | 无机场、有域名 |
| 5 Docker 网关 | 一台能跑 Docker 的境外机器 | 客户端 → 容器内 SS 入口 → 志愿者节点 | 容器内收割器定时轮次 | 不想在宿主机装一堆东西、想隔离运行 |

注意：

- 形态 4 应绑**自有域名**，`workers.dev` 在部分网络下可能被 DNS 污染或不可达；VLESS+WS 只承载 TCP，故只选 TCP 节点（`--tcp-only`）。
- 钉死组/入口 **fail-closed**：只在钉死节点判死时切换，不因更快而漂移。多国配置（形态 1/3/4）每国一个钉死组，某国无可用节点就明示该国不可用，不拿别国节点冒充；网关收割器每实例服务一个国家，多国网关跑多个实例（不同目录/端口）。
- 移动端（手机/平板客户端）用法见 [MOBILE.md](MOBILE.md)，它不是第六种出口形态，而是把上面形态的入口接到移动客户端。

## 快速开始

前置条件：Python 3、Mihomo `>= 1.19.34`。机场模式还需要一个可用的机场订阅。

```bash
# 单国（默认 US，换国家改 --country）
python3 scripts/build_pool.py --country US --mode airport --out ./client.yaml

# 双池示例：日本 + 韩国，每国独立分组
python3 scripts/build_pool.py --preset JP,KR --mode airport --out ./client.yaml

# 质量档位（可选）：clean 更挑、fast 更重速度、balanced 居中
python3 scripts/build_pool.py --preset JP,KR --quality balanced \
  --mode airport --out ./client.yaml
```

然后在本机把 `client.yaml` 里的 `__YOUR_AIRPORT_SUBSCRIPTION_URL__` 替换为你自己的机场订阅链接（保密，不要入库/外传），在 Mihomo 客户端导入；“总出口”选“家宽出口”，“前置”选常用机场节点/自动组。验证出口 IP 为目标国家、DNS 不泄漏。节点大面积失效时重跑生成命令刷新池，不要手改生成文件。

`client.yaml` 含你的订阅链接，**保密且不入库**（`.gitignore` 已覆盖，生成文件权限 `0600`）。

网关/一键部署（形态 2/5，先演练再执行）：

```bash
bash scripts/install.sh --dry-run    # 只打印计划，不创建/修改文件
bash scripts/install.sh --doctor     # 环境自检（等价于 doctor.py 的检查）
bash scripts/install.sh --apply      # 真正部署（需 root）：校验和验证、失败回滚；--no-cron/--no-systemd 可跳过定时器与服务
python3 scripts/doctor.py --self-test
```

本地控制台（可选，只绑本机回环、需 token、只读优先；配置本地 Clash/Mihomo API 后可单节点/批量测速，并发上限 4、组外节点跳过、无 Clash 时测速禁用，secret 不进页面与日志）：

```bash
python3 scripts/console.py --help    # 查看 token 设置方式后再启动
# 浏览器打开 http://127.0.0.1:<端口>/ 并带上本地 token
```

其它形态命令、参数表、systemd/cron 示例（仅示例，不自动安装）与故障速查见 [SKILL.md](SKILL.md)；敏感动作与数据流向逐项说明见 [SECURITY.md](SECURITY.md)；配置结构示例见 `templates/`。

## 安全要点（摘要）

完整版见 [SECURITY.md](SECURITY.md)。以下纪律写死、不可降级：

- **清单 HTTPS-only**：证书校验、拒绝重定向降级、无明文兜底；拉取失败报错，不回退。
- **OpenVPN 白名单重构**：远端配置视为不可信输入，只保留连接必需字段；`script-security/up/down/plugin/management/route/redirect-gateway/client-connect/learn-address/iproute` 等危险指令剔除；测活强制 `--script-security 0` + `--route-nopull` 并降权运行。
- **不做明文 IP 查询**：禁止明文 ip-api 类接口。可选风险评分 `--risk-scoring` 默认关，开启须自备 key 且接口必须 HTTPS；无 key 或非 HTTPS 直接拒绝运行该功能。评分结果只作排序参考，不把 `unknown` 改写成已证实属性。
- **可选兜底默认关**：URnetwork 兜底 `--ur-fallback-file` 默认关；开启时在配置与日志中明示当前走的是兜底（降级状态），钉死组永不走兜底；其凭据只存本地 `0600` 文件，不入库。
- **秘密只留本地**：订阅、UUID、密码、token 只进本地生成文件（`0600`）与环境变量；模板与文档只有占位符和文档段假 IP。
- **控制台只绑 `127.0.0.1`** 并要求 token，只读优先；拒绝绑定非回环地址。批量测速只调用回环 Clash/Mihomo API（`--clash-api` 非回环拒绝），并发上限 4，结果只是当时延迟快照，不改配置。
- **存活口径**：节点是否存活只认两个信号——仍在官方公开名单上、且用户实测出口 IP 符合预期。本机 TCP 连通检查可能出现假阳性（例如中间网络拦截了连接），不能当作节点存活或出口正确的证据。
- **重要账号永不用**：银行、支付、重要账号登录不要走志愿者节点出口，出口运营者不可信、IP 随时变化。

## 与原版的差异

v2 吸收了同类方案 v0.8 公开描述的功能面（五形态含 Docker、多国双池、质量档位、看门狗与恢复、出口 IP 验证、一键部署与 doctor、本地控制台、移动端、可选风险评分、可选 URnetwork 兜底、订阅自动刷新），但实现与口径独立，关键差异：

| 方面 | 本版口径 |
|---|---|
| 清单获取 | 只 HTTPS + 证书校验，拒绝降级，无明文兜底 |
| OpenVPN 配置 | 白名单重构，危险指令剔除后才进测活/生成；测活隔离 + 降权 |
| IP 质量/风险 | 默认不查；可选评分默认关、HTTPS-only、须自备 key；无证据记 `unknown`，不宣称住宅/干净属性 |
| 兜底出口 | 默认关；开启必明示降级；钉死组永不走兜底 |
| 控制台 | 只绑 `127.0.0.1` + token，只读优先；批量测速只走回环 Clash API、并发 ≤4、secret 不渲染不入日志 |
| 部署脚本 | `--dry-run` 先行、校验和验证、失败回滚；systemd/cron 只给示例不自动装 |
| 描述口径 | 只写可验证的事实；未实测形态明确标注；不承诺可用性、速度或出口属性 |
| 代码与文本 | 全部原创干净重写，未复制任何既有项目的文档、模板或代码 |

## 未实测声明与限制

- **未做端到端实测的形态**：Worker 前置、境外小机网关、Docker 网关、移动端接法、控制台批量测速对真实 Mihomo/Clash API 在本包交付时未用真实账号/机器完整跑通验证（离线自检、mock 与结构测试见 `tests/`，15 个测试文件）。首次部署须由使用者自行验证域名解析、入口连通与出口 IP；验证不过先看 [SKILL.md](SKILL.md) 故障速查与 `scripts/doctor.py` 输出。
- 志愿者节点由第三方自愿提供，可能突然不可达（志愿者停止托管），没有固定到期日；池子可能很薄，某些国家可能一时无节点。不保证可用性、速度或出口属性。
- 节点质量无可靠证据时为 `unknown`，**不保证住宅属性**；public-vpn 节点只作备胎（补位时亦然）。
- 出口运营者不可信：**重要账号、密码、支付永远不要**走志愿者节点出口。
- 本项目为非官方独立实现，与 VPN Gate 及任何既有同类项目无隶属关系；除 `examples/` 快照案例外仓库不含节点数据，节点来自你运行时拉取的公开清单。使用时请遵守所在地法律与各服务条款，风险自负。

## 测试

离线测试集在 `tests/`（标准库、无需 pytest、不联网，环境缺失项用 mock 不 skip）：

```bash
python3 tests/run_all.py
```

覆盖：安全清洗、HTTPS/风险拒绝、多国结构、控制台与批量测速（mock Clash）、网关可靠性、harvest 状态快照、移动端、解析边界、密码 YAML 安全、池增厚/质量档位、风险评分、Worker mock、文档扫描与残留回归。

## 目录

```text
SKILL.md        完整操作手册（选形态、五形态步骤、参数表、故障速查）
README.md       本文件（另有 README.en.md / README.ja.md）
SECURITY.md     敏感动作、数据流向与防护清单
MOBILE.md       移动端用法与限制
CHANGELOG.md    版本记录
scripts/        build_pool.py / harvest.py / deploy_worker.py /
                install.sh / doctor.py / console.py /
                build_mobile.py / refresh_subscription.sh
templates/      五形态与移动端配置模板（占位符 + 假节点，不可直接用）
examples/       标注日期的快照案例（会过期，正式使用请重新生成）
tests/          离线测试（python3 tests/run_all.py）
LICENSE         MIT + 干净重写/无隶属说明
```
