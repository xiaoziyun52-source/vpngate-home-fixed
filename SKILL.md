---
name: vpngate-home-fixed
description: 把 VPN Gate 公开志愿者节点整理成海外志愿者节点出口池配置，并按用户已有资产选择机场合并、境外小机网关、海外直连订阅或 Cloudflare Worker 前置四种形态。适用于用户提到 VPN Gate、志愿者节点、住宅/家宽出口、机场前置加最终出口、境外小机 Shadowsocks 网关、节点池保鲜/收割、海外直连订阅刷新、Worker VLESS+WS 前置，或要求修复此类方案的安全与可用性问题时。
---

# vpngate-home-fixed

把 VPN Gate 公开志愿者节点做成一个可维护的出口池：节点会下线、会变慢、质量参差，所以核心是**分组、备胎与失效切换**；志愿者可能随时停止托管，昨天能用的服务器可能突然不可达，没有固定到期日，可能几小时也可能更久，只能换节点/重新生成，同时把安全纪律写死、不降级。

国家任选，默认 `US`（与脚本默认值一致）；用户指定其它国家时全程统一替换国家代码，不要混池。

> 本包为按功能描述干净重写的独立实现，与 VPN Gate 官方及任何既有同类项目无隶属关系；除 `examples/us-airport-merge.yaml` 这个 2026-12-11 生成的公开清单快照案例外，不含节点数据；不含用户订阅或私密凭据。案例节点同样会过期/下线，正式使用请重新生成。

## 安全纪律（不可降级，任何形态都适用）

以下每条都是硬约束。实现、改脚本、给用户出配置时都不得为了“能跑通”而绕过；做不到就停下来说明，不要悄悄降级。

1. **清单只走 HTTPS**：节点清单只从 HTTPS 地址获取，开启证书校验，拒绝 HTTP 降级与重定向降级；**没有 HTTP 兜底**。拉取失败就报错重试，不回退明文。
2. **OpenVPN 配置白名单清洗**：远端下发的 OpenVPN 配置一律视为不可信输入。只保留白名单字段（服务器、端口、协议、加密与证书材料等连接必需项）；危险指令必须剔除，至少包括：`script-security`、`up`、`down`、`plugin`、`management`、`route`、`redirect-gateway`、`client-connect`、`learn-address`、`iproute`。清洗后才允许进入测活或生成配置。
3. **测活强制隔离**：测活调用 OpenVPN 时强制 `--script-security 0` + `--route-nopull`，且以非 root / 降权用户运行；测活不得改本机路由、不得执行任何远端下发脚本或钩子。
4. **不用明文质量接口**：禁止用明文 HTTP 的 ip-api 类接口判断节点质量；质量判定只用 HTTPS 来源。拿不到可靠证据时质量记为 `unknown`，**不编造住宅/家宽属性**——“志愿者节点”不等于已证实的住宅 IP，对外描述必须与证据一致。
5. **public-vpn 只作备胎**：公共 VPN 类节点默认只进“家宽备胎”组；仅当主池不足 `--min-main` 时生成器才补位进优选以免无节点可用，补位节点仍是 public-vpn，不得宣传为家宽/住宅。
6. **钉死入口 fail-closed**：网关的钉死入口只在当前钉死节点被判死（连续测活失败达到阈值）时才切换；未判死不因“有更快的”而漂移，判死前宁可报错也不静默换出口。切换要留日志。
7. **重要账号永不用**：银行、支付、重要账号的登录与密码操作**永远不要**走志愿者节点出口——出口运营者不可信、IP 随时变化。交付时必须向用户明说这一条。
8. **DNS 防泄漏**：DNS 用 fake-ip，DoH 经“家宽出口”组发出（`https://…/dns-query#家宽出口`），不让 DNS 查询绕过出口直连泄漏真实位置与查询内容。
9. **Mihomo 版本下限**：要求 Mihomo `>= 1.19.34`；低于此版本先升级再交付，不要用旧版凑合。
10. **秘密保密、不入库**：UUID、订阅链接、密码、令牌只存在于用户本机/服务器的生成文件与环境变量中；生成 YAML 不进 git 仓库（见 `.gitignore`），不贴到公开渠道，不写进文档与模板。模板里只放占位符与文档段假 IP。

## 第 0 步：盘点资产，选形态

先问清/确认用户已有资产，再选形态，不要默认推最复杂的：

| 用户已有资产 | 选形态 | 最终出口 | 前置链路 | 维护方式 |
|---|---|---|---|---|
| 有机场订阅（大陆常用） | 1 机场合并 | 志愿者节点 | 机场节点拨号到志愿者节点 | 本机重跑 `build_pool.py` 刷新池 |
| 有境外小机（VPS） | 2 境外小机网关 | 志愿者节点 | 客户端 SS 连小机，小机直连志愿者节点 | 收割器每 30 分钟保鲜 |
| 人在海外 / 有海外直连环境 | 3 海外直连订阅 | 志愿者节点 | 无前置，直连志愿者节点 | cron 每 3 小时刷新托管链接 |
| 有 Cloudflare 账号 + 自有域名、无机场 | 4 Worker 前置 | 志愿者节点 | VLESS+WS 经 Worker 拨号到志愿者节点 | 本机重跑刷新池；Worker 一次部署 |

判断要点：

- 在大陆且只有机场 → 形态 1，最短路径。
- 有境外小机且想多设备共用、要稳定入口 → 形态 2。
- 已在海外、直连 OpenVPN 不受阻 → 形态 3 最简单。
- 无机场但有 CF 账号与自有域名 → 形态 4；注意 `workers.dev` 在部分网络下可能被 DNS 污染或不可达，不能当可靠方案，**应绑自有域名**。
- 四种形态共用同一套分组语义：`前置 / 家宽优选 / 家宽备胎 / 家宽出口 / 总出口`，规则 `MATCH,总出口`。

确认国家（默认 US）、形态、以及秘密的存放位置后，再进入对应步骤。

## 通用流程（四形态共享）

1. **拉清单**：HTTPS + 证书校验拉取志愿者节点清单，拒绝降级（纪律 1）。
2. **清洗**：按白名单清洗每个节点的 OpenVPN 配置，剔除危险指令（纪律 2）。
3. **检查**：`build_pool.py` 只做 TCP 连接可达检查（UDP 未测），不等于 OpenVPN 握手成功；网关 `harvest.py` 才用隔离参数 + 降权跑 OpenVPN 实测（需本机有 openvpn）。
4. **分级**：本实现未做 IP 质量核实，全部记 `unknown`；非 public-vpn 进“家宽优选”，public-vpn 进“家宽备胎”（主池不足时补位，见纪律 5）。
5. **生成**：按形态模板生成 Mihomo YAML（组名、fake-ip + DoH 经家宽出口、`MATCH,总出口`），生成文件只存本地、不入库（纪律 8、10）。
6. **验证**：Mihomo `>= 1.19.34` 加载无报错；实际请求确认出口 IP 与所选国家一致、DNS 不泄漏；把“重要账号不用”明确告知用户（纪律 7、9）。

## 形态 1：机场合并（机场前置 + 家宽最终出口）

适合：大陆用户已有机场订阅。链路：本机 → 机场节点（前置）→ 志愿者节点（最终出口）→ 目标站。志愿者节点通过 `dialer-proxy: 前置` 拨号，所以目标站看到的是志愿者节点出口（是否住宅未核实），机场只负责前置拨号。

```bash
# 国家默认 US；换国家改 --country。生成文件里把机场订阅占位符
# __YOUR_AIRPORT_SUBSCRIPTION_URL__ 替换为你自己的订阅链接（只在本机改，保密）
python3 scripts/build_pool.py --country US --mode airport --out ./client.yaml
```

步骤：

1. 确认机场订阅可用、Mihomo `>= 1.19.34`。
2. 运行上面命令：拉清单 → 清洗 → 测活 → 分级 → 按 `templates/airport-merge.yaml` 结构生成 `client.yaml`（含订阅链接，保密、不入库）。
3. 在 Mihomo 客户端导入 `client.yaml`；“总出口”选“家宽出口”，“前置”选常用机场节点/自动组。
4. 验证出口 IP 国家与 DNS；节点大面积失效时重跑命令刷新池，不要手改生成文件里的节点。
5. 提醒：切到“前置”直出即失去家宽出口；重要账号永不用（纪律 7）。

## 形态 2：境外小机网关（SS 入口 + 收割器保鲜）

适合：有境外小机，想给多设备一个入口地址不变的入口（出口节点仍会切换）。链路：客户端 → Shadowsocks 入口（小机）→ 志愿者节点 → 目标站。小机上跑 Mihomo 网关配置（结构见 `templates/gateway-config.yaml`），含两个 SS 入口：

- **自动入口**（如 8388）：指向“家宽出口”，由优选/备胎自动切换，日常用这个。
- **钉死入口**（如 8389）：钉在单个志愿者节点上，出口尽量不漂移但节点判死仍会换；**fail-closed，只在判死时切换**（纪律 6），适合需要固定出口的场景。

收割器（harvester）在小机上每 30 分钟跑一轮：HTTPS 拉清单 → 清洗 → 降权测活 → 更新池与网关配置 → 仅当钉死节点判死时才换钉死目标，并记录日志。

```bash
# 在小机上（路径按实际部署调整；密码只放环境/本地文件，不入库）
python3 scripts/harvest.py --country US \
  --dir /opt/vpngate-home \
  --public-host <小机公网IP或域名> \
  --ss-port 8388 --pin-port 8389 \
  --mihomo /usr/local/bin/mihomo --service mihomo
```

systemd 示例（**仅作示例，不自动安装**；由用户确认路径、用户与权限后手动部署）：

```ini
# /etc/systemd/system/vpngate-harvest.service（示例）
[Unit]
Description=vpngate-home harvester (example)
After=network-online.target

[Service]
Type=oneshot
User=mihomo
ExecStart=/usr/bin/python3 /opt/vpngate-home/scripts/harvest.py --country US --dir /opt/vpngate-home --public-host <小机公网IP或域名> --ss-port 8388 --pin-port 8389 --mihomo /usr/local/bin/mihomo --service mihomo
```

```ini
# /etc/systemd/system/vpngate-harvest.timer（示例，每 30 分钟）
[Unit]
Description=Run vpngate-home harvester every 30 minutes (example)

[Timer]
OnBootSec=5min
OnUnitActiveSec=30min
Unit=vpngate-harvest.service

[Install]
WantedBy=timers.target
```

免费/廉价小机验机清单要点（部署前逐项确认）：

- 出口地区与目标国家匹配度、到志愿者节点的连通性（UDP/TCP 是否被机房防火墙挡）。
- 是否允许长期跑 Mihomo 与定时任务；CPU/内存足够测活（测活降权运行，纪律 3）。
- SS 入口端口可达；免费机常有流量/带宽上限与回收风险。
- 系统时间准确（证书校验依赖它，纪律 1）；能装 Mihomo `>= 1.19.34`。
- 密码与 state 文件权限收紧（`chmod 600`），不进仓库（纪律 10）。

## 形态 3：海外直连订阅（cron 3 小时刷新托管链接）

适合：人在海外或已有可直连 OpenVPN 的环境。无前置，客户端直连志愿者节点；生成的订阅 YAML 放到用户自己的托管位置，客户端订阅该链接，可用 cron 每 3 小时刷新一次（示例间隔，非保证）。

```bash
python3 scripts/build_pool.py --country US --mode direct --out ./client.yaml
```

cron 示例（**仅作示例，不自动安装**；托管路径与上传方式由用户自定，链接保密）：

```cron
# 每 3 小时刷新一次直连订阅（示例）
17 */3 * * * cd /opt/vpngate-home && /usr/bin/python3 scripts/build_pool.py --country US --mode direct --out /srv/sub/client.yaml >> /var/log/vpngate-home-refresh.log 2>&1
```

要点：托管链接等同于订阅秘密，不要公开分享（纪律 10）；刷新失败保留上一份可用配置，不要用空池覆盖；客户端侧结构见 `templates/direct-subscription.yaml`（“前置”组为 `DIRECT`，语义与其余形态一致）。

## 形态 4：Cloudflare Worker 前置（VLESS+WS，绑自有域名）

适合：无机场、有 Cloudflare 账号与自有域名。链路：本机 → VLESS+WS（Worker，前置 `FRONT`）→ 志愿者节点（最终出口）。Worker 只做前置拨号，不进测速组（`FRONT` 不进“家宽优选/备胎”）。

硬约束：

- **应绑自有域名**；`workers.dev` 在部分网络下可能被 DNS 污染或不可达，不要把 `workers.dev` 地址当可靠方案交付。
- VLESS+WS 只承载 TCP，志愿者节点只选 TCP 节点，生成时加 `--tcp-only`。
- UUID 与令牌保密（纪律 10）；令牌只经环境变量传入，不写进命令历史/文件/仓库。

```bash
# 1) 先 dry-run 校验计划（不需要令牌、不上传）
python3 scripts/deploy_worker.py --dry-run --domain front.example.com

# 2) 部署 Worker：令牌只走环境变量 CF_API_TOKEN（永不作命令行参数），
#    账号 ID 走环境变量 CF_ACCOUNT_ID 或 --account-id；域名为自有域名。
#    UUID 可由脚本生成，也可用 --uuid 指定（注意命令行可见性，优先让脚本生成后妥善保存）。
CF_API_TOKEN='REPLACE_WITH_YOUR_TOKEN' \
CF_ACCOUNT_ID='REPLACE_WITH_YOUR_ACCOUNT_ID' \
python3 scripts/deploy_worker.py --domain front.example.com --name vpngate-front

# 3) 生成合并配置（worker 模式强制 TCP 节点；--tcp-only 可显式写明）。
#    生成文件里把 __FRONT_DOMAIN__ / __FRONT_UUID__ 占位符替换为
#    第 2 步的自有域名与 UUID（只在本机改，保密）。
python3 scripts/build_pool.py --country US --mode worker --tcp-only --out ./client.yaml
```

结构见 `templates/worker-merge.yaml`。注意：Worker 与网关形态本次未做端到端实测（无真实 Cloudflare 账号/小机验证），首次部署须由使用者验证域名解析、WS 连通与出口；不通时先看 deploy_worker.py 的脱敏报错。

## 交付纪律

- 先盘点资产选形态（第 0 步），再动手；国家默认 US，用户改国家则全程统一。
- 安全纪律 1–10 逐条落实；任何一条做不到，停下来向用户说明缺什么，不降级交付。
- 交付物说清：形态、国家、生成文件位置、如何刷新、出口验证结果、已知限制（池薄/节点下线/质量 `unknown` 的节点不宣称住宅属性）。
- 明确提醒：重要账号密码支付永不用；订阅/UUID/密码保密、生成 YAML 不入库。
- systemd unit 与 cron 只给示例文本，**不自动安装、不自动启用**；由用户确认后手动部署。
- 模板与文档只用占位符和文档段假 IP（`203.0.113.x`）；真实订阅、令牌、证书正文永不写进仓库文件。

## 故障速查

| 现象 | 先查什么 | 处理 |
|---|---|---|
| 清单拉取失败 | HTTPS 连通、证书校验、系统时间 | 报错重试；禁止改 HTTP 兜底（纪律 1） |
| 测活全灭 | 前置/小机到节点的 UDP/TCP 是否被挡；国家池是否太薄 | 换国家或加 `--tcp-only`（形态 4）；不要放宽测活隔离参数 |
| 导入 Mihomo 报错 | 版本是否 `>= 1.19.34`；YAML 是否被手改坏 | 升级 Mihomo；重跑生成命令而非手改 |
| 出口 IP 不是目标国家 | “总出口”是否选了“家宽出口”；志愿者节点 `dialer-proxy` 是否指向前置 | 切回“家宽出口”；重跑刷新池 |
| DNS 泄漏 | fake-ip 是否开、DoH 是否带 `#家宽出口` | 按模板恢复 DNS 段（纪律 8） |
| 钉死入口突然换 IP | 钉死节点是否被判死、收割器日志 | 属 fail-closed 正常切换（纪律 6）；未判死却漂移是 bug，查收割器 |
| Worker 连不上 | 是否用了 `workers.dev`；自有域名 DNS/证书；UUID/path 是否一致 | 绑自有域名；核对环境变量与生成参数 |
| 订阅刷新后变空 | 本轮测活是否全灭；cron 日志 | 保留上一份可用配置；查清单与测活，不要用空池覆盖 |
| 节点质量存疑 | 证据来源是否为 HTTPS；是否标了 `unknown` | 无证据不宣称住宅属性（纪律 4）；public-vpn 只作备胎 |

## 脚本速查

### `scripts/build_pool.py`（形态 1/3/4 生成池与配置）

生成配置只含占位符：机场模式替换 `__YOUR_AIRPORT_SUBSCRIPTION_URL__`，Worker 模式替换 `__FRONT_DOMAIN__` / `__FRONT_UUID__`；替换只在本机生成文件里做，保密、不入库。

| 参数 | 说明 |
|---|---|
| `--country US` | 目标国家代码，默认 `US`，任选（两位字母） |
| `--mode airport\|direct\|worker` | 形态：机场合并 / 海外直连 / Worker 前置（默认 airport） |
| `--tcp-only` | 只选 TCP 节点（worker 模式强制开启） |
| `--top-n 12` | 主池节点数上限（默认 12） |
| `--min-main 3` | 主池最小节点数（默认 3） |
| `--check-timeout 3.0` | TCP 可达性检查超时秒数（默认 3.0） |
| `--out <path>` | 生成 YAML 路径（默认 `vpngate-home.yaml`；保密、不入库） |
| `--self-test` | 离线自检后退出 |

### `scripts/harvest.py`（形态 2 网关收割器，每 30 分钟一轮）

| 参数 | 说明 |
|---|---|
| `--country US` | 目标国家代码，默认 `US` |
| `--dir <path>` | 网关工作目录（config/state/密码/client 文件都在此，不入库） |
| `--public-host <host>` | 小机公网 IP 或域名（写进 client 配置） |
| `--ss-port 443` | SS 自动入口端口（指向家宽出口） |
| `--pin-port 2053` | SS 钉死入口端口（fail-closed，判死才切换） |
| `--mihomo <path>` / `--service <name>` | Mihomo 二进制（配置校验）/ systemd 服务名（重启） |
| `--top-n/--min-main/--concurrency/--test-timeout` | 池大小与测活并发/超时 |
| `--ss-password/--pin-password` | 入口密码（省略则随机生成存 0600 文件） |
| `--no-restart` | 只生成校验不重启服务 |
| `--skip-openvpn-test` | 无 openvpn 时仅 TCP 检查，明确标注未实测 |
| `--self-test` | 离线自检后退出 |

### `scripts/deploy_worker.py`（形态 4 部署 Worker）

令牌与账号 ID 走环境变量方式；其余为命令行参数。

| 环境变量 / 参数 | 说明 |
|---|---|
| `CF_API_TOKEN`（环境变量） | Cloudflare API 令牌（秘密，只走环境变量，永不作命令行参数） |
| `CF_ACCOUNT_ID`（环境变量）或 `--account-id` | Cloudflare 账号 ID |
| `--domain <domain>` | 绑定的自有域名（大陆使用必须绑；不要用 `workers.dev`） |
| `--name <name>` | Worker 名称（默认 `vpngate-front`） |
| `--uuid <uuid>` | VLESS UUID（秘密；省略则脚本生成，注意保存） |
| `--dry-run` | 只校验并打印计划与 FRONT 片段，不需令牌、不上传 |
| `--self-test` | 离线自检后退出 |

## 限制

- 志愿者节点由第三方自愿提供，随时下线、变慢或被回收；池子可能很薄，某些国家可能一时无可用节点。
- 节点质量无可靠证据时为 `unknown`，不保证住宅属性；public-vpn 只作备胎。
- 出口运营者不可信：重要账号、密码、支付永不用（纪律 7）。
- 本包非官方项目，与 VPN Gate 及任何既有同类项目无隶属关系；除 examples/ 的 2026-12-11 快照案例外不含节点数据；节点来自用户运行时拉取的公开清单。
