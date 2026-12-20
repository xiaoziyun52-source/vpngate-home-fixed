---
name: vpngate-home-fixed
description: 把 VPN Gate 公开志愿者节点整理成志愿者节点出口池配置，并按用户已有资产选择机场合并、境外小机网关、海外直连订阅、Cloudflare Worker 前置或 Docker 网关五种形态；支持单国、多国/双池、质量档位、网关看门狗与恢复、一键部署与自检、本地控制台、移动端接法、可选 IP 风险评分与可选 URnetwork 兜底。适用于用户提到 VPN Gate、志愿者节点、住宅/家宽出口、机场前置加最终出口、境外小机 Shadowsocks 网关、节点池保鲜/收割、海外直连订阅刷新、Worker VLESS+WS 前置、Docker 网关、双池/多国出口、移动端接入口，或要求修复此类方案的安全与可用性问题时。
---

# vpngate-home-fixed

把 VPN Gate 公开志愿者节点做成一个可维护的出口池：节点会下线、会变慢、质量参差，所以核心是**分组、备胎与失效切换**；志愿者可能随时停止托管，昨天能用的服务器可能突然不可达，没有固定到期日，可能几小时也可能更久，只能换节点/重新生成，同时把安全纪律写死、不降级。

国家任选：单国默认 `US`（`--country`）；多国/双池用 `--preset JP,KR` 或 `--countries JP,KR`，每国独立成组。用户指定国家后全程统一，不要把不同国家的节点混进同一个国家组里兜底。

> 本包为按功能描述干净重写的独立实现，与 VPN Gate 官方及任何既有同类项目无隶属关系；除 `examples/` 下标注日期的公开清单快照案例外，不含节点数据；不含用户订阅或私密凭据。案例节点同样会过期/下线，正式使用请重新生成。敏感动作与数据流向逐项说明见 `SECURITY.md`，移动端见 `MOBILE.md`。

## 安全纪律（不可降级，任何形态都适用）

以下每条都是硬约束。实现、改脚本、给用户出配置时都不得为了“能跑通”而绕过；做不到就停下来说明，不要悄悄降级。

1. **清单只走 HTTPS**：节点清单只从 HTTPS 地址获取，开启证书校验，拒绝明文降级与重定向降级；**没有明文兜底**。拉取失败就报错重试，不回退明文。
2. **OpenVPN 配置白名单重构**：远端下发的 OpenVPN 配置一律视为不可信输入。只保留白名单字段（服务器、端口、协议、加密与证书材料等连接必需项）并按白名单重构输出；危险指令必须剔除，至少包括：`script-security`、`up`、`down`、`plugin`、`management`、`route`、`redirect-gateway`、`client-connect`、`learn-address`、`iproute`。清洗后才允许进入测活或生成配置。
3. **测活强制隔离**：测活调用 OpenVPN 时强制 `--script-security 0` + `--route-nopull`，且以非 root / 降权用户运行；测活不得改本机路由、不得执行任何远端下发脚本或钩子。
4. **不用明文质量接口**：禁止用明文 HTTP 的 ip-api 类接口判断节点质量。可选风险评分（`--risk-scoring`）默认关，开启须自备 key 且接口必须 HTTPS，无 key 或非 HTTPS 直接拒绝；评分只作排序参考。拿不到可靠证据时质量记为 `unknown`，**不编造住宅/家宽属性**——“志愿者节点”不等于已证实的住宅 IP，对外描述必须与证据一致。
5. **public-vpn 只作备胎**：公共 VPN 类节点默认只进备胎组；仅当主池不足 `--min-main` 时生成器才补位进优选以免无节点可用，补位节点仍是 public-vpn，不得宣传为家宽/住宅。质量档位与薄池降级都不改变这条标注。
6. **钉死入口 fail-closed**：网关的钉死入口只在当前钉死节点被判死（连续测活失败达到阈值）时才切换；未判死不因“有更快的”而漂移，判死前宁可报错也不静默换出口。多国时每国钉死组独立判定，某国无可用节点就明示该国不可用，不拿别国节点冒充。切换要留日志。
7. **重要账号永不用**：银行、支付、重要账号的登录与密码操作**永远不要**走志愿者节点出口——出口运营者不可信、IP 随时变化。交付时必须向用户明说这一条。
8. **DNS 防泄漏**：DNS 用 fake-ip，DoH 经家宽出口组发出（`https://…/dns-query#家宽出口`），不让 DNS 查询绕过出口直连泄漏真实位置与查询内容。
9. **Mihomo 版本下限**：要求 Mihomo `>= 1.19.34`；低于此版本先升级再交付，不要用旧版凑合。
10. **秘密保密、不入库**：UUID、订阅链接、密码、令牌、风险评分 key、兜底凭据只存在于用户本机/服务器的生成文件（权限 `0600`）与环境变量中；生成 YAML 不进 git 仓库（见 `.gitignore`），不贴到公开渠道，不写进文档与模板。模板里只放占位符与文档段假 IP。
11. **存活口径只认两个信号**：节点存活只认（a）仍在官方公开名单上、（b）用户实测出口 IP 符合预期。本机 TCP 连通检查可能假阳性——中间网络拦截连接时，不存在的地址也可能“连通”、真实数据却被拒——**TCP 检查结果不能当作节点存活或出口正确的证据**，最多作排序参考并标注未实测。
12. **可选功能默认关、开启明示**：风险评分、URnetwork 兜底默认关。兜底开启且实际走兜底时，配置与日志必须明示这是降级状态；钉死组永不走兜底（见纪律 6）。
13. **控制台只绑回环**：本地控制台只绑 `127.0.0.1`、要求 token、只读优先；拒绝绑定非回环地址，不要为了方便改成局域网可达。

## 第 0 步：盘点资产，选形态

先问清/确认用户已有资产，再选形态，不要默认推最复杂的：

| 用户已有资产 | 选形态 | 最终出口 | 前置链路 | 维护方式 |
|---|---|---|---|---|
| 有机场订阅（大陆常用） | 1 机场合并 | 志愿者节点 | 机场节点拨号到志愿者节点 | 本机重跑 `build_pool.py` 或刷新脚本 |
| 有境外小机（VPS） | 2 境外小机网关 | 志愿者节点 | 客户端 SS 连小机，小机直连志愿者节点 | 收割器定时轮次 + 看门狗 |
| 人在海外 / 有海外直连环境 | 3 海外直连订阅 | 志愿者节点 | 无前置，直连志愿者节点 | 定时刷新托管链接 |
| 有 Cloudflare 账号 + 自有域名、无机场 | 4 Worker 前置 | 志愿者节点 | VLESS+WS 经 Worker 拨号到志愿者节点 | 本机重跑刷新池；Worker 一次部署 |
| 有能跑 Docker 的境外机器 | 5 Docker 网关 | 志愿者节点 | 客户端 SS 连容器入口，容器内直连志愿者节点 | 容器内收割器定时轮次 |

判断要点：

- 在大陆且只有机场 → 形态 1，最短路径。
- 有境外小机且想多设备共用、要入口地址不变 → 形态 2；不想污染宿主机环境 → 形态 5。
- 已在海外、直连 OpenVPN 不受阻 → 形态 3 最简单。
- 无机场但有 CF 账号与自有域名 → 形态 4；注意 `workers.dev` 在部分网络下可能被 DNS 污染或不可达，不能当可靠方案，**应绑自有域名**。
- 五种形态共用同一套分组语义：`前置 / 家宽优选 / 家宽备胎 / 家宽出口 / 总出口`，规则 `MATCH,总出口`；多国时每国一组优选/备胎/出口与钉死组，组名带国家代码。
- 手机/平板接入见 `MOBILE.md`（接形态 1/2/4/5 的入口或直连配置，不是独立出口形态）。

确认国家（单国默认 US，或多国清单）、形态、质量档位、以及秘密的存放位置后，再进入对应步骤。

## 通用流程（各形态共享）

1. **拉清单**：HTTPS + 证书校验拉取志愿者节点清单，拒绝降级（纪律 1）。
2. **清洗**：按白名单重构每个节点的 OpenVPN 配置，剔除危险指令（纪律 2）。
3. **检查**：`build_pool.py` 只做 TCP 连接可达检查（UDP 未测），不等于 OpenVPN 握手成功，更不等于出口正确（纪律 11）；网关 `harvest.py` 才用隔离参数 + 降权跑 OpenVPN 实测（需本机有 openvpn），可选 `--verify-exit-ip` 经 HTTPS 查询出口 IP 佐证。
4. **分级与档位**：未做 IP 质量核实时全部记 `unknown`；非 public-vpn 进优选组，public-vpn 进备胎组（主池不足时补位，纪律 5）。`--quality` 只在已有证据（名单字段、测活结果、可选风险评分）内排序取舍；池子太薄时降级并在输出/日志明示降级了什么，backup 补位规则不变。
5. **生成**：按形态模板生成 Mihomo YAML（组名、fake-ip + DoH 经家宽出口、`MATCH,总出口`），生成文件权限 `0600`、原子写入，只存本地、不入库（纪律 8、10）；刷新失败保留上一份可用配置。
6. **验证**：Mihomo `>= 1.19.34` 加载无报错；实际请求确认出口 IP 与所选国家一致、DNS 不泄漏；把“重要账号不用”明确告知用户（纪律 7、9、11）。

### 多国 / 双池

```bash
# 双池：日本 + 韩国（--preset 与 --countries 等价，逗号分隔国家代码）
python3 scripts/build_pool.py --preset JP,KR --mode airport --out ./client.yaml
python3 scripts/build_pool.py --countries JP,KR,US --mode airport --out ./client.yaml

# 单国仍然支持
python3 scripts/build_pool.py --country JP --mode airport --out ./client.yaml
```

- 每国独立拉取筛选、独立成组（优选/备胎/出口），组名带国家代码；总出口在各国出口组之间选择。
- 每国钉死组 fail-closed（纪律 6）：只在该国钉死节点判死时切换；该国一时无可用节点时，该国组明示不可用/生成报错，不跨国借节点。
- 某一国池子太薄时只降级该国（见质量档位），不影响其它国家组。
- 网关收割器 `harvest.py` 每实例服务一个国家（`--country`）；多国网关为每国跑一个实例（不同 `--dir` 与入口端口），或在客户端侧用 `build_pool.py --preset` 多国配置。质量档位与 UR 兜底在 `build_pool.py` / `refresh_subscription.sh` 侧，收割器侧支持可选风险评分。

### 质量档位与薄池降级

`--quality clean|balanced|fast`，默认 `balanced`：

| 档位 | 取舍倾向 | 薄池时 |
|---|---|---|
| `clean` | 优先证据较好的节点（名单字段、可选风险评分），宁缺毋滥 | 主池不足时先明示，再按 backup 补位规则补足 `--min-main` |
| `balanced` | 证据与速度/存活信号均衡排序 | 同上，降级幅度居中 |
| `fast` | 优先测速/延迟信号，证据权重低 | 更早放宽排序约束，但 backup 标注不变 |

共同规则：档位不产生新的 IP 属性结论（`unknown` 仍是 `unknown`）；降级必须在输出摘要/日志中明示（哪国、降了什么、补位几个）；backup 补位只补到 `--min-main`，不把备胎整池搬进优选。

### 可选 IP 风险评分（默认关）

```bash
# 开启须自备 key 与 HTTPS 接口，两者只走环境变量，不作命令行参数
VPNGATE_RISK_API_URL='https://risk.example.com/check' \
VPNGATE_RISK_API_KEY='REPLACE_WITH_YOUR_KEY' \
python3 scripts/build_pool.py --country US --mode airport \
  --risk-scoring --out ./client.yaml
```

- 默认关：不加 `--risk-scoring` 时不发任何质量/风险查询。
- 环境变量 `VPNGATE_RISK_API_URL`（接口地址）与 `VPNGATE_RISK_API_KEY`（key）缺一不可；无 key、或接口不是 HTTPS 时，脚本拒绝启用该功能并报错，不静默降级为明文查询。key 只经请求头发送，不进 URL、日志与报告。
- 查询会把待查节点 IP 发给第三方接口（数据流向见 `SECURITY.md`），开启前向用户说明。
- 评分只影响排序；不得据此宣称节点住宅/干净属性已证实。

### 可选 URnetwork 兜底（默认关）

```bash
# 凭据文件只放本地、权限 0600，内容为一行你自备的兜底代理 URL
# （https:// 或 socks5://，如经 URnetwork 托管的出口）；不加此参数即完全关闭
python3 scripts/build_pool.py --country US --mode airport \
  --ur-fallback-file ~/.config/vpngate-home/ur-fallback.txt \
  --out ./client.yaml
```

- 默认关：不提供 `--ur-fallback-file` 时配置里不出现兜底出口。
- 开启后，志愿者池不可用时流量可走兜底出口；实际走兜底属于**降级状态**，配置注释与日志必须明示，交付时向用户说明当前出口已不是志愿者节点。
- **钉死组永不走兜底**（纪律 6、12）：钉死节点判死时按 fail-closed 规则在同国池内切换或报错，不静默落到兜底。
- 兜底凭据文件权限宽于 `0600` 时脚本拒绝读取；URL 本身即凭据，只进本地生成配置（`0600`），不入库、不进日志/报告、不贴聊天。

## 形态 1：机场合并（机场前置 + 志愿者最终出口）

适合：大陆用户已有机场订阅。链路：本机 → 机场节点（前置）→ 志愿者节点（最终出口）→ 目标站。志愿者节点通过 `dialer-proxy: 前置` 拨号，所以目标站看到的是志愿者节点出口（是否住宅未核实），机场只负责前置拨号。

```bash
# 单国（默认 US）/ 双池二选一；生成文件里把机场订阅占位符
# __YOUR_AIRPORT_SUBSCRIPTION_URL__ 替换为你自己的订阅链接（只在本机改，保密）
python3 scripts/build_pool.py --country US --mode airport --out ./client.yaml
python3 scripts/build_pool.py --preset JP,KR --quality balanced \
  --mode airport --out ./client.yaml
```

步骤：

1. 确认机场订阅可用、Mihomo `>= 1.19.34`。
2. 运行上面命令：拉清单 → 清洗 → 检查 → 分级 → 按 `templates/airport-merge.yaml` 结构生成 `client.yaml`（含订阅链接，`0600`，保密、不入库）。
3. 在 Mihomo 客户端导入 `client.yaml`；“总出口”选家宽出口（多国时选目标国家组），“前置”选常用机场节点/自动组。
4. 验证出口 IP 国家与 DNS（纪律 11：以实测出口为准，TCP 检查不算数）；节点大面积失效时重跑命令或用刷新脚本（见下）刷新池，不要手改生成文件里的节点。
5. 提醒：切到“前置”直出即失去志愿者出口；重要账号永不用（纪律 7）。

订阅自动刷新（可选）：`scripts/refresh_subscription.sh` 按既定参数重跑生成并原子替换目标文件，失败保留旧文件。先看脚本头部说明与 `--help`（如有），把国家/形态/输出路径配好再挂定时器；定时器只给示例，不自动安装。

```bash
bash scripts/refresh_subscription.sh --help
```

## 形态 2：境外小机网关（SS 入口 + 收割器保鲜）

适合：有境外小机，想给多设备一个入口地址不变的入口（出口节点仍会切换）。链路：客户端 → Shadowsocks 入口（小机）→ 志愿者节点 → 目标站。小机上跑 Mihomo 网关配置（结构见 `templates/gateway-config.yaml`，多国/现代字段见 `templates/gateway-modern.yaml`），含两类 SS 入口：

- **自动入口**：指向家宽出口，由优选/备胎自动切换，日常用这个（每实例一个国家，多国跑多实例）。
- **钉死入口**：钉在单个志愿者节点上，出口尽量不漂移但节点判死仍会换；**fail-closed，只在判死时切换**（纪律 6），适合需要固定出口的场景；多国网关每国一个实例、各自一个钉死入口。

收割器在小机上定时跑一轮：HTTPS 拉清单 → 清洗 → 降权测活 → 更新池与网关配置 → 校验新配置后热重载/重启，校验失败回滚到上一份可用配置 → 仅当钉死节点判死时才换钉死目标，并记录日志。

```bash
# 在小机上（路径按实际部署调整；密码只放环境/本地 0600 文件，不入库）
python3 scripts/harvest.py --country US \
  --dir /opt/vpngate-home \
  --public-host <小机公网IP或域名> \
  --ss-port 8388 --pin-port 8389 \
  --mihomo /usr/local/bin/mihomo --service mihomo

# 可靠性选项（每实例一个国家；多国为每国各跑一个实例、换 --dir 与端口）
python3 scripts/harvest.py --country JP \
  --dir /opt/vpngate-home \
  --public-host <小机公网IP或域名> \
  --watchdog --recovery-seconds 60 --verify-exit-ip \
  --mihomo /usr/local/bin/mihomo --service mihomo
```

网关可靠性选项：

- `--watchdog`：看门狗评估上一轮状态——组内无可用节点超过恢复窗口或配置过旧（`--watchdog-stale-seconds`，默认 3600）时触发本轮重新收割；全部组长期死亡时先回滚到 `config.yaml.bak` 再收割。留日志；不要与外部定时器重复拉起同一实例。
- `--recovery-seconds 60`：切换后的恢复窗口秒数（默认 60），记录进 state/report 并作看门狗宽限期；收割器不为此阻塞热重载。钉死组仍 fail-closed。
- `--verify-exit-ip`：经 HTTPS（`https://api.ipify.org`）验证钉死入口出口 IP，期望值默认钉死节点的名单 IP（`--expected-exit-ip` 可覆盖，`--verify-timeout` 默认 10 秒）。探针请求必须经钉死入口路由（部署侧保证）；不匹配/失败即 fail-closed：报错、不切换钉死、保留旧配置。出口验证以实测为准（纪律 11）。
- 校验回滚/热重载：新配置先用 Mihomo 自带校验（`-t`）通过才热重载或重启；校验或重载失败则回滚上一份可用配置并报错，不让网关停在坏配置上。

一键部署与自检（先演练、再自检、后执行）：

```bash
bash scripts/install.sh --dry-run   # 只打印计划：将下载/创建/修改什么，不落盘
bash scripts/install.sh --doctor    # 环境自检（依赖、版本、权限、端口、时间）
bash scripts/install.sh --apply     # 执行部署：下载校验 SHA256、失败回滚
python3 scripts/doctor.py           # 独立自检；--self-test 为离线自检
```

- 下载 Mihomo 等二进制时校验 SHA256，校验不过中止并回滚，不执行未校验文件（数据流向见 `SECURITY.md`）。
- `--apply` 失败时回滚到部署前状态并报告失败点；不要在失败后手工半装。
- 文档中的 systemd unit 与 cron 是示例文本（见下），由用户确认路径、用户与权限后手动部署；一键部署 `install.sh --apply` 可能写入 cron/systemd，先 `--dry-run` 看计划，不想要就加 `--no-cron` / `--no-systemd`。

systemd 示例（**仅作示例，不自动安装**）：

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

本地控制台（可选）：

```bash
python3 scripts/console.py --help   # 先看 token 与端口设置
# 启动后浏览器打开 http://127.0.0.1:<端口>/ ，带本地 token 访问
```

控制台只绑 `127.0.0.1`、要求 token、只读优先（看状态/日志/池子，不默认提供改配置/重启等写操作）；拒绝非回环绑定（纪律 13）。配置 `--clash-api`（只许回环地址）后可单节点/批量测速：并发上限 4、进度显示、组外节点跳过、无 Clash 时禁用；`--clash-group` 指定测速组、`--speed-timeout-ms` 设超时；secret 只作 Authorization 头、不进页面与日志，结果只是当时延迟快照。远程看状态请走 SSH 隧道，不要把控制台暴露到公网/局域网。

免费/廉价小机验机清单要点（部署前逐项确认）：

- 出口地区与目标国家匹配度、到志愿者节点的连通性（UDP/TCP 是否被机房防火墙挡）。
- 是否允许长期跑 Mihomo 与定时任务；CPU/内存足够测活（测活降权运行，纪律 3）。
- SS 入口端口可达；免费机常有流量/带宽上限与回收风险。
- 系统时间准确（证书校验依赖它，纪律 1）；能装 Mihomo `>= 1.19.34`。
- 密码与 state 文件权限收紧（`0600`），不进仓库（纪律 10）。

## 形态 3：海外直连订阅（定时刷新托管链接）

适合：人在海外或已有可直连 OpenVPN 的环境。无前置，客户端直连志愿者节点；生成的订阅 YAML 放到用户自己的托管位置，客户端订阅该链接，可用 cron 定时刷新（间隔自定，示例非保证）。

```bash
python3 scripts/build_pool.py --country US --mode direct --out ./client.yaml
python3 scripts/build_pool.py --preset JP,KR --mode direct --out ./client.yaml
```

cron 示例（**仅作示例，不自动安装**；托管路径与上传方式由用户自定，链接保密）：

```cron
# 每 3 小时刷新一次直连订阅（示例）
17 */3 * * * cd /opt/vpngate-home && /usr/bin/python3 scripts/build_pool.py --country US --mode direct --out /srv/sub/client.yaml >> /var/log/vpngate-home-refresh.log 2>&1
```

要点：托管链接等同于订阅秘密，不要公开分享（纪律 10）；刷新失败保留上一份可用配置，不要用空池覆盖；客户端侧结构见 `templates/direct-subscription.yaml`（“前置”组为 `DIRECT`，语义与其余形态一致）。也可用 `scripts/refresh_subscription.sh` 统一刷新动作。

## 形态 4：Cloudflare Worker 前置（VLESS+WS，绑自有域名）

适合：无机场、有 Cloudflare 账号与自有域名。链路：本机 → VLESS+WS（Worker，前置 `FRONT`）→ 志愿者节点（最终出口）。Worker 只做前置拨号，不进测速组（`FRONT` 不进优选/备胎组）。

硬约束：

- **应绑自有域名**；`workers.dev` 在部分网络下可能被 DNS 污染或不可达，不要把 `workers.dev` 地址当可靠方案交付。
- VLESS+WS 只承载 TCP，志愿者节点只选 TCP 节点，生成时加 `--tcp-only`（worker 模式强制）。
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

# 3) 生成合并配置（worker 模式强制 TCP 节点）。
#    生成文件里把 __FRONT_DOMAIN__ / __FRONT_UUID__ 占位符替换为
#    第 2 步的自有域名与 UUID（只在本机改，保密）。
python3 scripts/build_pool.py --country US --mode worker --tcp-only --out ./client.yaml
python3 scripts/build_pool.py --preset JP,KR --mode worker --tcp-only --out ./client.yaml
```

结构见 `templates/worker-merge.yaml`。注意：Worker 形态未做端到端实测（无真实 Cloudflare 账号验证），首次部署须由使用者验证域名解析、WS 连通与出口；不通时先看 deploy_worker.py 的脱敏报错。

## 形态 5：Docker 网关

适合：有能跑 Docker 的境外机器，想把网关与收割器隔离在容器里。链路与形态 2 相同（客户端 → SS 入口 → 志愿者节点），区别是 Mihomo + 收割器跑在容器内，宿主机只暴露入口端口与数据卷。模板：`templates/Dockerfile.gateway`、`templates/docker-compose.yaml`。

```bash
# 1) 先看模板，把占位符（端口、数据卷路径、国家）改成本机值；
#    密码/token 只放本地环境文件（0600）或数据卷，不写进 compose 入库
# 2) 构建并启动（在部署目录执行，路径按实际调整）
docker compose -f templates/docker-compose.yaml build
docker compose -f templates/docker-compose.yaml up -d
# 3) 看日志确认收割器首轮完成，再验证出口 IP
docker compose -f templates/docker-compose.yaml logs -f
```

要点：

- 容器内同样执行全部安全纪律：清单 HTTPS-only、白名单重构、测活降权（容器内非 root 用户）、生成文件 `0600`。
- 数据卷里是配置/state/密码，等同秘密，备份与权限按纪律 10 处理；不要把数据卷提交进仓库（`.gitignore` 已覆盖常见生成物，仍须自查）。
- 入口端口映射只开需要的 SS 端口；控制台如启用仍只绑容器回环，经 SSH 隧道访问（纪律 13），不要映射到宿主机公网。
- 镜像构建拉取的基础镜像与 Mihomo 二进制应校验来源/校验和；校验方式见 `SECURITY.md` 与 `install.sh --dry-run` 计划。
- Docker 网关形态未做端到端实测，首次部署须自行验证入口连通、收割轮次与出口 IP。

## 移动端

手机/平板接法、生成脚本 `scripts/build_mobile.py` 与模板 `templates/gateway-mobile.yaml`、`templates/mobile-fronts.yaml` 见 `MOBILE.md`。要点先行：移动端优先接网关入口（形态 2/5）或机场合并配置；移动网络下 UDP 常受限，TCP 节点更稳妥；出口验证仍以实测 IP 为准（纪律 11）。

## 交付纪律

- 先盘点资产选形态（第 0 步），再动手；国家默认 US，多国则逐国成组，用户改国家全程统一。
- 安全纪律 1–13 逐条落实；任何一条做不到，停下来向用户说明缺什么，不降级交付。
- 交付物说清：形态、国家（或多国清单）、质量档位与是否发生薄池降级/补位、可选功能（风险评分/兜底）是否开启及当前是否处于兜底降级、生成文件位置、如何刷新、出口验证结果、已知限制（池薄/节点下线/质量 `unknown` 的节点不宣称住宅属性）。
- 未端到端实测的形态（Worker、网关、Docker、移动端接法）交付时明确标注未实测，并给出使用者自验步骤。
- 明确提醒：重要账号密码支付永不用；订阅/UUID/密码/token 保密、生成 YAML 不入库。
- 文档中的 systemd unit 与 cron 示例文本**不自动安装、不自动启用**，由用户确认后手动部署；一键部署 `install.sh --apply` 可能写入 cron/systemd（可用 `--no-cron` / `--no-systemd` 跳过），必须先 `--dry-run` 展示计划、用户确认后才 `--apply`。
- 模板与文档只用占位符和文档段假 IP（`203.0.113.x`）；真实订阅、令牌、证书正文永不写进仓库文件。

## 故障速查

| 现象 | 先查什么 | 处理 |
|---|---|---|
| 清单拉取失败 | HTTPS 连通、证书校验、系统时间 | 报错重试；禁止改明文兜底（纪律 1） |
| 测活全灭 | 前置/小机到节点的 UDP/TCP 是否被挡；国家池是否太薄 | 换国家、加 `--tcp-only`（形态 4 必加）、或调质量档位；不要放宽测活隔离参数 |
| TCP 检查“全通”但实际连不上 | 是否把 TCP 检查当存活证据；中间网络拦截 | 按纪律 11：以官方名单在册 + 实测出口 IP 为准；换前置/网络再测 |
| 导入 Mihomo 报错 | 版本是否 `>= 1.19.34`；YAML 是否被手改坏 | 升级 Mihomo；重跑生成命令而非手改 |
| 出口 IP 不是目标国家 | 总出口是否选了目标国家组；节点 `dialer-proxy` 是否指向前置；是否正走兜底 | 切回目标国家组；查日志是否明示兜底降级；重跑刷新池 |
| DNS 泄漏 | fake-ip 是否开、DoH 是否带 `#家宽出口` | 按模板恢复 DNS 段（纪律 8） |
| 钉死入口突然换 IP | 钉死节点是否被判死、收割器/看门狗日志、恢复窗口 | 属 fail-closed 正常切换（纪律 6）；未判死却漂移是 bug，查收割器 |
| 某国组为空/不可用（多国） | 该国名单是否一时无节点；是否薄池降级 | 等名单更新或换国家组合；不跨国借节点冒充（纪律 6） |
| 网关重启后配置变旧/回滚 | 新配置校验是否失败、回滚日志 | 看校验报错修生成参数；回滚是保护动作，不要绕过校验强上 |
| Worker 连不上 | 是否用了 `workers.dev`；自有域名 DNS/证书；UUID/path 是否一致 | 绑自有域名；核对环境变量与生成参数 |
| Docker 网关入口不通 | 端口映射、数据卷权限、容器内收割日志 | 只开所需端口；查容器日志；控制台不要映射公网 |
| 控制台打不开/被拒 | 是否绑了非回环地址、token 是否正确 | 只绑 `127.0.0.1` + token（纪律 13）；远程走 SSH 隧道 |
| 风险评分拒绝启动 | key 是否经环境变量提供、接口是否 HTTPS | 补 key 或关掉 `--risk-scoring`；不要改明文接口（纪律 4） |
| 订阅刷新后变空 | 本轮测活是否全灭；刷新脚本/cron 日志 | 保留上一份可用配置；查清单与测活，不要用空池覆盖 |
| 节点质量存疑 | 证据来源是否为 HTTPS；是否标了 `unknown` | 无证据不宣称住宅属性（纪律 4）；public-vpn 只作备胎 |

## 脚本速查

### `scripts/build_pool.py`（形态 1/3/4 生成池与配置）

生成配置只含占位符：机场模式替换 `__YOUR_AIRPORT_SUBSCRIPTION_URL__`，Worker 模式替换 `__FRONT_DOMAIN__` / `__FRONT_UUID__`；替换只在本机生成文件里做，保密、不入库。生成文件权限 `0600`。

| 参数 | 说明 |
|---|---|
| `--country US` | 单国国家代码，默认 `US`，任选（两位字母） |
| `--preset JP,KR` / `--countries JP,KR` | 多国/双池，逗号分隔；每国独立成组、钉死组 fail-closed |
| `--mode airport\|direct\|worker` | 形态：机场合并 / 海外直连 / Worker 前置（默认 airport） |
| `--quality clean\|balanced\|fast` | 质量档位（默认 balanced）；薄池降级明示，backup 补位规则不变 |
| `--tcp-only` | 只选 TCP 节点（worker 模式强制开启） |
| `--top-n 12` | 主池节点数上限（默认 12；多国时为每国上限） |
| `--min-main 3` | 主池最小节点数（默认 3；不足时 backup 补位到此数） |
| `--check-timeout 3.0` | TCP 可达性检查超时秒数（默认 3.0；结果不作存活证据，纪律 11） |
| `--risk-scoring` | 可选 IP 风险评分，默认关；须自备 key（环境变量）且接口 HTTPS，否则拒绝 |
| `--ur-fallback-file <path>` | 可选 URnetwork 兜底凭据文件（本地 `0600`），默认关；钉死组永不走兜底 |
| `--out <path>` | 生成 YAML 路径（默认 `vpngate-home.yaml`；`0600`，保密、不入库） |
| `--self-test` | 离线自检后退出 |

### `scripts/harvest.py`（形态 2/5 网关收割器）

| 参数 | 说明 |
|---|---|
| `--country US` | 本实例国家代码（默认 US；多国跑多实例） |
| `--dir <path>` | 网关工作目录（config/state/密码/client 文件都在此，`0600`，不入库） |
| `--public-host <host>` | 小机公网 IP 或域名（写进 client 配置） |
| `--ss-port 443` | SS 自动入口端口（指向家宽出口） |
| `--pin-port 2053` | SS 钉死入口端口（fail-closed，判死才切换） |
| `--mihomo <path>` / `--service <name>` | Mihomo 二进制（配置校验）/ systemd 服务名（热重载/重启） |
| `--watchdog` / `--watchdog-stale-seconds 3600` | 看门狗：组死亡/配置过旧触发重收割，全组长期死亡先回滚 `.bak` |
| `--recovery-seconds 60` | 切换后恢复窗口（默认 60，记入 state/report，作看门狗宽限） |
| `--verify-exit-ip` / `--expected-exit-ip` / `--verify-timeout` | 经 HTTPS 验证钉死出口 IP；失败 fail-closed 不切换 |
| `--risk-scoring` / `--risk-timeout` | 可选风险评分，默认关；环境变量与 HTTPS 条件同 build_pool（UR 兜底仅 build_pool/刷新脚本侧） |
| `--top-n/--min-main/--concurrency/--test-timeout` | 池大小与测活并发/超时 |
| `--ss-password/--pin-password` | 入口密码（省略则随机生成存 `0600` 文件） |
| `--no-restart` | 只生成校验不重启服务 |
| `--skip-openvpn-test` | 无 openvpn 时仅 TCP 检查，明确标注未实测（纪律 11） |
| `--self-test` | 离线自检后退出 |

### `scripts/install.sh` + `scripts/doctor.py`（一键部署与自检）

| 命令 | 说明 |
|---|---|
| `bash scripts/install.sh --dry-run` | 只打印部署计划，不创建/修改任何文件 |
| `bash scripts/install.sh --doctor` | 环境自检：依赖、Mihomo 版本、权限、端口、系统时间 |
| `bash scripts/install.sh --apply` | 执行部署（需 root）：下载校验 SHA256、写配置 `0600`、失败回滚；`--no-cron`/`--no-systemd` 跳过定时器与服务写入，`--prefix` 改安装目录 |
| `python3 scripts/doctor.py` | 独立运行自检并给出修复建议（只读检查优先） |
| `python3 scripts/doctor.py --self-test` | 离线自检后退出 |

### `scripts/console.py`（本地控制台）

| 要点 | 说明 |
|---|---|
| 绑定 | 只绑 `127.0.0.1`，拒绝非回环地址（纪律 13） |
| 鉴权 | 必须带 token：环境变量 `CONSOLE_TOKEN` 或 `--token`（命令行可见，优先环境变量）；未设则自动生成并在启动时提示保存 |
| 权限 | 只读优先：状态、日志、池子查看；写操作默认不提供 |
| 批量测速 | `--clash-api` 只许回环；并发 ≤4、单批 ≤100、组外跳过、无 Clash 禁用（503）；`--clash-group`/`--speed-timeout-ms`；secret 不进页面/日志；对真 Mihomo 未端到端实测 |
| `--self-test` | 离线自检后退出 |

### `scripts/build_mobile.py`（移动端配置精简）

把已生成的网关/合并配置精简为移动端配置：`--in <输入.yaml> --out <输出.yaml>`，`--drop-rules` 可同时去掉规则段（由移动客户端自备）；输出权限 `0600`、不入库。`--self-test` 为离线自检。详见 `MOBILE.md`。

### `scripts/refresh_subscription.sh`（订阅自动刷新）

薄封装 `build_pool.py`：`--country`/`--preset`/`--countries`、`--mode`、`--quality`、`--out`、`--risk-scoring`、`--ur-fallback-file` 等参数透传生成并原子替换（`0600`），失败保留旧文件、不打印订阅/token/兜底 URL。先 `--help` 看参数，再决定是否挂定时器（示例不自动安装）。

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

- 志愿者节点由第三方自愿提供，随时下线、变慢或被回收；池子可能很薄，某些国家可能一时无可用节点。多国时单国无节点只影响该国组。
- 节点质量无可靠证据时为 `unknown`，不保证住宅属性；public-vpn 只作备胎（补位时亦然）；质量档位与可选风险评分都不改变这一口径。
- 出口运营者不可信：重要账号、密码、支付永不用（纪律 7）。兜底开启时出口运营者同样不可信，且属降级状态，须明示。
- Worker、网关、Docker、移动端接法、控制台批量测速对真 Mihomo 未做端到端实测，首次部署须使用者自验（见 README 未实测声明）。
- 本包非官方项目，与 VPN Gate 及任何既有同类项目无隶属关系；除 `examples/` 的标注日期快照案例外不含节点数据；节点来自用户运行时拉取的公开清单。
