# Examples

本目录只放标注日期的公开清单快照案例，作配置结构参考。志愿者节点随时可能下线（志愿者停止托管），没有固定到期日；**案例一律视为已过期**，正式使用请按 README/SKILL 的命令重新生成，不要直接拿案例节点当现行池子。

共同说明：

- 订阅/凭据位置只有占位符（如 `__YOUR_AIRPORT_SUBSCRIPTION_URL__`）。在本机替换为自己的订阅链接；填好的配置保密、不入库。
- 案例中的证书/客户端密钥是 VPN Gate 公开清单发布的公共客户端凭据（公开共享账号），不是任何用户的私密凭据；包含它们只是为了让案例结构完整、可导入对照。
- 案例节点的 IP 住宅/干净属性未核实，记 `unknown`；public-vpn 节点只作备胎。重要账号、支付、密码操作不要走志愿者出口。

## us-airport-merge.yaml（2026-12-11 快照，已过期）

2026-12-11 由公开清单生成的美国单国机场合并案例（机场订阅作前置、志愿者节点作最终出口）。该快照中的节点大概率已下线，仅保留作 v1 结构参考。重新生成：

```bash
python3 scripts/build_pool.py --country US --mode airport --out ./client.yaml
```

## jp-kr-airport-merge.yaml（双池示例，待生成补入）

v2 双池示例文件名为 `examples/jp-kr-airport-merge.yaml`：日本 + 韩国双池机场合并（`--preset JP,KR`），每国独立成组、钉死组 fail-closed。此文件由维护者生成后补入本目录；在它出现之前，本节为占位说明，请勿引用不存在的文件。自行生成同等结构：

```bash
python3 scripts/build_pool.py --preset JP,KR --mode airport --out ./client.yaml
```

生成后同样把 `__YOUR_AIRPORT_SUBSCRIPTION_URL__` 在本机替换为自己的订阅链接（保密、不入库），并实测出口 IP 国家与 DNS；不要以本机 TCP 检查代替实测。
