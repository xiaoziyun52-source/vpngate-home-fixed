# Tests

离线测试集：只用 Python 标准库，不假设 pytest 存在，不联网（所有拒绝用例都在发出连接前被拦下）。

```bash
python3 tests/run_all.py            # 汇总运行，打印 PASS/FAIL/SKIP 明细
python3 tests/test_docs_scan.py     # 也可以单独跑某一个
```

| 文件 | 覆盖 |
|---|---|
| `test_openvpn_sanitize.py` | 恶意 OpenVPN 配置白名单清洗（build_pool/harvest 解析函数 + 渲染输出无危险指令）、坏 PEM/缺 CA/缺 key 拒绝 |
| `test_https_and_risk.py` | 明文清单 URL 与重定向降级拒绝；风险评分无 key/非 HTTPS 拒绝（函数 + CLI 子进程且不生成输出）；UR 兜底文件权限/明文 URL 拒绝 |
| `test_multi_country.py` | 国家列表解析、多国渲染结构（每国独立组、钉死 fail-closed 不跨国借节点、钉死永不走兜底）、单国渲染、CLI 参数面与 `--self-test` |
| `test_console_install.py` | 控制台 host/token/clash-api 拒绝（函数 + CLI 非回环绑定拒绝）、`install.sh --dry-run` 不创建文件、各脚本 `--self-test`、harvest v2 参数面、刷新脚本语法 |
| `test_docs_scan.py` | 文档夸大话术扫描；明文 `http://` 扫描（白名单：回环控制台/API/健康检查、输出安全守卫本身、脚本自测中的拒绝用例字面量，逐项说明见文件头） |

约定：依赖的脚本/接口尚未就绪时，测试打印 `SKIP: ...` 并说明原因，`run_all.py` 在汇总里逐项列出——skip 不冒充 pass。任一测试失败时 `run_all.py` 退出码为 1。
