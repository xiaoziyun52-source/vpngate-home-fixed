#!/usr/bin/env bash
# vpngate-home 一键部署（安全版，clean-room 重写）
#
# 安全约定：
# - 默认不做任何事：无参数只打印用法；先跑 --dry-run 看清步骤，
#   显式 --apply 才真正执行。--doctor 只调用 doctor.py 自检。
# - --apply 需要 root，影响范围（执行前会逐项打印）：
#     * $PREFIX（默认 /opt/vpngate-home）：脚本、模板、配置、secrets.env
#     * /etc/systemd/system/vpngate-home.service（Mihomo 网关服务）
#     * /etc/cron.d/vpngate-home（每 30 分钟 harvest 保鲜，可 --no-cron）
#   生成的 SS 密码只写入 $PREFIX/secrets.env（0600），绝不打印到终端/日志。
# - 失败回滚：trap 记录本次创建的文件/目录，任一步失败即删除本次
#   创建物（不触碰事先存在的文件；目标已存在且非空时默认拒绝覆盖）。
# - 不使用 curl|sh 式管道执行。Mihomo 下载只走 HTTPS，且必须提供
#   --mihomo-sha256 核对（无校验值拒绝下载）；也可预装 mihomo 后
#   用 --skip-mihomo-download。
# - 未端到端实测：本脚本的 --apply 路径未在真实小机上跑过。先
#   --dry-run + --doctor，再在可回滚的机器上试。
set -eu

PREFIX="/opt/vpngate-home"
COUNTRY="US"
MIHOMO_URL=""
MIHOMO_SHA256=""
SKIP_MIHOMO_DOWNLOAD=0
WITH_CRON=1
WITH_SYSTEMD=1
FORCE=0
MODE=""

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PKG_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
SERVICE_FILE="/etc/systemd/system/vpngate-home.service"
CRON_FILE="/etc/cron.d/vpngate-home"

usage() {
    cat <<'EOF'
用法：
  install.sh --dry-run [选项]    只打印将执行的步骤，不改系统（先跑这个）
  install.sh --doctor            调用 doctor.py --offline 自检
  install.sh --apply [选项]      真正执行（需要 root；显式确认才跑）
  install.sh --help              本说明

选项：
  --prefix DIR            安装目录（默认 /opt/vpngate-home）
  --country CC            节点国家代码（默认 US）
  --mihomo-url URL        Mihomo 下载地址（必须 https://）
  --mihomo-sha256 HEX     Mihomo 文件 SHA256（与 --mihomo-url 配套必填）
  --skip-mihomo-download  使用已预装的 mihomo（PATH 或 $PREFIX/bin/mihomo）
  --no-cron               不写 /etc/cron.d/vpngate-home
  --no-systemd            不写/不启动 systemd 服务
  --force                 允许覆盖已存在的非空 $PREFIX（仍不覆盖 secrets.env）

无参数运行时只打印本用法，不会改动系统。
EOF
}

die() {
    echo "error: $*" >&2
    exit 1
}

# ---- 参数解析 -------------------------------------------------------------
while [ $# -gt 0 ]; do
    case "$1" in
        --dry-run) MODE="dry-run" ;;
        --doctor) MODE="doctor" ;;
        --apply) MODE="apply" ;;
        --help|-h) usage; exit 0 ;;
        --prefix) shift; [ $# -gt 0 ] || die "--prefix 需要参数"; PREFIX="$1" ;;
        --country) shift; [ $# -gt 0 ] || die "--country 需要参数"; COUNTRY="$1" ;;
        --mihomo-url) shift; [ $# -gt 0 ] || die "--mihomo-url 需要参数"; MIHOMO_URL="$1" ;;
        --mihomo-sha256) shift; [ $# -gt 0 ] || die "--mihomo-sha256 需要参数"; MIHOMO_SHA256="$1" ;;
        --skip-mihomo-download) SKIP_MIHOMO_DOWNLOAD=1 ;;
        --no-cron) WITH_CRON=0 ;;
        --no-systemd) WITH_SYSTEMD=0 ;;
        --force) FORCE=1 ;;
        *) echo "error: 未知参数 $1" >&2; usage >&2; exit 2 ;;
    esac
    shift
done

if [ -z "$MODE" ]; then
    usage
    echo
    echo "未指定动作：先跑 --dry-run 看步骤，确认后再显式 --apply。" >&2
    exit 2
fi

# ---- 校验（dry-run 与 apply 共用；只读） ------------------------------------
validate_inputs() {
    case "$COUNTRY" in
        [A-Z][A-Z]) ;;
        *) die "--country 必须是两位大写代码（如 US），收到：$COUNTRY" ;;
    esac
    case "$PREFIX" in
        /*) ;;
        *) die "--prefix 必须是绝对路径：$PREFIX" ;;
    esac
    if [ -n "$MIHOMO_URL" ]; then
        case "$MIHOMO_URL" in
            https://*) ;;
            *) die "--mihomo-url 必须走 HTTPS，拒绝：$MIHOMO_URL" ;;
        esac
        if [ -z "$MIHOMO_SHA256" ]; then
            die "拒绝无校验下载：--mihomo-url 必须配套 --mihomo-sha256（从官方 release 的 digest 核对）"
        fi
        case "$MIHOMO_SHA256" in
            *[!0-9a-fA-F]*|"") die "--mihomo-sha256 必须是 64 位十六进制" ;;
        esac
        if [ "${#MIHOMO_SHA256}" -ne 64 ]; then
            die "--mihomo-sha256 必须是 64 位十六进制（收到 ${#MIHOMO_SHA256} 位）"
        fi
    fi
    if [ "$SKIP_MIHOMO_DOWNLOAD" -eq 1 ] && [ -n "$MIHOMO_URL" ]; then
        die "--skip-mihomo-download 与 --mihomo-url 不能同时使用"
    fi
    for f in scripts/harvest.py scripts/doctor.py scripts/console.py \
             scripts/build_mobile.py templates/gateway-modern.yaml; do
        [ -f "$PKG_DIR/$f" ] || die "skill 包不完整，缺失 $f（先跑 --doctor）"
    done
}

print_plan() {
    echo "vpngate-home 部署计划（country=$COUNTRY prefix=$PREFIX）"
    echo "影响范围（--apply 时，root 执行）："
    echo "  1. 创建目录 $PREFIX/{scripts,templates,bin} 并复制 skill 脚本与模板"
    echo "  2. 生成 SS 密码写入 $PREFIX/secrets.env（0600，不打印；已存在则不覆盖）"
    if [ "$SKIP_MIHOMO_DOWNLOAD" -eq 1 ]; then
        echo "  3. 使用已预装的 mihomo（不下载；需 >= 1.19.34，自行确认版本）"
    elif [ -n "$MIHOMO_URL" ]; then
        echo "  3. HTTPS 下载 Mihomo：$MIHOMO_URL"
        echo "     下载后核对 SHA256=$MIHOMO_SHA256，不符立即中止并回滚"
        echo "     安装到 $PREFIX/bin/mihomo（支持 .gz 单文件或裸二进制；.zip 不支持）"
    else
        echo "  3. Mihomo：未给 --mihomo-url 也未 --skip-mihomo-download"
        echo "     --apply 时若 PATH/$PREFIX/bin 无 mihomo 将拒绝继续（不无校验下载）"
    fi
    echo "  4. 运行 harvest.py 生成首份网关配置（HTTPS 清单 + OpenVPN 测活；"
    echo "     志愿者节点随时可能下线，钉死入口 fail-closed，仅判死时切换）"
    if [ "$WITH_SYSTEMD" -eq 1 ]; then
        echo "  5. 写 systemd 服务 $SERVICE_FILE 并 daemon-reload + enable --now"
    else
        echo "  5. 跳过 systemd（--no-systemd）：需自行守护 mihomo 进程"
    fi
    if [ "$WITH_CRON" -eq 1 ]; then
        echo "  6. 写 cron $CRON_FILE：每 30 分钟 harvest 保鲜（日志 $PREFIX/harvest.log）"
    else
        echo "  6. 跳过 cron（--no-cron）：需自行定时跑 harvest.py 保鲜"
    fi
    echo "  7. 运行 doctor.py --offline 自检并打印逐项结果"
    echo "回滚：任一步失败，trap 删除本次创建的文件/目录；事先存在的文件不动。"
    echo "未端到端实测：--apply 路径未在真实小机验证，先在可回滚机器上试。"
}

# ---- doctor 模式 ------------------------------------------------------------
if [ "$MODE" = "doctor" ]; then
    exec python3 "$SCRIPT_DIR/doctor.py" --offline --root "$PKG_DIR"
fi

validate_inputs

if [ "$MODE" = "dry-run" ]; then
    print_plan
    echo
    echo "dry-run 完成：未创建/修改任何文件。确认无误后用 --apply 执行。"
    exit 0
fi

# ---- apply 模式 -------------------------------------------------------------
[ "$(id -u)" -eq 0 ] || die "--apply 需要 root（写 $PREFIX、systemd、cron）；先 --dry-run 看清影响范围"
command -v python3 >/dev/null 2>&1 || die "未找到 python3"

if [ -d "$PREFIX" ] && [ -n "$(ls -A "$PREFIX" 2>/dev/null)" ] && [ "$FORCE" -ne 1 ]; then
    die "$PREFIX 已存在且非空；确认要覆盖脚本/模板时加 --force（secrets.env 永不覆盖）"
fi
if [ "$SKIP_MIHOMO_DOWNLOAD" -eq 0 ] && [ -z "$MIHOMO_URL" ]; then
    if ! command -v mihomo >/dev/null 2>&1 && [ ! -x "$PREFIX/bin/mihomo" ]; then
        die "未找到 mihomo：提供 --mihomo-url + --mihomo-sha256，或预装后加 --skip-mihomo-download"
    fi
    SKIP_MIHOMO_DOWNLOAD=1
fi

print_plan
echo
echo "开始执行（--apply）……"

CREATED_LIST="$(mktemp)"
record_created() { printf '%s\n' "$1" >> "$CREATED_LIST"; }
rollback() {
    status=$?
    if [ "$status" -ne 0 ]; then
        echo "error: 部署失败（exit $status），回滚本次创建物……" >&2
        # 逆序删除本次创建的文件/目录；事先存在的不在清单里，不动。
        tac "$CREATED_LIST" 2>/dev/null | while IFS= read -r p; do
            [ -n "$p" ] || continue
            rm -rf -- "$p" 2>/dev/null || true
        done
        echo "回滚完成。secrets.env 若为本次生成也已删除；事先存在的未动。" >&2
    fi
    rm -f "$CREATED_LIST"
    exit "$status"
}
trap rollback EXIT

umask 077
if [ ! -d "$PREFIX" ]; then
    mkdir -p "$PREFIX"
    record_created "$PREFIX"
fi
for d in scripts templates bin; do
    if [ ! -d "$PREFIX/$d" ]; then
        mkdir -p "$PREFIX/$d"
        record_created "$PREFIX/$d"
    fi
done
cp "$PKG_DIR"/scripts/*.py "$PKG_DIR"/scripts/install.sh "$PREFIX/scripts/"
cp "$PKG_DIR"/templates/* "$PREFIX/templates/"
cp "$PKG_DIR/SKILL.md" "$PKG_DIR/README.md" "$PREFIX/"
chmod 755 "$PREFIX" "$PREFIX/scripts" "$PREFIX/templates" "$PREFIX/bin"
chmod 755 "$PREFIX/scripts/install.sh"
echo "已复制脚本与模板到 $PREFIX"

# 密码：只进 0600 文件，绝不回显。已存在则保留（--force 也不覆盖）。
if [ -f "$PREFIX/secrets.env" ]; then
    echo "secrets.env 已存在，保留不覆盖"
    chmod 600 "$PREFIX/secrets.env"
else
    SS_PASSWORD="$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
    [ -n "$SS_PASSWORD" ] || die "随机密码生成失败"
    printf 'SS_PASSWORD=%s\nCOUNTRY=%s\n' "$SS_PASSWORD" "$COUNTRY" > "$PREFIX/secrets.env"
    record_created "$PREFIX/secrets.env"
    chmod 600 "$PREFIX/secrets.env"
    unset SS_PASSWORD
    echo "已生成 secrets.env（0600，密码未打印）"
fi

# Mihomo：HTTPS 下载 + SHA256 核对后才安装；无校验值已在 validate 拒绝。
if [ "$SKIP_MIHOMO_DOWNLOAD" -eq 0 ]; then
    command -v curl >/dev/null 2>&1 || die "未找到 curl，无法下载 Mihomo"
    TMP_DL="$(mktemp)"
    record_created "$TMP_DL"
    echo "下载 Mihomo（HTTPS）……"
    curl -fsSL --proto '=https' --tlsv1.2 -o "$TMP_DL" "$MIHOMO_URL"
    echo "$MIHOMO_SHA256  $TMP_DL" | sha256sum -c - >/dev/null \
        || die "Mihomo SHA256 不符，拒绝安装（已回滚）"
    echo "SHA256 核对通过"
    case "$MIHOMO_URL" in
        *.gz)
            gzip -dc "$TMP_DL" > "$PREFIX/bin/mihomo"
            ;;
        *.zip|*.tar|*.tar.gz|*.tgz)
            die "不支持的 Mihomo 包格式（仅 .gz 单文件或裸二进制）；请预装后 --skip-mihomo-download"
            ;;
        *)
            cp "$TMP_DL" "$PREFIX/bin/mihomo"
            ;;
    esac
    record_created "$PREFIX/bin/mihomo"
    chmod 755 "$PREFIX/bin/mihomo"
    rm -f "$TMP_DL"
fi

MIHOMO_BIN="$PREFIX/bin/mihomo"
[ -x "$MIHOMO_BIN" ] || MIHOMO_BIN="$(command -v mihomo || true)"
[ -n "$MIHOMO_BIN" ] || die "mihomo 不可用，无法继续"

# 首份网关配置：harvest.py 自带校验/回滚；失败则整体回滚本次创建物。
echo "运行 harvest.py 生成首份配置（country=$COUNTRY）……"
python3 "$PREFIX/scripts/harvest.py" --country "$COUNTRY" --dir "$PREFIX" \
    --mihomo "$MIHOMO_BIN" --service vpngate-home.service --no-restart \
    || die "harvest.py 首跑失败（节点可能暂不可用；配置未生成，已回滚本次创建物）"

if [ "$WITH_SYSTEMD" -eq 1 ]; then
    if [ -f "$SERVICE_FILE" ] && [ "$FORCE" -ne 1 ]; then
        die "$SERVICE_FILE 已存在；确认覆盖时加 --force"
    fi
    [ -f "$SERVICE_FILE" ] || record_created "$SERVICE_FILE"
    cat > "$SERVICE_FILE" <<EOF
[Unit]
Description=vpngate-home Mihomo gateway (fail-closed pinned entry)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=$MIHOMO_BIN -d $PREFIX -f $PREFIX/config.yaml
Restart=on-failure
RestartSec=5
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
EOF
    chmod 644 "$SERVICE_FILE"
    if command -v systemctl >/dev/null 2>&1; then
        systemctl daemon-reload
        systemctl enable --now vpngate-home.service
        echo "systemd 服务已启动：vpngate-home.service"
    else
        echo "warn: 未找到 systemctl，已写 unit 文件但未启动（需自行守护）" >&2
    fi
fi

if [ "$WITH_CRON" -eq 1 ]; then
    if [ -f "$CRON_FILE" ] && [ "$FORCE" -ne 1 ]; then
        die "$CRON_FILE 已存在；确认覆盖时加 --force"
    fi
    [ -f "$CRON_FILE" ] || record_created "$CRON_FILE"
    cat > "$CRON_FILE" <<EOF
# vpngate-home harvest 保鲜（每 30 分钟；harvest 内部校验后原子替换配置）
*/30 * * * * root /usr/bin/env python3 $PREFIX/scripts/harvest.py --country $COUNTRY --dir $PREFIX --mihomo $MIHOMO_BIN --service vpngate-home.service >> $PREFIX/harvest.log 2>&1
EOF
    chmod 644 "$CRON_FILE"
    echo "cron 已写入：$CRON_FILE"
fi

echo "运行 doctor 自检……"
python3 "$PREFIX/scripts/doctor.py" --offline --root "$PREFIX" || true

trap - EXIT
rm -f "$CREATED_LIST"
echo
echo "部署完成（未端到端实测，请实测出口 IP 与钉死入口后再依赖）。"
echo "密码在 $PREFIX/secrets.env（0600）；控制台：python3 $PREFIX/scripts/console.py"
