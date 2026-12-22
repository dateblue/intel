#!/bin/sh
# Optional OpenWrt upgrade of an existing procd sb-rust instance only.
# The watchdog runs outside the SSH session. No firewall, boot or JSON changes.
set -eu
umask 077
PATH=/usr/sbin:/usr/bin:/sbin:/bin
APP=/opt/sb-rust
BIN=$APP/sb-rust
SVC=/etc/init.d/sb-rust
JOB=$APP/.r25-upgrade
die() { echo "$*" >&2; exit 1; }
live() {
    pid=$(pidof sb-rust 2>/dev/null) || return 1
    case "$pid" in ''|*[!0-9]*) return 1;; esac
    [ "$(readlink "/proc/$pid/exe")" = "$BIN" ] || return 1
    ip link show dev sing-box >/dev/null 2>&1 || return 1
}
# Do not act upon another transaction, even if a timed out worker wakes late.
ours() { [ -f "$JOB/id" ] && [ "$(cat "$JOB/id")" = "$1" ]; }
status() {
    if [ -d "$JOB" ]; then
        cat "$JOB/state" 2>/dev/null || echo preparing
    else
        echo "无待确认的升级"
    fi
    if live; then echo "sb-rust 和 sing-box TUN 已运行"; else echo "请检查服务和 TUN"; fi
}
restore() {
    ours "$1" || return 1
    mkdir "$JOB/decision" 2>/dev/null || return 0
    echo restoring > "$JOB/state"
    if ! cp -p "$JOB/previous" "$JOB/restore" || ! mv -f "$JOB/restore" "$BIN" || ! timeout 25 "$SVC" restart; then
        echo restore-failed > "$JOB/state"
        return 1
    fi
    for i in 1 2 3 4 5 6 7 8 9 10; do
        sleep 2
        if live; then echo restored > "$JOB/state"; return 0; fi
    done
    echo restore-failed > "$JOB/state"
    return 1
}
case "${1:-}" in
    status) status; exit 0;;
    stage)
        [ "$(id -u)" = 0 ] && [ -x "$SVC" ] && [ -x "$BIN" ] || die "仅支持已部署的 sb-rust procd 服务"
        for name in timeout start-stop-daemon ip readlink pidof cmp; do
            command -v "$name" >/dev/null || die "缺少 $name"
        done
        case "$0" in /*) script=$0;; *) script="$PWD/$0";; esac
        cd "$APP"
        [ ! -d "$JOB" ] || die "已有升级记录，请先执行 status"
        [ -f sb-rust.new ] && [ ! -L sb-rust.new ] && [ ! -L "$BIN" ] || die "请上传 sb-rust.new"
        live || die "原有 sb-rust 或 TUN 无法确认"
        "$SVC" running >/dev/null 2>&1 || die "原服务未由 procd 管理"
        cfg=${2:-sb-rust-wrt.json}
        case "$cfg" in */*|.*|*..*|*[!0-9A-Za-z._-]*) die "请传入本目录中的 JSON 文件名";; esac
        [ -s "$cfg" ] || die "未找到配置"
        tr '\000' '\n' < "/proc/$pid/cmdline" | grep -Fx -e "$APP/$cfg" -e "$cfg" -e "./$cfg" >/dev/null || die "配置文件与运行进程不符"
        chmod 700 sb-rust.new
        timeout 10 ./sb-rust.new version | grep -F 'SB-Rust 2.5.0 ' || die "候选程序版本或架构不符"
        timeout 25 ./sb-rust.new check -c "$APP/$cfg" || die "新版本配置检查失败"
        mkdir -m 700 "$JOB" || die "不能创建升级目录"
        id=$(cat /proc/sys/kernel/random/uuid)
        echo "$id" > "$JOB/id"
        cp -p "$BIN" "$JOB/previous"
        cmp "$JOB/previous" "$BIN"
        cp -p sb-rust.new "$JOB/candidate"
        cp "$script" "$JOB/worker"
        echo prepared > "$JOB/state"
        start-stop-daemon -S -b -m -p "$JOB/watch.pid" -x /bin/sh -- "$JOB/worker" watch "$id"
        for i in 1 2 3 4 5; do
            [ ! -f "$JOB/armed" ] || break
            sleep 1
        done
        [ -f "$JOB/armed" ] || die "保护进程未确认，请用 status 检查"
        echo "已启用 180 秒确认窗口。请新开 SSH 验证 DNS、网页和管理连接，再运行 sh /opt/sb-rust/wrt-upgrade.sh confirm"
        ;;
    watch)
        id=$2
        ours "$id" && [ "$(cat "$JOB/state")" = prepared ] || exit 1
        exec >> "$JOB/upgrade.log" 2>&1
        # A separate watchdog is armed before any change to the live binary.
        start-stop-daemon -S -b -m -p "$JOB/timer.pid" -x /bin/sh -- "$JOB/worker" timer "$id"
        sleep 2
        [ -f "$JOB/armed" ] || die "watchdog failed"
        echo switching > "$JOB/state"
        mv -f "$JOB/candidate" "$BIN"
        timeout 25 "$SVC" restart || { restore "$id"; exit 1; }
        for i in 1 2 3 4 5 6 7 8 9 10; do
            sleep 2
            if live; then
                echo pending > "$JOB/state"
                exit 0
            fi
        done
        restore "$id"
        ;;
    timer)
        id=$2
        ours "$id" || exit 1
        exec >> "$JOB/upgrade.log" 2>&1
        : > "$JOB/armed"
        sleep 180
        ours "$id" || exit 0
        [ ! -d "$JOB/decision" ] || exit 0
        case "$(cat "$JOB/state")" in switching|pending) restore "$id";; esac
        ;;
    confirm)
        [ -f "$JOB/state" ] && [ "$(cat "$JOB/state")" = pending ] || die "尚未进入待确认状态"
        live || die "服务未就绪，不确认"
        mkdir "$JOB/decision" || die "已进入回滚或已确认"
        echo confirmed > "$JOB/state"
        echo "已确认，保留上一版程序备份。"
        ;;
    *) die "用法  sh /opt/sb-rust/wrt-upgrade.sh stage [配置文件名] | status | confirm";;
esac
