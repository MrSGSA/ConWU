#!/bin/sh
# Install a new dedicated instance only. Never overwrite an existing service.
set -eu
umask 077

die() {
    printf '%s\n' "$*" >&2
    exit 1
}
[ "$#" -eq 2 ] || die "用法 sudo ./install-coordinator.sh /绝对路径/service.json OWNER_PIN"
[ "$(id -u)" = 0 ] || die "安装需要 root"
case "$1" in /*) ;; *) die "服务凭据必须使用绝对路径" ;; esac
[ -f "$1" ] && [ ! -L "$1" ] || die "需要独立的服务凭据文件"
case "$2" in *[!A-Za-z0-9_-]*|'') die "Owner Pin 格式错误" ;; esac
cd -P "$(dirname "$0")"
sha256sum --check --strict --quiet SHA256SUMS
./conwutun-coordinator check --service "$1" --owner "$2"
[ -d /run/systemd/system ] || die "需要 systemd 247 或更新版本"
version=$(systemctl --version | awk 'NR == 1 {print $2}')
[ "$version" -ge 247 ] || die "需要 systemd 247 或更新版本"

name=conwutun-coordinator
etc=/etc/conwutun-coordinator
exe=/usr/local/libexec/conwutun-coordinator
unit=/etc/systemd/system/conwutun-coordinator.service
for target in "$etc" "$exe" "$unit"; do
    [ ! -e "$target" ] && [ ! -L "$target" ] || die "不会覆盖已存在的 $target"
done
state=$(systemctl show --property LoadState --value "$name.service" || true)
[ "$state" = not-found ] || die "服务已注册或无法确认状态，未安装"
install -d -m 0700 "$etc"
install -m 0600 "$1" "$etc/service.json"
printf 'CONWUTUN_OWNER=%s\n' "$2" >"$etc/owner.env"
install -D -m 0755 ./conwutun-coordinator "$exe"
install -m 0644 ./conwutun-coordinator.service "$unit"
systemctl daemon-reload
systemctl start "$name.service"
sleep 1
systemctl is-active --quiet "$name.service" || die "启动失败，请检查 journalctl -u $name.service"
systemctl enable "$name.service"
printf '已启动并启用 %s.service\n' "$name"
