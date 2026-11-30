#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
# Shared router session for both desktop launchers.
set -eu
umask 077
export LC_ALL=C

text() { if [ "$FH_LANG" = ru ]; then printf '%s' "$2"; else printf '%s' "$1"; fi; }
die() { printf '\n[!!] %s\n' "$(text "$1" "$2")" >&2; exit 2; }
cancel() { printf '\n%s\n' "$(text 'Cancelled. No installation was started.' 'Отменено. Установка не запускалась.')"; exit 3; }
ask() { printf '\n%s ' "$(text "$1" "$2")"; IFS= read -r answer < /dev/tty || cancel; }
yes_answer() { case "$answer" in y|Y|yes|YES|Yes|д|Д|да|ДА|Да) return 0 ;; *) return 1 ;; esac; }
step() { printf '\n%s[%s/6] %s%s\n' "$orange" "$1" "$(text "$2" "$3")" "$reset"; }
ok() { printf '[OK] %s\n' "$(text "$1" "$2")"; }
clean() { tr -cd '\11\40-\176'; }
row() { printf '  %-12s %s\n' "$1" "$(printf '%s' "$2" | clean)"; }

case "${FH_LANG:-}" in en|ru) ;; *) exit 2 ;; esac
[ "${FH_ACCEPTED:-0}" = 1 ] || die 'License agreement not accepted.' 'Лицензионное соглашение не принято.'
case "${FH_STORAGE:-}" in ask|auto|flash|ram) ;; *) exit 2 ;; esac
case "${FH_PROTOCOL:-}" in ask|hy2|vless|wg|all) ;; *) exit 2 ;; esac
case "${FH_AUTO_UPDATE:-}" in ask|0|1) ;; *) exit 2 ;; esac
case "${FH_CHECK_ONLY:-}" in 0|1) ;; *) exit 2 ;; esac
case "${FH_NO_COLOR:-0}" in 0|1) ;; *) exit 2 ;; esac
printf '%s\n' "$FH_RELEASE" | grep -Eq '^v(0|[1-9][0-9]{0,5})(\.(0|[1-9][0-9]{0,5})){2}(-r[1-9][0-9]{0,5})?$' || exit 2
for digest in "$FH_MANIFEST_SHA256" "$FH_INSTALLER_SHA256" "$FH_LICENSE_SHA256"; do
    [ "${#digest}" = 64 ] || exit 2
    case "$digest" in *[!a-f0-9]*) exit 2 ;; esac
done
[ -t 0 ] && [ -t 1 ] && [ -r /dev/tty ] || die 'An interactive SSH terminal is required.' 'Нужен интерактивный SSH-терминал.'
orange='' reset=''
if [ "${FH_NO_COLOR:-0}" = 0 ] && [ "${TERM:-dumb}" != dumb ] && [ -z "${NO_COLOR+x}" ]; then
    orange=$(printf '\033[38;5;208m'); reset=$(printf '\033[0m')
fi
stage=''
cleanup() { [ -z "$stage" ] || rm -rf "$stage"; }
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

step 3 'Check your router' 'Проверка роутера'
[ "$(id -u)" = 0 ] || die 'Connect as root.' 'Подключитесь как root.'
[ -r /etc/openwrt_release ] || die 'This host is not an OpenWrt router.' 'На этом устройстве не обнаружен OpenWrt.'
. /etc/openwrt_release
[ "${DISTRIB_ID:-}" = OpenWrt ] || die 'This host is not an OpenWrt router.' 'На этом устройстве не обнаружен OpenWrt.'
for tool in apk ucode uclient-fetch sha256sum uci sysupgrade; do
    command -v "$tool" >/dev/null 2>&1 || die "Required router tool missing: $tool. Use a supported OpenWrt image." "На роутере отсутствует $tool. Нужна поддерживаемая сборка OpenWrt."
done
[ ! -e /etc/foxhole ] && [ ! -L /etc/foxhole ] || die 'FoxHole is already present. Use FoxHole Settings > Update in the web panel or paired app.' 'FoxHole уже установлен. Используйте Настройки > Обновление в веб-панели или привязанном приложении.'
pending=$(uci changes) || die 'Cannot read router configuration.' 'Не удалось прочитать конфигурацию роутера.'
[ -z "$pending" ] || die 'Commit or revert pending UCI changes before installation.' 'Сохраните или отмените незавершенные изменения UCI перед установкой.'

model=''
if command -v ubus >/dev/null 2>&1 && command -v jsonfilter >/dev/null 2>&1; then
    model=$(ubus call system board 2>/dev/null | jsonfilter -e '@.model' 2>/dev/null) || model=''
fi
if [ -z "$model" ] && [ -r /tmp/sysinfo/model ]; then model=$(cat /tmp/sysinfo/model); fi
arch=$(cat /etc/apk/arch 2>/dev/null) || arch='unknown'
flash=$(df -Pk /overlay 2>/dev/null | awk 'NR==2 {printf "%.1f MiB", $4/1024}') || flash=''
if [ -z "$flash" ]; then flash=$(df -Pk / | awk 'NR==2 {printf "%.1f MiB", $4/1024}'); fi
ram=$(awk '/^MemAvailable:/ {printf "%.1f MiB", $2/1024; found=1} END {if(!found) print "unknown"}' /proc/meminfo)
tmp=$(df -Pk /tmp | awk 'NR==2 {printf "%.1f MiB", $4/1024}')
row 'Router' "${model:-OpenWrt}"
row 'OpenWrt' "${DISTRIB_RELEASE:-unknown}"
row 'Target' "${DISTRIB_TARGET:-unknown}"
row 'Architecture' "$arch"
row 'Kernel' "$(uname -r)"
row 'Free flash' "$flash"
row 'Free RAM' "$ram"
row 'Free /tmp' "$tmp"
ok 'Root access and base prerequisites checked.' 'Доступ root и основные зависимости проверены.'
printf '%s\n' "$(text 'Exact board, firmware and space requirements are checked against the verified release below.' 'Точные требования к модели, прошивке и памяти проверяются по доверенному каталогу релиза ниже.')"

step 4 'Installation options' 'Параметры установки'
if [ "$FH_PROTOCOL" = ask ]; then
    printf '%s\n' "$(text '  1  Hysteria2 [default]' '  1  Hysteria2 [по умолчанию]')" '  2  VLESS' '  3  WireGuard'
    printf '%s\n' "$(text '  4  All available client protocols' '  4  Все доступные клиентские протоколы')"
    while :; do
        ask 'Protocol [1-4, default 1]:' 'Протокол [1-4, по умолчанию 1]:'
        case "$answer" in ''|1) FH_PROTOCOL=hy2; break ;; 2) FH_PROTOCOL=vless; break ;; 3) FH_PROTOCOL=wg; break ;; 4) FH_PROTOCOL=all; break ;; q|Q) cancel ;; esac
    done
fi
if [ "$FH_STORAGE" = ask ]; then
    printf '\n%s\n' "$(text '  1  Auto [default] - use the verified board policy' '  1  Авто [по умолчанию] - по проверенной политике модели')"
    printf '%s\n' "$(text '  2  Flash - persistent engine' '  2  Flash - постоянное хранение ядра')" "$(text '  3  RAM - only when the release supports it' '  3  RAM - только если поддерживается релизом')"
    while :; do
        ask 'Storage [1-3, default 1]:' 'Хранилище [1-3, по умолчанию 1]:'
        case "$answer" in ''|1) FH_STORAGE=auto; break ;; 2) FH_STORAGE=flash; break ;; 3) FH_STORAGE=ram; break ;; q|Q) cancel ;; esac
    done
fi
if [ "$FH_STORAGE" = ram ]; then
    printf '%s\n' "$(text 'RAM mode may download engine files again after reboot. Unsupported boards are refused.' 'В режиме RAM после перезагрузки может потребоваться повторная загрузка ядра. Неподдерживаемые модели будут отклонены.')"
fi
if [ "$FH_AUTO_UPDATE" = ask ]; then
    while :; do
        ask 'Enable verified FoxHole automatic updates? [Y/n]:' 'Включить проверенные автообновления FoxHole? [Д/н]:'
        case "$answer" in ''|y|Y|yes|YES|д|Д|да|ДА) FH_AUTO_UPDATE=1; break ;; n|N|no|NO|н|Н|нет|НЕТ) FH_AUTO_UPDATE=0; break ;; q|Q) cancel ;; esac
    done
fi

step 5 'Verify release and installation plan' 'Проверка релиза и плана установки'
base_url="https://github.com/foxhole-team/foxhole-openwrt-client/releases/download/$FH_RELEASE"
stage=$(mktemp -d /tmp/foxhole-wizard-data.XXXXXX) || die 'Cannot create temporary staging directory.' 'Не удалось создать временный каталог.'
printf '[..] %s %s\n' "$(text 'Downloading verified installer for' 'Загрузка проверенного установщика для')" "$FH_RELEASE"
if ! (ulimit -f 2048; uclient-fetch -q -T 60 -O "$stage/install.sh" "$base_url/install.sh"); then
    die 'Download failed. Check the router Internet connection, DNS and clock.' 'Ошибка загрузки. Проверьте Интернет, DNS и время на роутере.'
fi
[ "$(wc -c < "$stage/install.sh")" -le 1048576 ] || die 'Installer exceeds the download limit.' 'Превышен лимит размера установщика.'
if ! printf '%s  %s\n' "$FH_INSTALLER_SHA256" "$stage/install.sh" | sha256sum -c - >/dev/null 2>&1; then
    die 'Installer SHA-256 mismatch. Nothing was installed.' 'SHA-256 установщика не совпадает. Ничего не установлено.'
fi
ok 'Installer SHA-256 matches the bundled release pin.' 'SHA-256 установщика совпадает с закрепленным релизом.'
# Check the independently pinned hash before execution.
sh "$stage/install.sh" --license > "$stage/license.txt" || die 'Cannot read the verified agreement.' 'Не удалось прочитать проверенное соглашение.'
if ! printf '%s  %s\n' "$FH_LICENSE_SHA256" "$stage/license.txt" | sha256sum -c - >/dev/null 2>&1; then
    die 'The release agreement changed. Use a rebuilt wizard before accepting the new terms.' 'Условия релиза изменились. Используйте обновленный мастер с новым соглашением.'
fi
ok 'The release agreement matches the terms you accepted.' 'Соглашение релиза совпадает с принятыми вами условиями.'
set -- --base-url "$base_url" --manifest-sha256 "$FH_MANIFEST_SHA256" "--$FH_STORAGE" "--$FH_PROTOCOL"
if [ "$FH_AUTO_UPDATE" = 0 ]; then set -- "$@" --no-auto-update; fi
printf '[..] %s\n' "$(text 'Checking signed packages, board, dependencies, kernel ABI and complete memory budget...' 'Проверка подписей пакетов, модели, зависимостей, ABI ядра и полного бюджета памяти...')"
printf '%s\n' "$(text 'This check downloads package data. Upstream diagnostic output follows.' 'Проверка загружает данные пакетов. Ниже вывод штатного установщика.')"
result=0
sh "$stage/install.sh" "$@" < /dev/null || result=$?
if [ "$result" != 0 ]; then
    printf '\n[!!] %s (%s).\n' "$(text 'Preflight failed; installation was not started' 'Проверка не пройдена; установка не запускалась')" "$result" >&2
    # Reserve status 255 for SSH errors in the desktop UI.
    [ "$result" != 255 ] || result=2
    exit "$result"
fi
ok 'Verified installation plan accepted.' 'Проверенный план установки принят.'
if [ "$FH_CHECK_ONLY" = 1 ]; then
    ok 'Check complete. No packages were installed.' 'Проверка завершена. Пакеты не устанавливались.'
    exit 0
fi

step 6 'Ready to install' 'Все готово к установке'
row 'Router' "$FH_HOST"
row 'Release' "$FH_RELEASE"
row 'Protocol' "$FH_PROTOCOL"
row 'Storage' "$FH_STORAGE"
row 'Auto update' "$FH_AUTO_UPDATE"
ask 'Install FoxHole on this router now? [y/N]:' 'Установить FoxHole на этот роутер сейчас? [д/Н]:'
yes_answer || cancel
printf '\n[..] %s\n' "$(text 'Installing. Keep this terminal open and the router powered on.' 'Установка. Не закрывайте терминал и не отключайте питание роутера.')"
result=0
sh "$stage/install.sh" "$@" --apply --accept-license < /dev/null || result=$?
if [ "$result" != 0 ]; then
    printf '\n[!!] %s (%s).\n' "$(text 'Installation did not complete. Keep the diagnostic output and inspect the recovery path printed above' 'Установка не завершена. Сохраните диагностику и проверьте указанный выше путь восстановления')" "$result" >&2
    [ "$result" != 255 ] || result=2
    exit "$result"
fi
printf '\n%s[OK] %s%s\n' "$orange" "$(text 'FoxHole installed successfully.' 'FoxHole успешно установлен.')" "$reset"
printf '%s\n' "$(text 'Open your router LuCI panel, then Services > FoxHole.' 'Откройте LuCI роутера, затем Службы > FoxHole.')"
printf '  http://%s/cgi-bin/luci/\n' "$FH_HOST"
printf '%s\n' "$(text 'Choose a FoxHole PIN and add your VPN profile. Pairing is a separate step.' 'Задайте PIN FoxHole и добавьте VPN-профиль. Привязка приложения выполняется отдельно.')"
