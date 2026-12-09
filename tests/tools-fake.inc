# Поддельный GitHub с выпусками программ обхода и их «старые» версии на сервере 1.
# Подключается из tools-stand.inc и panel-stand.inc. Сервер: 77.88.8.8:8001 в пространстве inet.
GH=$W/gh
export AWGC_GH_API=http://77.88.8.8:8001 AWGC_TOOL_DIR=$W/tools
PANEL_T=/usr/local/sbin/awg-cascade-panel
own_panel=0
if [[ ! -x $PANEL_T ]]; then install -m 755 "$HERE/../awg-cascade-panel" "$PANEL_T"; own_panel=1; fi

# Установленные «старые» версии. Строка good в программе означает, что способ с ней работает.
mkdir -p "$AWGC_TOOL_DIR" "$ZAPRET_DIR_T/nfq2" "$ZAPRET_DIR_T/awgc"
printf '#!/bin/sh\n# good old tpws\n' >"$AWGC_TOOL_DIR/tpws"
printf '#!/bin/sh\n# good old ciadpi\n' >"$AWGC_TOOL_DIR/ciadpi"
chmod 755 "$AWGC_TOOL_DIR/tpws" "$AWGC_TOOL_DIR/ciadpi"
printf '#!/bin/sh\n# good old nfqws2\n' >"$ZAPRET_DIR_T/nfq2/nfqws2"; chmod 755 "$ZAPRET_DIR_T/nfq2/nfqws2"
printf '1.0.8\n' >"$ZAPRET_DIR_T/.version"
printf -- '--keep-me\n' >"$ZAPRET_DIR_T/awgc/nfqws2.conf"

# Новые выпуски. В zapret2 1.0.9 нет строки good: со «сломанной» версией способ перестаёт работать.
mk() { rm -rf "$W/mk"; mkdir -p "$W/mk/$1"; }
mk zapret2-v1.0.9/nfq2; printf '#!/bin/sh\n# new nfqws2\n' >"$W/mk/zapret2-v1.0.9/nfq2/nfqws2"; chmod 755 "$W/mk/zapret2-v1.0.9/nfq2/nfqws2"
mkdir -p "$GH/dl"; tar -czf "$GH/dl/zapret2-v1.0.9.tar.gz" -C "$W/mk" zapret2-v1.0.9
mk zapret-v72.14/binaries/linux-x86_64; printf '#!/bin/sh\n# good new tpws\n' >"$W/mk/zapret-v72.14/binaries/linux-x86_64/tpws"
tar -czf "$GH/dl/zapret-v72.14.tar.gz" -C "$W/mk" zapret-v72.14
mk .; printf '#!/bin/sh\n# good new ciadpi\n' >"$W/mk/ciadpi-x86_64"; tar -czf "$GH/dl/byedpi-17.4-x86_64.tar.gz" -C "$W/mk" ciadpi-x86_64
printf '#!/bin/sh\n# wgcf\n' >"$GH/dl/wgcf_2.3.2_linux_amd64"
rel() { # репозиторий тег файл [сумма]
    local sum=${4:-$(sha256sum "$GH/dl/$3" | cut -d' ' -f1)}
    mkdir -p "$GH/repos/$1/releases"
    printf '{"tag_name":"%s","assets":[{"name":"%s.zip","browser_download_url":"%s/dl/x","digest":"sha256:%s"},{"name":"%s","browser_download_url":"%s/dl/%s","digest":"sha256:%s"}]}' \
        "$2" "$3" "$AWGC_GH_API" "$sum" "$3" "$AWGC_GH_API" "$3" "$sum" >"$GH/repos/$1/releases/latest"
}
rel bol-van/zapret2 v1.0.9 zapret2-v1.0.9.tar.gz
rel bol-van/zapret v72.14 zapret-v72.14.tar.gz
rel hufrea/byedpi v0.17.4 byedpi-17.4-x86_64.tar.gz "$(printf 0%.0s {1..64})" # сумма не сходится
rel ViRb3/wgcf v2.3.2 wgcf_2.3.2_linux_amd64
in_ns inet python3 -I -m http.server 8001 --bind 77.88.8.8 --directory "$GH" >/dev/null 2>&1 &
sleep 1
