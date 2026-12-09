# Обновление прежней версии с одним сервером 2 до этой. Подключается из stand.sh при UPGRADE=1.
# OLD_SRC: собранный awg-cascade.sh прежней версии, E2E_BIN: панель этой версии.
# Пример: git show v0.8.2:awg-cascade.sh.in >old.in, подставить ключ как build.sh, затем
#   UPGRADE=1 OLD_SRC=/tmp/old/awg-cascade.sh E2E_BIN=$PWD/awg-cascade-panel bash tests/stand.sh
OLD_VER=$(sed -n 's/^VERSION="\(.*\)"$/\1/p' "$OLD_SRC")
echo "--- установка прежней версии ---"
OLD=(ip netns exec entry "$OLD_SRC")
"${OLD[@]}" install --exit-ip $EXIT_WAN --exit-ssh-port 22 --user andrey --endpoint $ENTRY_WAN >"$W/install.log" 2>&1
t "старая установка" test $? -eq 0
t "старая версия" grep -qx "VERSION=\"$OLD_VER\"" "$BIN"
client_up andrey
t "старая: зарубежный через сервер 2" test "$(seen $WORLD_SITE)" = "$EXIT_WAN"
echo "--- обновление новой программой ---"
ip netns exec entry "$SRC" bootstrap --panel "$E2E_BIN" >"$W/upd.log" 2>&1; rc=$?
sed 's/\x1b\[[0-9;]*m//g' "$W/upd.log" | grep -v '│\|──' | tail -15
t "обновление прошло" test $rc -eq 0
t "новая версия" grep -qx "$(grep -m1 '^VERSION=' "$SRC")" "$BIN"
t "сервер стал номером 1" grep -q "EXIT_IP=$EXIT_WAN" "$AWGC_STATE/exits/1.env"
t "активный и основной записаны" bash -c "grep -q '^ACTIVE_EXIT=1' '$AWGC_STATE/cascade.env' && grep -q '^PRIMARY_EXIT=1' '$AWGC_STATE/cascade.env'"
t "настройка туннеля переписана" grep -q 'exits/active' "$AWGC_AWG_DIR/awguplink.conf"
t "старая строка маршрута убрана" bash -c "! grep -q '^PostUp = ip route replace default' '$AWGC_AWG_DIR/awguplink.conf'"
t "после обновления зарубежный через сервер 2" test "$(seen $WORLD_SITE)" = "$EXIT_WAN"
t "российский напрямую" test "$(seen $RU_SITE)" = "$ENTRY_WAN"
t "check проходит" in_ns entry "$BIN" check
in_ns entry awg-quick down awguplink >/dev/null 2>&1; in_ns entry awg-quick up awguplink >/dev/null 2>&1; sleep 3
t "после перезапуска туннеля маршрут на месте" test "$(seen $WORLD_SITE)" = "$EXIT_WAN"
exit2_up
"${ENT[@]}" exit add $EXIT2_WAN --name Финляндия >"$W/a2.log" 2>&1
t "после обновления добавляется второй" test $? -eq 0
"${ENT[@]}" exit use 2 >/dev/null 2>&1
t "и переключение работает" test "$(seen $WORLD_SITE)" = "$EXIT2_WAN"
pkill -f "awg-cascade-panel serve" 2>/dev/null
echo "ИТОГ: пройдено $PASS, не пройдено $FAIL"
[[ $FAIL -eq 0 ]]
