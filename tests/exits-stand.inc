# Несколько выходных серверов: добавление, переключение, автопереключение, удаление.
# Подключается из stand.sh. Второй выходной сервер: пространство exit2.
echo "--- несколько выходных серверов ---"
exit2_up
client_up andrey
active_if() { cat "$AWGC_STATE/exits/active"; }

# Установка прежней версии: файлов списка нет, сервер 2 описан строками EXIT_* в cascade.env.
rm -rf "${AWGC_STATE:?}/exits"
sed -i '/^\(ACTIVE_EXIT\|PRIMARY_EXIT\|AUTO_FAILOVER\)=/d' "$AWGC_STATE/cascade.env"
"${ENT[@]}" exit list >"$W/ex.log" 2>&1
t "прежняя установка: сервер 2 стал первым в списке" grep -q "^ 1  $EXIT_WAN  $EXIT_WAN  через него идёт трафик, основной, на связи" "$W/ex.log"
t "прежняя установка: активный туннель записан" test "$(active_if)" = awguplink
t "прежняя установка: строки для отката на месте" grep -q "^EXIT_IP=$EXIT_WAN" "$AWGC_STATE/cascade.env"
t "маршрут в туннеле ставится только для активного" grep -q 'PostUp = \[ "$(cat .*exits/active 2>/dev/null)" != %i \]' "$AWGC_AWG_DIR/awguplink.conf"

"${ENT[@]}" exit add $EXIT2_WAN --name "Резерв" >"$W/add2.log" 2>&1; rc=$?
tail -4 "$W/add2.log" | sed 's/\x1b\[[0-9;]*m//g'
t "второй сервер добавлен" test $rc -eq 0
t "у второго сервера свой туннель" in_ns entry ip link show awgup2
t "у второго сервера своя сеть" grep -q 'Address = 10.87.3.2/24' "$AWGC_AWG_DIR/awgup2.conf"
t "после добавления трафик идёт как раньше" test "$(seen $WORLD_SITE)" = "$EXIT_WAN"
t "список показывает двоих" test "$("${ENT[@]}" exit list | grep -c '^ [12]  ')" -eq 2
t "второй сервер на связи" bash -c "'$BIN' exit list | grep -q '^ 2  Резерв  $EXIT2_WAN  на связи'"
t "тот же сервер второй раз не добавляется" bash -c "! ip netns exec entry '$BIN' exit add $EXIT2_WAN >/dev/null 2>&1"
t "сервер 1 не добавляется как выходной" bash -c "! ip netns exec entry '$BIN' exit add $ENTRY_WAN >/dev/null 2>&1"
t "неверный адрес отклонён" bash -c "! ip netns exec entry '$BIN' exit add 1.2.3 >/dev/null 2>&1"

# Неудачное добавление: на адресе нет SSH. Следов на сервере 1 не остаётся.
"${ENT[@]}" exit add 198.18.9.9 >"$W/addbad.log" 2>&1; rc=$?
t "недоступный сервер не добавлен" test $rc -ne 0
t "причина: сервер не отвечает" grep -q 'не отвечает на порту 22 с сервера 1' "$W/addbad.log"
"${ENT[@]}" exit add $RU_SITE >"$W/addref.log" 2>&1
t "причина: порт SSH закрыт" grep -q "на сервере $RU_SITE порт 22 закрыт" "$W/addref.log"
t "после неудачи в списке по-прежнему двое" test "$(ls "$AWGC_STATE"/exits/*.env | wc -l)" -eq 2
t "после неудачи ключей третьего нет" test ! -e "$AWGC_STATE/keys/exit3"

a=$(count)
"${ENT[@]}" exit use 2 >/dev/null 2>&1; rc=$?
t "переключение на второй сервер" test $rc -eq 0
t "зарубежный сайт видит второй сервер" test "$(seen $WORLD_SITE)" = "$EXIT2_WAN"
t "российский сайт по-прежнему видит сервер 1" test "$(seen $RU_SITE)" = "$ENTRY_WAN"
t "проверка check проходит на втором" in_ns entry "$BIN" check
t "второй стал основным" grep -q '^PRIMARY_EXIT=2' "$AWGC_STATE/cascade.env"
"${ENT[@]}" exit use 1 >/dev/null 2>&1
t "обратное переключение" test "$(seen $WORLD_SITE)" = "$EXIT_WAN"
t "переключения не размножают правила" test "$a" = "$(count)"

"${ENT[@]}" exit use 2 >/dev/null 2>&1
in_ns entry awg-quick down awgup2 >/dev/null 2>&1
t "активный туннель упал: утечки нет" test -z "$(seen $WORLD_SITE)"
in_ns entry awg-quick up awgup2 >/dev/null 2>&1; sleep 3
t "туннель поднялся: маршрут вернулся сам" test "$(seen $WORLD_SITE)" = "$EXIT2_WAN"
in_ns entry awg-quick down awguplink >/dev/null 2>&1
in_ns entry awg-quick up awguplink >/dev/null 2>&1; sleep 1
t "подъём запасного туннеля не уводит трафик" test "$(seen $WORLD_SITE)" = "$EXIT2_WAN"
t "переключение на неотвечающий сервер без --force отклонено" bash -c "
    ip netns exec exit iptables -I INPUT -p udp --dport $(. "$AWGC_STATE/exits/1.env"; echo "$EXIT_PORT") -j DROP
    ! ip netns exec entry '$BIN' exit use 1 >/dev/null 2>&1; rc=\$?
    ip netns exec exit iptables -D INPUT -p udp --dport $(. "$AWGC_STATE/exits/1.env"; echo "$EXIT_PORT") -j DROP
    exit \$rc"
"${ENT[@]}" exit use 1 >/dev/null 2>&1

echo "--- автопереключение ---"
P1=$(. "$AWGC_STATE/exits/1.env"; echo "$EXIT_PORT")
"${ENT[@]}" exit watch >/dev/null 2>&1
t "выключенное автопереключение ничего не делает" test "$(active_if)" = awguplink
"${ENT[@]}" exit auto on >/dev/null 2>&1
t "автопереключение включено" grep -q '^AUTO_FAILOVER=1' "$AWGC_STATE/cascade.env"
in_ns exit iptables -I INPUT -p udp --dport "$P1" -j DROP
"${ENT[@]}" exit watch >/dev/null 2>&1
t "один пропуск ответа ещё не переключает" test "$(active_if)" = awguplink
t "пока не переключилось, трафик не утекает" test -z "$(seen $WORLD_SITE)"
"${ENT[@]}" exit watch >/dev/null 2>&1
t "второй пропуск: трафик переключён на резерв" test "$(active_if)" = awgup2
t "зарубежный сайт видит резерв" test "$(seen $WORLD_SITE)" = "$EXIT2_WAN"
t "основным остался первый" grep -q '^PRIMARY_EXIT=1' "$AWGC_STATE/cascade.env"
t "переключение записано в журнал" grep -q "не отвечает: трафик переключён на «Резерв»" "$AWGC_STATE/exits/events.log"
in_ns exit iptables -D INPUT -p udp --dport "$P1" -j DROP
back() { local i; for i in $(seq 1 12); do "${ENT[@]}" exit watch >/dev/null 2>&1; [ "$(active_if)" = awguplink ] && return 0; sleep 1; done; return 1; }
t "основной ответил: трафик вернулся на него" back
t "зарубежный сайт снова видит первый" test "$(seen $WORLD_SITE)" = "$EXIT_WAN"
t "возврат записан в журнал" grep -q "снова отвечает: трафик вернулся на него" "$AWGC_STATE/exits/events.log"
"${ENT[@]}" exit auto off >/dev/null 2>&1

echo "--- переименование и удаление ---"
"${ENT[@]}" exit rename 2 "Финляндия, Хельсинки" >/dev/null 2>&1
t "переименование" grep -qx "Финляндия, Хельсинки" "$AWGC_STATE/exits/2.label"
t "пустое название отклонено" bash -c "! ip netns exec entry '$BIN' exit rename 2 '   ' >/dev/null 2>&1"
"${ENT[@]}" exit del 1 >"$W/del1.log" 2>&1; rc=$?
t "активный основной сервер удалён" test $rc -eq 0
t "трафик ушёл на оставшийся" test "$(seen $WORLD_SITE)" = "$EXIT2_WAN"
t "оставшийся стал основным" grep -q '^PRIMARY_EXIT=2' "$AWGC_STATE/cascade.env"
t "туннель удалённого снят на сервере 1" bash -c "! ip netns exec entry ip link show awguplink >/dev/null 2>&1"
t "туннель снят на самом удалённом сервере" bash -c "! ip netns exec exit ip link show awgexit >/dev/null 2>&1"
t "ключи удалённого убраны" test ! -e "$AWGC_STATE/keys/entry.key"
t "вход сервера 1 на удалённый закрыт" bash -c "! grep -q ' awg-cascade\$' /root/.ssh/authorized_keys"
t "последний сервер не удаляется" bash -c "! ip netns exec entry '$BIN' exit del 2 >/dev/null 2>&1"
t "проверка check проходит с одним вторым" in_ns entry "$BIN" check

"${ENT[@]}" exit add $EXIT_WAN --name "Германия" >"$W/add1.log" 2>&1; rc=$?
t "сервер добавлен снова и получил свободный номер 1" test $rc -eq 0 -a -f "$AWGC_STATE/exits/1.env"
"${ENT[@]}" exit use 1 >/dev/null 2>&1
t "через снова добавленный сервер трафик идёт" test "$(seen $WORLD_SITE)" = "$EXIT_WAN"
t "проверка check проходит" in_ns entry "$BIN" check
client_down
