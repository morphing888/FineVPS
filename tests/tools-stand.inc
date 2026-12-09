# Обновление программ обхода: подключается из stand.sh. GitHub заменён сервером в пространстве inet.
echo "--- программы обхода: обновления ---"
. "$HERE/tools-fake.inc"
TJ() { "${ENT[@]}" tools json; }
tj() { TJ | python3 -I -c "import json,sys; d=json.load(sys.stdin); i={x['id']:x for x in d['items']}; $1"; }

"${ENT[@]}" tools check >"$W/tc.log" 2>&1; rc=$?
t "проверка обновлений прошла" test $rc -eq 0
t "найдены последние версии" tj "assert i['zapret2']['latest']=='1.0.9' and i['tpws']['latest']=='72.14' and i['byedpi']['latest']=='17.4' and i['wgcf']['latest']=='2.3.2', i"
t "у установленных видно обновление" tj "assert i['zapret2']['installed']=='1.0.8' and i['zapret2']['newer'] and i['tpws']['newer'] and i['tpws']['installed']=='72.13', i"
t "неустановленная программа не предлагается" tj "assert i['wgcf']['installed']=='' and not i['wgcf']['newer'], i"

"${ENT[@]}" tools update tpws >"$W/tu.log" 2>&1; rc=$?
t "tpws обновлена" bash -c "test $rc -eq 0 && grep -q 'good new tpws' '$AWGC_TOOL_DIR/tpws' && grep -qx 72.14 '$AWGC_TOOL_DIR/tpws.version'"
t "прежняя tpws сохранена рядом" grep -q 'good old tpws' "$AWGC_TOOL_DIR/tpws.prev"
t "повторное обновление: уже последняя" bash -c "ip netns exec entry '$BIN' tools update tpws 2>&1 | grep -q 'установлена последняя версия 72.14'"

"${ENT[@]}" tools update byedpi >"$W/tb.log" 2>&1; rc=$?
t "чужая контрольная сумма: обновление остановлено" bash -c "test $rc -ne 0 && grep -q 'контрольная сумма не совпала' '$W/tb.log'"
t "ByeDPI осталась прежней" grep -q 'good old ciadpi' "$AWGC_TOOL_DIR/ciadpi"
t "в итоге видно, что не обновлено" bash -c "ip netns exec entry '$BIN' tools json | grep -q 'ByeDPI: не обновлена'"

# zapret2 сейчас работает для YouTube: после «сломанной» версии способ проверяется и откатывается.
sed -i 's/^YOUTUBE_MODE=.*/YOUTUBE_MODE=bypass/; s/^YOUTUBE_PRESET=.*/YOUTUBE_PRESET=p1/' "$AWGC_STATE/cascade.env"
t "zapret2 отмечена как работающая" tj "assert i['zapret2']['inUse'] and not i['tpws']['inUse'], i"
export AWGC_TOOLS_PROBE="grep -q good '$ZAPRET_DIR_T/nfq2/nfqws2' && echo '42 1'"
"${ENT[@]}" tools update zapret2 >"$W/tz.log" 2>&1; rc=$?
t "способ перестал работать: прежняя zapret2 вернулась" bash -c "test $rc -ne 0 && grep -qx 1.0.8 '$ZAPRET_DIR_T/.version' && grep -q 'good old nfqws2' '$ZAPRET_DIR_T/nfq2/nfqws2'"
t "откат записан в журнал и итог" bash -c "grep -q 'работает хуже, возвращаю 1.0.8' '$W/tz.log' && ip netns exec entry '$BIN' tools json | grep -q 'возвращена прежняя версия'"
t "настройки способа после отката на месте" grep -qx -- '--keep-me' "$ZAPRET_DIR_T/awgc/nfqws2.conf"
export AWGC_TOOLS_PROBE="echo '42 1'"
"${ENT[@]}" tools update zapret2 --start >/dev/null 2>&1
for i in $(seq 40); do TJ | grep -q '"state":"running"' || break; sleep 0.5; done
t "обновление в фоне закончилось" bash -c "ip netns exec entry '$BIN' tools json | grep -q '\"job\":{\"state\":\"done\",\"result\":\"ok\"}'"
t "zapret2 обновлена" bash -c "grep -qx 1.0.9 '$ZAPRET_DIR_T/.version' && grep -q 'new nfqws2' '$ZAPRET_DIR_T/nfq2/nfqws2'"
t "настройки способа перенесены в новую версию" grep -qx -- '--keep-me' "$ZAPRET_DIR_T/awgc/nfqws2.conf"
t "журнал фонового обновления записан" grep -q 'zapret2 (nfqws2) обновлена: 1.0.8 → 1.0.9' "$AWGC_STATE/tools/job.log"
t "неизвестная программа отклонена" bash -c "! ip netns exec entry '$BIN' tools update bash >/dev/null 2>&1"

unset AWGC_TOOLS_PROBE
sed -i 's/^YOUTUBE_MODE=.*/YOUTUBE_MODE=exit/' "$AWGC_STATE/cascade.env"
pkill -f 'http.server 8001 --bind 77.88.8.8'
if (( own_panel )); then rm -f "$PANEL_T"; fi
unset AWGC_GH_API AWGC_TOOL_DIR
