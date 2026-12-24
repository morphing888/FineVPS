# Обслуживание серверов: проверка обновлений, перезагрузка, перезапуск, установка обновлений.
# Вместо apt и перезагрузки — заглушки AWGC_SYS_*; на сервер 2 они уходят по SSH текстом скрипта.
echo "--- обслуживание серверов ---"
client_up andrey
M=$W/sys-marks
rm -f "$M"
side="if ip link show awgexit >/dev/null 2>&1; then w=exit; else w=entry; fi"
sysj() { "$BIN" system json | python3 -I -c "import json,sys; d=json.load(sys.stdin); $1"; }

AWGC_SYS_INFO='echo "3 1 1"' "${ENT[@]}" system check >"$W/sys-check.log" 2>&1
t "проверка прошла по всем серверам" sysj "assert [s['target'] for s in d['servers']]==['entry','1','2'], d"
t "сведения о сервере 1" sysj "s=d['servers'][0]; assert s['label']=='Сервер 1' and s['updates']==3 and s['security']==1 and s['reboot'] and s['checked']>0 and not s['error'], s"
t "сведения о сервере 2 по SSH" sysj "s=d['servers'][1]; assert s['label']=='Германия' and s['updates']==3 and s['active'], s"

AWGC_SYS_INFO='echo мусор' "${ENT[@]}" system check >/dev/null 2>&1
t "непонятный ответ: «не удалось проверить»" sysj "s=d['servers'][2]; assert s['updates']==-1 and s['error'], s"
AWGC_SYS_INFO='echo "0 0 1"' "${ENT[@]}" system check >/dev/null 2>&1

AWGC_SYS_REBOOT="$side; echo reboot-\$w >>'$M'" "${ENT[@]}" system reboot 2 >/dev/null 2>&1; rc=$?
t "перезагрузка сервера 2 выполнена на нём" bash -c "test $rc -eq 0 && grep -qx reboot-exit '$M'"
t "метка «нужна перезагрузка» снята" sysj "s=d['servers'][2]; assert not s['reboot'] and s['updates']==0, s"
t "перезагрузка записана в журнал" grep -q 'перезагружается по команде из панели' "$AWGC_STATE/exits/events.log"
AWGC_SYS_REBOOT="$side; echo reboot-\$w >>'$M'" "${ENT[@]}" system reboot entry >/dev/null 2>&1
t "перезагрузка сервера 1 выполнена на нём" grep -qx reboot-entry "$M"
t "неизвестный сервер отклонён" bash -c "! ip netns exec entry '$BIN' system reboot 9 >/dev/null 2>&1 && ! ip netns exec entry '$BIN' system reboot 'entry;id' >/dev/null 2>&1"

AWGC_SYS_EXIT_RESTART="$side; echo restart-\$w >>'$M'" "${ENT[@]}" system restart 1 >/dev/null 2>&1
t "перезапуск туннеля на сервере 2" grep -qx restart-exit "$M"
"${ENT[@]}" system restart entry >"$W/sys-restart.log" 2>&1; rc=$?
t "перезапуск каскада на сервере 1" test $rc -eq 0
for i in $(seq 15); do [[ $(seen $WORLD_SITE) == "$EXIT_WAN" ]] && break; sleep 1; done # клиент заново договаривается с туннелем
t "после перезапуска трафик идёт через сервер 2" test "$(seen $WORLD_SITE)" = "$EXIT_WAN"
t "после перезапуска проверка проходит" in_ns entry "$BIN" check

AWGC_SYS_UPGRADE="$side; echo upgrade-\$w >>'$M'" AWGC_SYS_INFO='echo "0 0 0"' "${ENT[@]}" system upgrade 1 --start >/dev/null 2>&1
for i in $(seq 40); do sysj "assert d['job']['state']!='running'" 2>/dev/null && break; sleep 0.5; done
t "обновления установлены на сервере 2" grep -qx upgrade-exit "$M"
t "итог установки в панели" sysj "j=d['job']; assert j['state']=='done' and j['action']=='upgrade' and j['target']=='1' and j['result']=='ok', j"
t "после установки сведения обновлены" sysj "s=d['servers'][1]; assert s['updates']==0, s"
AWGC_SYS_UPGRADE='exit 3' AWGC_SYS_INFO='echo "2 0 0"' "${ENT[@]}" system upgrade entry --start >/dev/null 2>&1
for i in $(seq 40); do sysj "assert d['job']['state']!='running'" 2>/dev/null && break; sleep 0.5; done
t "неудачная установка видна в панели" sysj "j=d['job']; assert j['state']=='done' and 'не полностью' in j['result'], j"
t "журнал установки сохранён" test -s "$AWGC_STATE/system/job.log"
AWGC_SYS_INFO='echo "0 0 0"' "${ENT[@]}" system check --start >/dev/null 2>&1
for i in $(seq 40); do sysj "assert d['job']['state']!='running'" 2>/dev/null && break; sleep 0.5; done
t "проверка в фоне" sysj "j=d['job']; assert j['state']=='done' and j['action']=='check', j"
client_down
