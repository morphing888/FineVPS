# Маршруты сервисов: подключается из stand.sh после проверок YouTube.
echo "--- маршруты ---"
STEAM_IP=203.0.113.10 TG_IP=198.51.100.7 DISC_IP=192.0.2.50 GOO_IP=192.0.2.60
C="$AWGC_STATE/routes/cache"
dns_q() { in_ns client dig +short +time=2 +tries=1 @1.1.1.1 "$1" A 2>/dev/null | tail -1; }
E="ip netns exec entry $BIN" # для проверок внутри bash -c
"${ENT[@]}" youtube exit >/dev/null 2>&1 # YouTube через сервер 2: так видно, что Google его не забирает
client_up andrey
t "до настройки Steam через сервер 2" test "$(seen $STEAM_IP)" = "$EXIT_WAN"
t "сервер имён работает и без маршрутов по доменам" bash -c "$E route json | grep -q '\"dns\":true'"

"${ENT[@]}" route set steam 1 >"$W/r1.log" 2>&1; rc=$?
t "Steam: сервер 1 включается" test $rc -eq 0
t "Steam идёт с сервера 1" test "$(seen $STEAM_IP)" = "$ENTRY_WAN"
t "сети Steam из RIPEstat" grep -qx 203.0.113.0/24 "$C/steam.nets"
t "IPv6 и мусор из RIPEstat пропущены" bash -c "! grep -qE ':|999' '$C/steam.nets'"
t "домены Steam из v2fly, поддомены входят в домен выше" bash -c "grep -qx steampowered.com '$C/steam.domains' && ! grep -qx store.steampowered.com '$C/steam.domains' && grep -qx steamcommunity.com '$C/steam.domains' && ! grep -q bad '$C/steam.domains'"
t "для доменов включился сервер имён" bash -c "$E route json | grep -q '\"dns\":true'"
t "российские сайты как прежде" test "$(seen $RU_SITE)" = "$ENTRY_WAN"
t "зарубежные сайты как прежде" test "$(seen $WORLD_SITE)" = "$EXIT_WAN"
t "YouTube через сервер 2 при сервере имён" test "$(dns_q www.youtube.com >/dev/null; seen $YT_SITE)" = "$EXIT_WAN"

fails=0
for i in 1 2 3 4 5 6; do "${ENT[@]}" check >/dev/null 2>&1 || fails=$((fails + 1)); done
t "проверка каскада с сервером имён проходит 6 раз из 6" test $fails -eq 0
"${ENT[@]}" route set telegram 1 >"$W/r2.log" 2>&1; rc=$?
t "Telegram: сеть из второго источника, домены из запасного списка" bash -c "test $rc -eq 0 && grep -qx 198.51.100.0/24 '$C/telegram.nets' && grep -qx telegram.org '$C/telegram.domains'"
t "Telegram: про недоступный источник сказано" grep -q 'источник списков не ответил' "$W/r2.log"
t "Telegram: в панели видна ошибка источника" bash -c "$E route json | python3 -I -c 'import json,sys; d=json.load(sys.stdin); s=[x for x in d[\"services\"] if x[\"id\"]==\"telegram\"][0]; sys.exit(0 if s[\"error\"] and s[\"target\"]==\"1\" else 1)'"
t "Telegram идёт с сервера 1" test "$(seen $TG_IP)" = "$ENTRY_WAN"

"${ENT[@]}" route set discord 1 >/dev/null 2>&1
t "Discord: вложенный список v2fly разобран" bash -c "grep -qx discordapp.net '$C/discord.domains' && grep -qx gateway.discord.gg '$C/discord.domains' && ! grep -q disc$ '$C/discord.domains'"
t "Discord до запроса имени через сервер 2" test "$(seen $DISC_IP)" = "$EXIT_WAN"
t "имя discord.com отвечает" test "$(dns_q discord.com)" = "$DISC_IP"
t "Discord после запроса имени с сервера 1" test "$(seen $DISC_IP)" = "$ENTRY_WAN"

"${ENT[@]}" route set google 1 >/dev/null 2>&1
t "Google: домены YouTube исключены" bash -c "grep -qx google.com '$C/google.domains' && ! grep -q youtube '$C/google.domains'"
dns_q google.com >/dev/null; dns_q www.youtube.com >/dev/null
t "Google идёт с сервера 1" test "$(seen $GOO_IP)" = "$ENTRY_WAN"
t "YouTube всё равно через сервер 2" test "$(seen $YT_SITE)" = "$EXIT_WAN"

"${ENT[@]}" route add $STEAM_IP 2 >/dev/null 2>&1; rc=$?
t "своё правило для адреса" test $rc -eq 0
t "своё правило важнее сервиса" test "$(seen $STEAM_IP)" = "$EXIT_WAN"
"${ENT[@]}" route add 'HTTPS://Example.org/path?x=1' 1 >/dev/null 2>&1; rc=$?
t "адрес сайта из ссылки приведён к домену" bash -c "test $rc -eq 0 && grep -qx '1 example.org' '$AWGC_STATE/routes/custom'"
dns_q example.org >/dev/null
t "своё правило по домену: с сервера 1" test "$(seen $WORLD_SITE)" = "$ENTRY_WAN"
t "своё правило для 77.88.8.8 на сервер 2" bash -c "$E route add 77.88.8.8 2 >/dev/null 2>&1"
t "российский адрес по правилу через сервер 2" test "$(seen $RU_SITE)" = "$EXIT_WAN"
for bad in '1.2.3.0/4' 'bad_domain' '300.1.1.1' '-rf'; do
    t "отклонено: $bad" bash -c "! $E route add '$bad' 1 >/dev/null 2>&1"
done
t "точка вместо косой черты: понятная ошибка" bash -c "$E route add 142.250.0.0.15 1 2>&1 | grep -q 'нужна косая черта: 142.250.0.0/15'"
t "слишком широкая подсеть: понятная ошибка" bash -c "$E route add 1.2.3.0/4 1 2>&1 | grep -q 'слишком широкая'"
t "неизвестный сервис отклонён" bash -c "! $E route set nosuch 1 >/dev/null 2>&1"
"${ENT[@]}" route check example.org >"$W/rc.json" 2>&1
t "проверка: сайт по своему правилу" python3 -I -c "import json,sys; d=json.load(open('$W/rc.json')); r=d['results'][0]; sys.exit(0 if r['ip']=='$WORLD_SITE' and r['target']=='1' and r['reason']=='своё правило' else 1)"
t "проверка: Steam по сети" bash -c "$E route check 203.0.113.99 | grep -q '\"target\":\"1\",\"reason\":\"Steam\"'"
t "проверка: российская сеть" bash -c "$E route check 77.88.1.1 | grep -q 'российская сеть'"
t "проверка: остальные адреса" bash -c "$E route check 9.9.9.9 | grep -q '\"target\":\"2\",\"reason\":\"остальные адреса\"'"
t "проверка: YouTube" bash -c "$E route check $YT_SITE | grep -q '\"reason\":\"YouTube\"'"
t "список маршрутов: правильный JSON" bash -c "$E route json | python3 -I -m json.tool >/dev/null"
# Списки для роутеров Keenetic: YouTube, выбранный Steam и Instagram, которого нет в каскаде.
printf 'instagram.com\nfull:www.instagram.com\ncdninstagram.com\n' >"$W/v2fly/instagram"
"${ENT[@]}" route export youtube steam instagram >"$W/export.json" 2>"$W/export.err"; rc=$?
t "списки для роутеров" python3 -I -c "
import json, sys
d = {s['id']: s for s in json.load(open('$W/export.json'))['services']}
y, st, ig = d['youtube'], d['steam'], d['instagram']
ok = $rc == 0 and list(d) == ['youtube', 'steam', 'instagram']
ok = ok and 'youtube.com' in y['domains'] and 'googlevideo.com' in y['domains'] and len(y['domains']) < 20
ok = ok and st['nets'] == ['203.0.113.0/24'] and 'steampowered.com' in st['domains'] and 'store.steampowered.com' not in st['domains']
ok = ok and 'instagram.com' in ig['domains'] and 'www.instagram.com' not in ig['domains'] and 'fbcdn.net' in ig['domains']
sys.exit(0 if ok else 1)"
t "Instagram для роутера не включает его в каскаде" bash -c "$E route json | python3 -I -c 'import json,sys; s=[x for x in json.load(sys.stdin)[\"services\"] if x[\"id\"]==\"instagram\"][0]; sys.exit(0 if s[\"target\"]==\"auto\" else 1)'"
t "неизвестный сервис для роутера отклонён" bash -c "! $E route export youtube nosuch >/dev/null 2>&1"

# Редактируемый каталог: сервисы из наборов geosite/geoip.
NF_IP=192.0.2.200
svc() { python3 -I -c "import json,sys; d=json.load(sys.stdin); s=[x for x in d['services'] if x['id']=='$1']; print(json.dumps(s[0]) if s else '')"; }
t "до добавления Netflix идёт через сервер 2" test "$(seen $NF_IP)" = "$EXIT_WAN"
"${ENT[@]}" route svc-save netflix "Netflix" "Фильмы и сериалы" "site:runetfreedom:netflix ip:runetfreedom:netflix" "" "nf.example https://Www.Extra.example/path 198.18.9.0/24" >"$W/svc1.log" 2>&1; rc=$?
t "сервис из наборов добавлен" test $rc -eq 0
"${ENT[@]}" route json >"$W/rj.json"
t "сервис в каталоге: домены, сети и источники" python3 -I -c "
import json, sys
d = json.load(open('$W/rj.json'))
s = [x for x in d['services'] if x['id'] == 'netflix'][0]
ok = d['customCatalog'] and s['name'] == 'Netflix' and s['domains'] == 4 and s['nets'] == 2 and s['target'] == 'auto'
ok = ok and s['sources'] == 'site:runetfreedom:netflix ip:runetfreedom:netflix' and s['extra'] == 'nf.example www.extra.example 198.18.9.0/24'
ok = ok and not s['error'] and any(g['source'] == 'runetfreedom' and g['kind'] == 'site' and g['updated'] > 0 for g in d['geo'])
sys.exit(0 if ok else 1)"
t "ключевые слова, шаблоны и IPv6 из наборов пропущены" bash -c "! grep -qE 'netflix\$|nf\[|:' '$C/netflix.nets' && grep -qx 192.0.2.128/25 '$C/netflix.nets' && ! grep -q '\^' '$C/netflix.domains'"
"${ENT[@]}" route set netflix 1 >/dev/null 2>&1
t "Netflix через сервер 1 по сети из geoip" test "$(seen $NF_IP)" = "$ENTRY_WAN"
t "домены Netflix попали в сервер имён" grep -q 'ipset=/netflix.com/awgc_s_netflixd' "$AWGC_STATE/youtube/dnsmasq.conf"
"${ENT[@]}" route export netflix >"$W/nfx.json" 2>/dev/null
t "свой сервис доступен роутерам" python3 -I -c "import json,sys; s=json.load(open('$W/nfx.json'))['services'][0]; sys.exit(0 if 'netflix.com' in s['domains'] and '192.0.2.128/25' in s['nets'] else 1)"

"${ENT[@]}" route svc-save rkn "Список РКН" "Всё заблокированное в России" "site:runetfreedom:ru-blocked ip:runetfreedom:ru-blocked" "" "" >/dev/null 2>&1
"${ENT[@]}" route set rkn 2 >/dev/null 2>&1; rc=$?
t "большой список: 70 тысяч сетей в наборе адресов" bash -c "test $rc -eq 0 && in_ns() { ip netns exec \$1 \${@:2}; }; ip netns exec entry ipset list awgc_s_rknn -t | grep -q 'entries: 70000'"
t "большой список: Netflix по-прежнему через сервер 1" test "$(seen $NF_IP)" = "$ENTRY_WAN"

"${ENT[@]}" route svc-save steam "Steam и Valve" "Игры" "steam" "AS32590" "valvesoftware.com" >/dev/null 2>&1; rc=$?
t "встроенный сервис можно изменить" bash -c "test $rc -eq 0 && $E route json | grep -q '\"name\":\"Steam и Valve\"'"
# Steam здесь перекрыт своим правилом для его адреса, поэтому проверяется набор адресов сервиса.
t "изменённый Steam по-прежнему через сервер 1" bash -c "ip netns exec entry ipset test awgc_s_steamn $STEAM_IP 2>/dev/null && $E route json | grep -q '\"id\":\"steam\",[^}]*\"target\":\"1\"'"
"${ENT[@]}" route svc-save broken "Сломанный" "" "site:loyalsoldier:netflix" "" "x.example" >"$W/svc2.log" 2>&1; rc=$?
t "набор не скачался: сервис сохранён, ошибка видна" bash -c "test $rc -eq 0 && grep -q 'источник списков не ответил' '$W/svc2.log' && $E route json | grep -q '\"id\":\"broken\".*\"error\":true'"
for bad in "youtube|YT||youtube||" "x|Икс||youtube||" "bad1|A|B|C|D|E||" "bad2|Имя|опис|site:evil:x||" "bad3|Имя||v2fly:../etc||" "bad4|Им\"я||steam||" "bad5|Имя||||" "bad6|Имя|||AS12x|" "bad7|Имя||||300.1.1.1"; do
    IFS='|' read -r i n d sr as ex _ <<<"$bad"
    if "${ENT[@]}" route svc-save "$i" "$n" "$d" "$sr" "$as" "$ex" >/dev/null 2>&1; then echo "  принято: $bad"; BADOK=1; fi
done
t "неверные сервисы отклонены" test -z "${BADOK:-}"
"${ENT[@]}" route svc-del netflix >/dev/null 2>&1; rc=$?
t "сервис удалён: Netflix снова через сервер 2" bash -c "test $rc -eq 0 && test \"\$(ip netns exec client curl -s --max-time 5 http://$NF_IP:8080/)\" = $EXIT_WAN"
t "удалённый сервис: набор адресов убран" bash -c "! ip netns exec entry ipset list awgc_s_netflixn -n >/dev/null 2>&1 && test -z \"\$($E route json | svc_netflix=1 python3 -I -c 'import json,sys; print([x for x in json.load(sys.stdin)[\"services\"] if x[\"id\"]==\"netflix\"] or \"\")')\""
"${ENT[@]}" route geo-fetch runetfreedom >"$W/gf.log" 2>&1; rc=$?
t "наборы скачиваются по команде" bash -c "test $rc -eq 0 && grep -q 'RuNet Freedom: site' '$W/gf.log'"
"${ENT[@]}" route catalog-reset >/dev/null 2>&1; rc=$?
t "стандартные сервисы вернулись" bash -c "test $rc -eq 0 && $E route json | python3 -I -c 'import json,sys; d=json.load(sys.stdin); ids=[x[\"id\"] for x in d[\"services\"]]; st=[x for x in d[\"services\"] if x[\"id\"]==\"steam\"][0]; sys.exit(0 if not d[\"customCatalog\"] and \"rkn\" not in ids and \"broken\" not in ids and st[\"name\"]==\"Steam\" and st[\"target\"]==\"1\" else 1)'"
t "после возврата стандартных Steam через сервер 1" bash -c "ip netns exec entry ipset test awgc_s_steamn $STEAM_IP 2>/dev/null && ip netns exec entry iptables -t mangle -C AWGC_PRE -i awgclients -m set --match-set awgc_s_steamn dst -j RETURN"
"${ENT[@]}" routing >/dev/null 2>&1
t "после routing правила на месте" test "$(seen $TG_IP)" = "$ENTRY_WAN"
AWGC_RIPE_URL="file:///nonexistent/@ASN@" AWGC_V2FLY_URL="file:///nonexistent" "${ENT[@]}" route update >/dev/null 2>&1
t "источники не ответили: прежние списки остались" bash -c "grep -qx 203.0.113.0/24 '$C/steam.nets' && grep -qx steampowered.com '$C/steam.domains'"
t "источники не ответили: Telegram работает" test "$(seen $TG_IP)" = "$ENTRY_WAN"
"${ENT[@]}" route del example.org >/dev/null 2>&1
dns_q example.org >/dev/null
t "удалённое правило по домену больше не действует" test "$(seen $WORLD_SITE)" = "$EXIT_WAN"
t "нет такого правила: понятная ошибка" bash -c "$E route del example.org 2>&1 | grep -q 'такого правила нет'"
for r in $STEAM_IP 77.88.8.8; do "${ENT[@]}" route del $r >/dev/null 2>&1; done
for s in steam telegram discord google; do "${ENT[@]}" route set $s auto >/dev/null 2>&1; done
t "всё как обычно: Steam через сервер 2" test "$(seen $STEAM_IP)" = "$EXIT_WAN"
t "всё как обычно: российские сайты напрямую" test "$(seen $RU_SITE)" = "$ENTRY_WAN"
t "без правил сервер имён по-прежнему работает" bash -c "$E route json | grep -q '\"dns\":true'"
client_down
