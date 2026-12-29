"use strict";
const $ = id => document.getElementById(id);
const POLL = 5000;
let page = "traffic", range = "10m", timer = null, last = null, ytData = null;

// ---------- форматирование ----------
function num(v, d) { return v.toLocaleString("ru-RU", { maximumFractionDigits: d }); }
function bits(v) {
  if (v == null) return "нет данных";
  const u = ["бит/с", "Кбит/с", "Мбит/с", "Гбит/с"];
  let i = 0;
  while (v >= 1000 && i < u.length - 1) { v /= 1000; i++; }
  return num(v, v < 10 && i ? 1 : 0) + " " + u[i];
}
function bytes(v) {
  const u = ["Б", "КБ", "МБ", "ГБ", "ТБ"];
  let i = 0;
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return num(v, i >= 2 ? 1 : 0) + " " + u[i];
}
function ago(sec) {
  if (sec < 60) return "только что";
  if (sec < 3600) return Math.floor(sec / 60) + " мин назад";
  if (sec < 86400) return Math.floor(sec / 3600) + " ч назад";
  return Math.floor(sec / 86400) + " дн назад";
}
function uptime(s) {
  const d = Math.floor(s / 86400), h = Math.floor(s % 86400 / 3600);
  return d ? d + " дн " + h + " ч" : h + " ч " + Math.floor(s % 3600 / 60) + " мин";
}
function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text != null) e.textContent = text;
  return e;
}

// ---------- запросы ----------
async function api(path, opt) {
  opt = opt || {};
  const init = { method: opt.method || "GET", headers: { "X-AWGC": "1" } };
  if (opt.body) { init.headers["Content-Type"] = "application/json"; init.body = JSON.stringify(opt.body); }
  const r = await fetch("api/" + path, init);
  let data = null;
  try { data = await r.json(); } catch (_) { /* пустой ответ */ }
  if (r.status === 401 && path !== "login") { showLogin(); throw new Error("Нужен вход"); }
  if (!r.ok) {
    const m = (data && data.error) || "Сервер не ответил. Повтори через минуту.";
    throw new Error(m[0].toUpperCase() + m.slice(1));
  }
  return data;
}

function toast(text, undo) {
  const t = $("toast");
  t.replaceChildren(el("span", "", text));
  if (undo) {
    const b = el("button", "small", "Отменить");
    b.type = "button";
    b.onclick = () => { t.hidden = true; undo(); };
    t.append(b);
  }
  t.hidden = false;
  clearTimeout(t._t);
  t._t = setTimeout(() => { t.hidden = true; }, undo ? 7000 : 3500);
}

function confirmBox(title, text, yes) {
  return new Promise(res => {
    const d = $("confirm-dialog");
    $("confirm-title").textContent = title;
    $("confirm-text").textContent = text;
    $("confirm-yes").textContent = yes;
    $("confirm-yes").onclick = () => { d.close(); res(true); };
    $("confirm-no").onclick = () => { d.close(); res(false); };
    d.showModal();
  });
}

// ---------- вход ----------
let needUser = false, setupToken = null, setupTimer = null;
function showOnly(id) { ["setup", "login", "app"].forEach(x => { $(x).hidden = x !== id; }); }
function showSetup(part) {
  showOnly("setup");
  ["setup-wait", "admin-form", "exit-form", "setup-run"].forEach(x => { $(x).hidden = x !== part; });
}
function showLogin() {
  stopPoll();
  clearTimeout(setupTimer);
  showOnly("login");
  $("login-user-box").hidden = !needUser;
  $("login-user").required = needUser;
  (needUser ? $("login-user") : $("login-pass")).focus();
}
function showApp() {
  showOnly("app");
  go(location.hash.slice(1) || "traffic");
  toolsDot();
}
// Точка у раздела «Обновления», если есть новые версии программ обхода. Проверка раз в 10 минут.
let toolsDotTimer = null;
async function toolsDot() {
  clearTimeout(toolsDotTimer);
  try { markToolsDot(await api("tools")); } catch (_) { /* не мешаем остальной панели */ }
  toolsDotTimer = setTimeout(toolsDot, 600000);
}
function markToolsDot(tl) {
  const any = !!(tl && tl.items.some(i => i.newer));
  document.querySelectorAll(".upd-dot").forEach(d => { d.hidden = !any; });
}
async function enter() {
  const m = await api("me");
  $("side-version").textContent = "Версия " + m.version;
  if (m.stage === "pending") await pollSetup(); else showApp();
}
$("login-form").onsubmit = async ev => {
  ev.preventDefault();
  const err = $("login-error");
  err.hidden = true;
  try {
    await api("login", { method: "POST", body: { user: $("login-user").value.trim(), password: $("login-pass").value } });
    $("login-pass").value = "";
    await enter();
  } catch (e) { err.textContent = e.message; err.hidden = false; }
};
$("admin-form").onsubmit = async ev => {
  ev.preventDefault();
  const err = $("admin-error");
  err.hidden = true;
  try {
    if ($("admin-pass").value !== $("admin-pass2").value) throw new Error("Пароли не совпадают");
    await api("setup/admin", { method: "POST", body: { token: setupToken, user: $("admin-user").value.trim(), password: $("admin-pass").value } });
    needUser = true;
    setupToken = null;
    ev.target.reset();
    await enter();
  } catch (e) { err.textContent = e.message; err.hidden = false; }
};

// ---------- подключение сервера 2 ----------
const RUN_STEPS = ["Данные", "Сервер 1", "Установка на сервер 2", "Туннели и маршруты", "Проверка связи"];
function renderRun(s) {
  const done = s.stage === "ready" && !s.running;
  $("run-steps").replaceChildren(...RUN_STEPS.map((name, i) => {
    const n = i + 1;
    const li = el("li", done || n < s.step ? "done" : n === s.step ? "now" : "", name);
    if (n === s.step && !done) li.setAttribute("aria-current", "step");
    return li;
  }));
  const log = $("run-log");
  log.hidden = !s.log || !s.log.length;
  log.textContent = (s.log || []).join("\n");
  log.scrollTop = log.scrollHeight;
  $("run-title").textContent = done ? (s.failed ? "Каскад установлен, но проверка нашла проблему" : "Каскад работает") : "Настраиваю каскад";
  $("run-text").textContent = done
    ? (s.failed ? "Открой раздел «Серверы» и запусти проверку. Чаще всего закрыт UDP-порт у хостера." : "Создай первого пользователя и подключи устройство.")
    : "Обычно это занимает до 10 минут. Страницу можно закрыть: установка продолжится.";
  $("run-done").hidden = !done;
}
async function pollSetup() {
  clearTimeout(setupTimer);
  let s;
  try { s = await api("setup/state"); }
  catch (e) { if ($("login").hidden) setupTimer = setTimeout(pollSetup, 4000); return; }
  if (s.running || s.stage === "ready") {
    showSetup("setup-run");
    renderRun(s);
    if (s.running) setupTimer = setTimeout(pollSetup, 1500);
    return;
  }
  showSetup("exit-form");
  const err = $("exit-error");
  err.hidden = !s.failed;
  err.textContent = s.error ? s.error[0].toUpperCase() + s.error.slice(1) : "";
}
$("exit-form").onsubmit = async ev => {
  ev.preventDefault();
  const err = $("exit-error"), btn = ev.target.querySelector("button");
  err.hidden = true;
  btn.disabled = true;
  try {
    await api("setup/connect", { method: "POST", body: { ip: $("exit-ip").value.trim(), port: Number($("exit-port").value), password: $("exit-pass").value } });
    $("exit-pass").value = "";
    await pollSetup();
  } catch (e) { err.textContent = e.message; err.hidden = false; }
  btn.disabled = false;
};
$("run-done").onclick = () => { location.hash = "users"; showApp(); };

async function logout() { await api("logout", { method: "POST" }); showLogin(); }
$("logout").onclick = logout;
$("logout-m").onclick = logout;

// ---------- навигация ----------
function stopPoll() { clearTimeout(timer); timer = null; }
function go(name) {
  if (!["users", "traffic", "servers", "youtube", "routes", "routers", "updates", "telegram"].includes(name)) name = "traffic";
  page = name;
  history.replaceState(null, "", "#" + name);
  document.querySelectorAll(".tab[data-page]").forEach(t => {
    if (t.dataset.page === name) t.setAttribute("aria-current", "page"); else t.removeAttribute("aria-current");
  });
  document.querySelectorAll(".page").forEach(p => { p.hidden = p.id !== "page-" + name; });
  if (["servers", "updates", "telegram", "routers"].includes(name)) $("more-tab").setAttribute("aria-current", "page"); else $("more-tab").removeAttribute("aria-current");
  closeSheet();
  refresh();
}
async function refresh(force = false) {
  stopPoll();
  const at = page;
  try {
    if (at === "users") renderUsers(await api("users"), force);
    else if (at === "youtube") {
      const y = await api("youtube");
      if (page !== at) return;
      renderYoutube(y);
      if ((y.auto && y.auto.state === "running") || (y.search && y.search.state === "running")) {
        timer = setTimeout(refresh, 1500);
        return;
      }
    }
    else if (at === "routes") {
      const d = await api("routes");
      if (page === at) renderRoutes(d);
      return; // страница не обновляется сама: на ней вводят адреса
    }
    else if (at === "routers") {
      const d = await api("routers");
      if (page !== at) return;
      renderRouters(d);
      timer = setTimeout(refresh, d.routers.some(x => x.busy) ? 2000 : 15000);
      return;
    }
    else if (at === "telegram") {
      const t = await api("telegram");
      if (page !== at) return;
      renderTelegram(t);
      if (t.enabled) { timer = setTimeout(refresh, 3000); return; }
    }
    else if (at === "updates") {
      const s = await api("update");
      if (page !== at) return;
      renderUpdate(s);
      if (s.state === "running") { timer = setTimeout(refresh, 2000); return; }
      let tl = null;
      try { tl = await api("tools"); } catch (_) { /* сведения о программах не обязательны для страницы */ }
      if (page !== at) return;
      if (tl) renderTools(tl);
      if (tl && tl.job.state === "running") { timer = setTimeout(refresh, 2000); return; }
    }
    else {
      const d = await api("traffic?range=" + range);
      last = d;
      if (page !== at) return;
      if (at === "traffic") { ytData = ytData || await api("youtube"); renderTraffic(d); }
      else {
        const x = await api("exits");
        if (page !== at) return;
        renderServers(d, x);
        let sd = null;
        try { sd = await api("system"); } catch (_) { /* сведения об обслуживании не обязательны для страницы */ }
        if (page !== at) return;
        if (sd) renderSystem(sd);
        if (sd && sd.job.state === "running") { timer = setTimeout(refresh, 2000); return; }
      }
    }
  } catch (_) {
    if ($("app").hidden) return;
    if (at === "updates" && updWaiting) { timer = setTimeout(refresh, 2000); return; } // панель перезапускается
  }
  if (!$("app").hidden) timer = setTimeout(refresh, POLL);
}
document.querySelectorAll(".tab[data-page]").forEach(t => { t.onclick = () => go(t.dataset.page); });
document.addEventListener("visibilitychange", () => { if (!document.hidden && !$("app").hidden) refresh(); });

// ---------- «Ещё» на телефоне ----------
function closeSheet() { $("more-sheet").hidden = true; $("more-tab").setAttribute("aria-expanded", "false"); }
$("more-tab").onclick = () => {
  const open = $("more-sheet").hidden;
  $("more-sheet").hidden = !open;
  $("more-tab").setAttribute("aria-expanded", String(open));
  if (open) $("more-sheet").querySelector("button").focus();
};
$("more-sheet").onclick = ev => { if (ev.target === ev.currentTarget) closeSheet(); };
document.addEventListener("keydown", ev => { if (ev.key === "Escape" && !$("more-sheet").hidden) { closeSheet(); $("more-tab").focus(); } });
document.querySelectorAll("[data-go]").forEach(b => { b.onclick = () => go(b.dataset.go); });

// ---------- роутеры Keenetic ----------
let routersData = null, routerEdit = null, routerMode = "all", routerLists = null;
const ROUTER_MODES = {
  all: ["Всё через каскад, кроме выбранного", "Основное подключение роутера — каскад. Отмеченное пойдёт напрямую через провайдера, например сайты, которые не пускают VPN."],
  only: ["Через каскад только выбранное", "Основное подключение роутера — провайдер. Через каскад пойдёт только отмеченное. В Keenetic подключение провайдера должно стоять первым в «Приоритетах подключений»."],
};
const routerList = x => x.mode === "only" ? x.via : x.direct;
function svcTitle(id) {
  const s = routersData && routersData.services.find(v => v.id === id);
  return s ? s.name : id;
}
function ifTitle(st, id) {
  const f = (st.ifaces || []).find(i => i.id === id);
  return f && f.name && f.name !== id ? f.name + " (" + id + ")" : id;
}
const CHECK_NAMES = { 5: "каждые 5 минут", 15: "каждые 15 минут", 60: "раз в час", 360: "раз в 6 часов", 1440: "раз в сутки" };
const routerCheck = x => x.check ? "автопроверка " + CHECK_NAMES[x.check] : "автопроверка выключена";
function routerWhat(x) {
  const l = routerList(x);
  const parts = l.services.map(svcTitle).concat(l.custom);
  if (!parts.length) return x.mode === "only" ? "Через каскад пока ничего не выбрано" : "Исключений нет: всё идёт через каскад";
  return (x.mode === "only" ? "Через каскад: " : "Напрямую через провайдера: ") + parts.join(", ");
}
function renderRouters(d) {
  routersData = d;
  const box = $("routers-list");
  if (!d.routers.length) {
    box.replaceChildren(el("p", "empty", "Роутеров пока нет. Подготовь роутер по шагам ниже и добавь его."));
    return;
  }
  box.replaceChildren(...d.routers.map(x => {
    const st = x.status || {};
    const row = el("div", "router");
    const info = el("div");
    const title = el("div", "router-title", x.name);
    if (x.busy) title.append(el("span", "tag brand", "Настраиваю"));
    else if (!st.checked) title.append(el("span", "tag", "Ещё не проверен"));
    else if (st.ok) title.append(el("span", "tag on", "Настроен"));
    else title.append(el("span", "tag off", "Ошибка"));
    const sub = [x.user + (x.host ? " · " + x.host : ""), x.domain || "", st.model || "", st.version ? "KeeneticOS " + st.version : "", st.checked ? "проверен " + when(st.checked) : ""].filter(Boolean).join(" · ");
    info.append(title, el("div", "router-sub", sub), el("div", "router-sub", ROUTER_MODES[x.mode][0] + " · " + routerCheck(x)), el("div", "router-what", routerWhat(x)));
    if (st.ok) {
      const c = [st.domainsCount ? count(st.domainsCount, "сайт", "сайта", "сайтов") : "", st.nets ? count(st.nets, "сеть", "сети", "сетей") : ""].filter(Boolean).join(" и ");
      if (c) info.append(el("div", "router-sub", "В роутере: " + c + " → " + (x.mode === "only" ? "каскад" : "провайдер, " + ifTitle(st, st.isp))));
    }
    if (st.error) info.append(el("p", "router-msg bad", st.error));
    if (x.paused) info.append(el("p", "router-msg warn", "Автопроверка приостановлена: роутер не принял пароль. Проверь пароль и сохрани его заново или нажми «Применить сейчас»."));
    (st.warn || []).forEach(w => info.append(el("p", "router-msg warn", w)));
    const acts = el("div", "actions");
    acts.append(btn("Применить сейчас", () => routerSync(x)), btn("Изменить", async () => openRouter(x)), btn("Удалить", () => routerDelete(x)));
    row.append(info, acts);
    return row;
  }));
}
function readRouterForm() {
  if (!routerLists) return;
  const services = [...$("router-services").querySelectorAll("input:checked")].map(i => i.value);
  const custom = $("router-custom").value.split(/[\n,;]+/).map(v => v.trim()).filter(Boolean);
  routerLists[routerMode] = { services, custom };
}
// read: сохранить выбранное в окне перед сменой режима. При открытии окна не нужно:
// в нём ещё то, что осталось с прошлого раза, и оно затёрло бы списки роутера.
function setRouterMode(m, read = true) {
  if (read) readRouterForm();
  routerMode = m;
  document.querySelectorAll("[data-router-mode]").forEach(b => b.setAttribute("aria-pressed", String(b.dataset.routerMode === m)));
  $("router-mode-hint").textContent = ROUTER_MODES[m][1];
  const l = routerLists[m];
  $("router-services").replaceChildren(...routersData.services.map(s => {
    const lab = el("label");
    const cb = el("input");
    cb.type = "checkbox";
    cb.value = s.id;
    cb.checked = l.services.includes(s.id);
    lab.append(cb, document.createTextNode(s.name));
    if (s.updated) lab.append(el("span", "svc-n", svcSize(s)));
    return lab;
  }));
  $("router-custom").value = l.custom.join("\n");
  routerFit();
}
const svcSize = s => [s.domains ? s.domains.toLocaleString("ru-RU") + " дом." : "", s.nets ? s.nets.toLocaleString("ru-RU") + " сет." : ""].filter(Boolean).join(", ") || "пусто";
// Сколько уйдёт в роутер. Повторы между сервисами не вычитаются, поэтому оценка сверху.
function routerFit() {
  const box = $("router-fit");
  if (!routersData) return null;
  const ids = [...$("router-services").querySelectorAll("input:checked")].map(i => i.value);
  let doms = 0, nets = 0;
  const unknown = [];
  ids.forEach(id => {
    const s = routersData.services.find(x => x.id === id);
    if (!s) return;
    if (!s.updated) unknown.push(s.name);
    doms += Math.min(s.domains, routersData.maxDomains);
    nets += Math.min(s.nets, routersData.maxNets);
  });
  $("router-custom").value.split(/[\n,;]+/).map(v => v.trim()).filter(Boolean).forEach(v => {
    if (/^[0-9.]+(\/[0-9]+)?$/.test(v)) nets++; else doms++;
  });
  const over = doms > routersData.maxDomains || nets > routersData.maxNets;
  box.className = "router-fit" + (over ? " over" : "");
  box.replaceChildren(document.createTextNode("В роутер: " + count(doms, "домен", "домена", "доменов") + " из " + routersData.maxDomains.toLocaleString("ru-RU") +
    ", " + count(nets, "сеть", "сети", "сетей") + " из " + routersData.maxNets.toLocaleString("ru-RU")));
  if (over) box.append(el("span", "", "Не влезет: роутер примет первые " + routersData.maxDomains.toLocaleString("ru-RU") + " доменов и " + routersData.maxNets.toLocaleString("ru-RU") + " сетей, остальное пойдёт как без настройки. Убери большие сервисы или раздели их."));
  if (unknown.length) box.append(el("span", "", "Списки " + unknown.map(n => "«" + n + "»").join(", ") + " ещё не загружены: их размер станет известен после сохранения."));
  return { over, doms, nets };
}
$("router-services").addEventListener("change", routerFit);
$("router-custom").addEventListener("input", routerFit);
document.querySelectorAll("[data-router-mode]").forEach(b => { b.onclick = () => setRouterMode(b.dataset.routerMode); });
function openRouter(x) {
  if (!routersData) return;
  routerEdit = x || null;
  const d = routersData;
  if (!d.users.length) { toast("Сначала создай для роутера пользователя каскада в разделе «Пользователи»"); return; }
  $("router-title").textContent = x ? "Роутер «" + x.name + "»" : "Новый роутер";
  $("router-name").value = x ? x.name : "";
  const taken = d.routers.filter(r => !x || r.id !== x.id).map(r => r.user);
  const free = d.users.find(u => !taken.includes(u.name));
  $("router-user").replaceChildren(...d.users.map(u => {
    const o = el("option", "", u.name + (u.ip ? " · " + u.ip : "") + (taken.includes(u.name) ? " · уже занят" : ""));
    o.value = u.name;
    o.disabled = taken.includes(u.name);
    return o;
  }));
  $("router-user").value = x ? x.user : (free ? free.name : "");
  $("router-login").value = x ? x.login : "";
  $("router-domain").value = x ? x.domain || "" : "";
  $("router-check").value = String(x ? x.check || 0 : 0);
  $("router-pass").value = "";
  $("router-pass").required = !x;
  $("router-pass").placeholder = x ? "Не менять" : "";
  const st = (x && x.status) || {};
  const isp = [["", "Выбрать автоматически" + (st.isp && !(x && x.isp) ? ": " + ifTitle(st, st.isp) : "")]];
  (st.ifaces || []).forEach(i => isp.push([i.id, ifTitle(st, i.id)]));
  if (x && x.isp && !isp.some(i => i[0] === x.isp)) isp.push([x.isp, x.isp]);
  $("router-isp").replaceChildren(...isp.map(([v, t]) => { const o = el("option", "", t); o.value = v; return o; }));
  $("router-isp").value = x ? x.isp : "";
  const copy = l => ({ services: [...(l ? l.services : [])], custom: [...(l ? l.custom : [])] });
  routerLists = { all: copy(x && x.direct), only: copy(x && x.via) };
  routerMode = x ? x.mode : "all";
  setRouterMode(routerMode, false);
  $("router-error").hidden = true;
  $("router-dialog").showModal();
}
$("btn-router-add").onclick = () => openRouter(null);
$("router-cancel").onclick = () => $("router-dialog").close();
$("router-form").onsubmit = async ev => {
  ev.preventDefault();
  const fit = routerFit();
  if (fit && fit.over && !await confirmBox("Не всё влезет в роутер", "Выбрано " + fit.doms.toLocaleString("ru-RU") + " доменов и " + fit.nets.toLocaleString("ru-RU") + " сетей, а роутер вмещает " +
    routersData.maxDomains.toLocaleString("ru-RU") + " и " + routersData.maxNets.toLocaleString("ru-RU") + ". Лишнее не добавится. Сохранить всё равно?", "Сохранить")) return;
  readRouterForm();
  const body = {
    id: routerEdit ? routerEdit.id : "", name: $("router-name").value, user: $("router-user").value,
    login: $("router-login").value.trim(), password: $("router-pass").value, domain: $("router-domain").value.trim(), check: Number($("router-check").value), mode: routerMode, isp: $("router-isp").value,
    direct: routerLists.all, via: routerLists.only,
  };
  const sb = $("router-form").querySelector("button[type=submit]");
  sb.disabled = true;
  try {
    await api("routers", { method: "POST", body });
    $("router-dialog").close();
    toast("Сохранено. Настраиваю роутер «" + body.name.trim() + "»");
    refresh();
  } catch (e) {
    $("router-error").textContent = e.message;
    $("router-error").hidden = false;
  }
  sb.disabled = false;
};
async function routerSync(x) {
  await api("routers/" + x.id + "/sync", { method: "POST" });
  toast("Настраиваю роутер «" + x.name + "»");
  refresh();
}
async function routerDelete(x) {
  if (!await confirmBox("Удалить роутер «" + x.name + "»?", "Панель уберёт из роутера свои маршруты и забудет его. То, что ты настроил в роутере вручную, останется.", "Удалить")) return;
  try {
    await api("routers/" + x.id, { method: "DELETE" });
    toast("Роутер «" + x.name + "» удалён, его маршруты убраны");
  } catch (e) {
    if (!await confirmBox("Не получилось убрать маршруты", e.message + ". Забыть роутер без уборки? Маршруты панели останутся в нём, их можно удалить в Keenetic вручную.", "Забыть")) return;
    await api("routers/" + x.id + "?keep=1", { method: "DELETE" });
    toast("Роутер «" + x.name + "» забыт");
  }
  refresh();
}

// ---------- маршруты ----------
const TARGETS = [["auto", "Как обычно"], ["1", "Сервер 1"], ["2", "Сервер 2"]];
const targetName = t => t === "1" ? "Сервер 1" : t === "2" ? "Сервер 2" : "Как обычно";
let ruleTarget = "1", routesBusy = false, routesData = null;
function count(n, one, few, many) {
  const m10 = n % 10, m100 = n % 100;
  const w = m10 === 1 && m100 !== 11 ? one : m10 >= 2 && m10 <= 4 && (m100 < 12 || m100 > 14) ? few : many;
  return n.toLocaleString("ru-RU") + " " + w;
}
function when(sec) {
  const d = new Date(sec * 1000);
  return d.toLocaleDateString("ru-RU", { day: "numeric", month: "short" }) + " в " + d.toLocaleTimeString("ru-RU", { hour: "2-digit", minute: "2-digit" });
}
function renderRoutes(d) {
  $("routes-services").replaceChildren(...d.services.map(s => {
    const row = el("div", "route-row" + (s.target !== "auto" ? " set" : ""));
    const info = el("div", "route-info");
    info.append(el("strong", "", s.name), el("span", "route-desc", s.desc));
    let meta = "Списки загрузятся, когда выберешь сервер";
    if (s.updated) {
      meta = [s.nets ? count(s.nets, "сеть", "сети", "сетей") : "", count(s.domains, "домен", "домена", "доменов"), "обновлено " + when(s.updated)].filter(Boolean).join(" · ");
      if (s.error) meta += " · источник не ответил, оставлен прежний список";
    }
    info.append(el("span", "route-meta" + (s.error ? " warn" : ""), meta));
    if (s.cut) info.append(el("span", "route-meta warn", "Доменов в списках " + s.cut.toLocaleString("ru-RU") + ", в работу взяты первые " + s.domains.toLocaleString("ru-RU")));
    const acts = el("div", "route-acts");
    const edit = el("button", "small", "Изменить");
    edit.type = "button";
    edit.setAttribute("aria-label", "Изменить сервис " + s.name);
    edit.onclick = () => openSvc(s);
    const del = el("button", "small", "Удалить");
    del.type = "button";
    del.setAttribute("aria-label", "Удалить сервис " + s.name);
    del.onclick = () => delSvc(s);
    acts.append(edit, del);
    info.append(acts);
    const pills = el("div", "pills");
    pills.setAttribute("role", "group");
    pills.setAttribute("aria-label", "Маршрут: " + s.name);
    TARGETS.forEach(([v, label]) => {
      const b = el("button", "", label);
      b.type = "button";
      b.setAttribute("aria-pressed", String(s.target === v));
      b.onclick = () => { if (s.target !== v) setRoute(s, v); };
      pills.append(b);
    });
    row.append(info, pills);
    return row;
  }));
  $("catalog-reset-row").hidden = !d.customCatalog;
  routesData = d;
  const rules = $("rules");
  if (!d.rules.length) rules.replaceChildren(el("li", "empty small-empty", "Своих правил пока нет"));
  else rules.replaceChildren(...d.rules.map(r => {
    const li = el("li", "rule");
    const del = el("button", "small", "Удалить");
    del.type = "button";
    del.setAttribute("aria-label", "Удалить правило " + r.value);
    del.onclick = () => delRule(r);
    li.append(el("code", "", r.value), el("span", "tag " + (r.target === "1" ? "on" : "brand"), targetName(r.target)), del);
    return li;
  }));
}
function lockRoutes(on) {
  routesBusy = on;
  document.querySelectorAll("#page-routes button").forEach(b => { b.disabled = on; });
}
async function routesDo(path, body, done, wait) {
  if (routesBusy) return false;
  lockRoutes(true);
  if (wait) toast(wait);
  let ok = true;
  try {
    await api(path, { method: "POST", body });
    if (done) toast(done);
  } catch (e) { ok = false; toast(e.message); }
  lockRoutes(false);
  try { renderRoutes(await api("routes")); } catch (_) { /* покажет следующий заход */ }
  return ok;
}
function setRoute(s, v) {
  routesDo("routes/service", { id: s.id, target: v }, s.name + ": " + targetName(v).toLowerCase(),
    s.updated ? "Применяю маршрут" : "Загружаю списки " + s.name + ", это займёт до минуты");
}
async function delRule(r) {
  if (await routesDo("routes/rule/delete", { value: r.value })) {
    toast("Правило " + r.value + " удалено", () => routesDo("routes/rule", { value: r.value, target: r.target }, "Правило возвращено"));
  }
}
document.querySelectorAll("[data-rule-target]").forEach(b => {
  b.onclick = () => {
    ruleTarget = b.dataset.ruleTarget;
    document.querySelectorAll("[data-rule-target]").forEach(x => x.setAttribute("aria-pressed", String(x === b)));
  };
});
$("rule-form").onsubmit = async ev => {
  ev.preventDefault();
  const err = $("rule-error"), v = $("rule-value").value.trim();
  err.hidden = true;
  if (routesBusy) return;
  lockRoutes(true);
  try {
    await api("routes/rule", { method: "POST", body: { value: v, target: ruleTarget } });
    $("rule-value").value = "";
    toast("Правило добавлено: " + targetName(ruleTarget).toLowerCase());
  } catch (e) { err.textContent = e.message; err.hidden = false; }
  lockRoutes(false);
  try { renderRoutes(await api("routes")); } catch (_) { /* покажет следующий заход */ }
};
$("route-check-form").onsubmit = async ev => {
  ev.preventDefault();
  const err = $("route-check-error"), list = $("route-check"), btn = ev.target.querySelector("button");
  err.hidden = true;
  btn.disabled = true;
  try {
    const r = await api("routes/check", { method: "POST", body: { host: $("route-check-host").value.trim() } });
    list.replaceChildren(...r.results.map(x => {
      const li = el("li", "");
      li.append(el("code", "", x.ip), el("span", "tag " + (x.target === "1" ? "on" : "brand"), targetName(x.target)), el("span", "route-desc", x.reason));
      return li;
    }));
  } catch (e) { list.replaceChildren(); err.textContent = e.message; err.hidden = false; }
  btn.disabled = false;
};
$("btn-routes-update").onclick = () => routesDo("routes/update", null, "Списки обновлены", "Обновляю списки сервисов, это займёт до минуты");

// ---------- каталог сервисов ----------
const GEO_NAMES = { runetfreedom: "RuNet Freedom", loyalsoldier: "Loyalsoldier", daniellavrushin: "DanielLavrushin", v2fly: "v2fly" };
const KIND_NAMES = { site: "сайты", ip: "сети" };
let svcEdit = null, svcPicked = [], svcCounts = {}, svcTimer = 0, svcGeoPoll = 0;
// Источник «site:набор:категория», «ip:набор:категория» или старый «категория» / «v2fly:категория» (сайты v2fly).
function srcParts(t) {
  const p = t.split(":");
  if (p.length === 3) return { kind: p[0], source: p[1], name: p[2] };
  return { kind: "site", source: "v2fly", name: p[p.length - 1], old: true };
}
function srcLabel(t) {
  const p = srcParts(t);
  return GEO_NAMES[p.source] + " · " + KIND_NAMES[p.kind] + " · " + p.name;
}
function srcCount(t, n, other) {
  const k = srcParts(t).kind;
  if (n == null) return "";
  let txt = k === "ip" ? count(n, "сеть", "сети", "сетей") : count(n, "домен", "домена", "доменов");
  if (other) txt += k === "ip" ? ", IPv6 не берём: " + other.toLocaleString("ru-RU") : ", без масок и шаблонов: " + other.toLocaleString("ru-RU");
  return txt;
}
function renderPicked() {
  const ul = $("svc-picked");
  if (!svcPicked.length) { ul.replaceChildren(el("li", "empty", "Найди категорию в каталоге ниже или впиши свои адреса")); return; }
  ul.replaceChildren(...svcPicked.map(t => {
    const li = el("li");
    const c = svcCounts[t];
    li.append(el("span", "", srcLabel(t)), el("span", "svc-n", c ? srcCount(t, c[0], c[1]) : ""));
    const b = el("button", "small", "Убрать");
    b.type = "button";
    b.setAttribute("aria-label", "Убрать " + srcLabel(t));
    b.onclick = () => { svcPicked = svcPicked.filter(x => x !== t); renderPicked(); svcSearch(); };
    li.append(b);
    return li;
  }));
}
function renderGeoState(d) {
  const box = $("svc-geo-state");
  box.replaceChildren();
  const src = $("svc-src").value;
  const miss = (d.missing || []).filter(m => !src || m === src);
  if (d.fetching) { box.textContent = "Скачиваю наборы списков. Набор RuNet Freedom весит около 100 МБ, это займёт минуту-другую."; return; }
  if (d.fetchError) box.append(el("span", "", "Не все наборы скачались (" + d.fetchError.replace(/\.$/, "") + "). "));
  if (miss.length) {
    box.append(document.createTextNode((miss.length === 1 ? "Набор " + GEO_NAMES[miss[0]] + " ещё не скачан. " : "Не скачаны наборы: " + miss.map(m => GEO_NAMES[m]).join(", ") + ". ")));
    const b = el("button", "small", "Скачать");
    b.type = "button";
    b.onclick = async () => {
      try { await api("routes/geo/fetch", { method: "POST", body: { sources: miss } }); } catch (e) { toast(e.message); }
      svcSearch();
    };
    box.append(b);
  }
}
function renderPopular(d) {
  const box = $("svc-popular");
  if ($("svc-q").value.trim()) { box.replaceChildren(); return; }
  box.replaceChildren(...d.popular.map(g => {
    const row = el("div");
    row.append(el("strong", "", g.group));
    g.services.forEach(x => {
      const b = el("button", "small", x.Name);
      b.type = "button";
      b.onclick = () => {
        $("svc-q").value = x.Query;
        if (!$("svc-name").value.trim()) $("svc-name").value = x.Name;
        svcSearch();
      };
      row.append(b);
    });
    return row;
  }));
}
async function svcSearch() {
  clearTimeout(svcGeoPoll);
  const q = $("svc-q").value.trim(), src = $("svc-src").value;
  let d;
  try { d = await api("routes/geo?q=" + encodeURIComponent(q)); } catch (e) { $("svc-geo-state").textContent = e.message; return; }
  if (!$("svc-dialog").open) return;
  d.results.forEach(r => { svcCounts[r.kind + ":" + r.source + ":" + r.name] = [r.count, r.other]; });
  renderGeoState(d);
  renderPopular(d);
  renderPicked();
  const list = q ? d.results.filter(r => !src || r.source === src) : [];
  const ul = $("svc-results");
  if (q && !list.length) ul.replaceChildren(el("li", "", d.missing && d.missing.length ? "Ничего не нашлось в скачанных наборах" : "Ничего не нашлось. Попробуй другое слово или «Все наборы»"));
  else ul.replaceChildren(...list.slice(0, 40).map(r => {
    const t = r.kind + ":" + r.source + ":" + r.name;
    const li = el("li");
    li.append(el("span", "", (src ? "" : r.sourceName + " · ") + KIND_NAMES[r.kind] + " · " + r.name), el("span", "svc-n", srcCount(t, r.count, r.other)));
    const on = svcPicked.includes(t);
    const b = el("button", "small", on ? "Добавлено" : "Добавить");
    b.type = "button";
    b.disabled = on;
    b.onclick = () => {
      svcPicked.push(t);
      if (!$("svc-name").value.trim()) $("svc-name").value = r.name;
      renderPicked();
      b.textContent = "Добавлено";
      b.disabled = true;
    };
    li.append(b);
    return li;
  }));
  if (d.fetching) svcGeoPoll = setTimeout(svcSearch, 3000);
}
$("svc-q").oninput = () => { clearTimeout(svcTimer); svcTimer = setTimeout(svcSearch, 250); };
$("svc-q").onkeydown = ev => { if (ev.key === "Enter") { ev.preventDefault(); svcSearch(); } };
$("svc-src").onchange = svcSearch;
function openSvc(s) {
  svcEdit = s || null;
  $("svc-title").textContent = s ? "Сервис «" + s.name + "»" : "Новый сервис";
  $("svc-name").value = s ? s.name : "";
  $("svc-desc").value = s ? s.desc : "";
  svcPicked = s && s.sources ? s.sources.split(/\s+/).filter(Boolean) : [];
  $("svc-asns").value = s ? s.asns : "";
  $("svc-extra").value = s && s.extra ? s.extra.split(/\s+/).join("\n") : "";
  $("svc-q").value = "";
  $("svc-src").value = "runetfreedom";
  $("svc-results").replaceChildren();
  $("svc-error").hidden = true;
  renderPicked();
  $("svc-dialog").showModal();
  svcSearch();
}
$("btn-svc-add").onclick = () => openSvc(null);
$("svc-cancel").onclick = () => $("svc-dialog").close();
$("svc-dialog").addEventListener("close", () => clearTimeout(svcGeoPoll));
$("svc-form").onsubmit = async ev => {
  ev.preventDefault();
  const body = {
    id: svcEdit ? svcEdit.id : "", name: $("svc-name").value.trim(), desc: $("svc-desc").value.trim(), sources: svcPicked,
    asns: $("svc-asns").value.split(/[\s,;]+/).filter(Boolean), extra: $("svc-extra").value.split(/[\n,;]+/).map(v => v.trim()).filter(Boolean),
  };
  const err = $("svc-error"), sb = $("svc-form").querySelector("button[type=submit]");
  err.hidden = true;
  sb.disabled = true;
  sb.textContent = "Загружаю списки…";
  try {
    await api("routes/svc", { method: "POST", body });
    $("svc-dialog").close();
    toast(svcEdit ? "Сервис «" + body.name + "» сохранён" : "Сервис «" + body.name + "» добавлен. Выбери для него сервер");
  } catch (e) { err.textContent = e.message; err.hidden = false; }
  sb.disabled = false;
  sb.textContent = "Сохранить";
  try { renderRoutes(await api("routes")); } catch (_) { /* покажет следующий заход */ }
};
async function delSvc(s) {
  const used = routersData ? routersData.routers.filter(x => [...x.direct.services, ...x.via.services].includes(s.id)).map(x => "«" + x.name + "»") : [];
  const text = "Маршруты сервиса перестанут работать." + (used.length ? " Он выбран в роутерах " + used.join(", ") + ": при следующей проверке они его уберут." : "") + " Стандартный сервис можно вернуть кнопкой «Вернуть стандартные».";
  if (!await confirmBox("Удалить сервис «" + s.name + "»?", text, "Удалить")) return;
  routesDo("routes/svc/delete", { id: s.id }, "Сервис «" + s.name + "» удалён");
}
$("btn-catalog-reset").onclick = async () => {
  if (!await confirmBox("Вернуть стандартные сервисы?", "Добавленные сервисы удалятся, изменённые станут как были. Выбор серверов для стандартных сервисов сохранится.", "Вернуть")) return;
  routesDo("routes/catalog/reset", null, "Стандартные сервисы возвращены", "Возвращаю стандартные сервисы и загружаю их списки");
};

// ---------- обновления ----------
let updInfo = null, updWaiting = false;
function renderUpdate(s) {
  $("upd-current").textContent = s.current;
  $("side-version").textContent = "Версия " + s.current;
  const running = s.state === "running";
  updWaiting = running;
  const run = $("upd-run");
  run.hidden = s.state === "idle";
  $("upd-log").textContent = s.log.join("\n");
  $("upd-log").scrollTop = $("upd-log").scrollHeight;
  const text = $("upd-run-text");
  text.className = "upd-msg " + (s.state === "done" ? "ok" : s.state === "failed" ? "bad" : "");
  if (running) {
    $("upd-run-title").textContent = "Идёт обновление";
    text.textContent = "Панель перезапустится и откроется сама. Страницу можно не закрывать.";
  } else {
    $("upd-run-title").textContent = "Последнее обновление";
    text.textContent = s.state === "done" ? "Обновлено до версии " + s.to
      : (s.rolledBack ? "Новая версия не заработала, вернулась прежняя. " : "Обновление не удалось. ") + cap(s.error || "");
  }
  $("btn-upd-check").disabled = running;
  // уже поставленная версия: панель могла ещё не перезапуститься
  const have = v => v === s.current || (s.state === "done" && v === s.to);
  const can = !running && updInfo && updInfo.newer && !have(updInfo.latest);
  $("btn-upd-start").hidden = !can;
  if (can) $("btn-upd-start").textContent = "Обновить до " + updInfo.latest;
  const found = $("upd-found");
  found.hidden = !updInfo || running;
  if (updInfo) {
    const fresh = updInfo.newer && !have(updInfo.latest);
    found.className = "upd-msg " + (fresh ? "" : "ok");
    found.textContent = fresh ? "Доступна версия " + updInfo.latest : "Установлена последняя версия";
    $("upd-notes").hidden = !fresh || !updInfo.notes || running;
    $("upd-notes").replaceChildren(...updInfo.notes.split("\n").map(l => l.trim()).filter(Boolean)
      .map(l => el("p", "", l.replace(/^[-*]\s+/, "• ").replace(/^#+\s*/, ""))));
  }
}
function cap(s) { return s ? s[0].toUpperCase() + s.slice(1) : s; }
// ---------- программы обхода ----------
let toolsData = null;
function renderTools(tl) {
  toolsData = tl;
  markToolsDot(tl);
  const running = tl.job.state === "running";
  const rows = tl.items.map(it => {
    const row = el("div", "exit");
    const info = el("div"), title = el("div", "exit-title");
    title.append(document.createTextNode(it.name));
    if (it.inUse) title.append(el("span", "tag brand", "Работает для YouTube"));
    if (!it.installed) title.append(el("span", "tag", "Не установлена"));
    else if (it.newer) title.append(el("span", "tag warn", "Есть обновление"));
    else if (it.latest) title.append(el("span", "tag on", "Последняя версия"));
    const sub = [];
    if (it.installed) sub.push("установлена " + it.installed);
    if (it.latest) sub.push("последняя " + it.latest);
    if (it.error) sub.push("не удалось проверить: " + it.error);
    if (!it.installed) sub.push("поставится сама, когда понадобится");
    info.append(title, el("div", "exit-sub", sub.join(" · ")));
    const act = el("div", "actions");
    if (it.newer && !running) act.append(btn("Обновить до " + it.latest, () => toolsUpdate(it.id, it)));
    row.append(info, act);
    return row;
  });
  $("tools-list").replaceChildren(...rows);
  const newer = tl.items.filter(i => i.newer);
  $("btn-tools-all").hidden = running || newer.length < 2;
  $("btn-tools-check").disabled = running;
  const msg = $("tools-msg");
  msg.hidden = false;
  if (running) {
    msg.className = "upd-msg";
    msg.textContent = "Идёт обновление…";
  } else if (tl.job.state === "done" && tl.job.result === "ok") {
    msg.className = "upd-msg ok";
    msg.textContent = "Последнее обновление прошло успешно.";
  } else if (tl.job.state === "done" && tl.job.result) {
    msg.className = "upd-msg bad";
    msg.textContent = tl.job.result;
  } else if (tl.job.state === "failed") {
    msg.className = "upd-msg bad";
    msg.textContent = "Обновление прервалось. Подробности в журнале ниже.";
  } else {
    msg.className = "upd-msg";
    msg.textContent = tl.checked ? "Проверено " + new Date(tl.checked * 1000).toLocaleString("ru-RU", { day: "numeric", month: "long", hour: "2-digit", minute: "2-digit" }) : "Ещё не проверялось";
  }
  const log = tl.log || [];
  $("tools-log").hidden = !log.length || tl.job.state === "idle";
  $("tools-log").textContent = log.join("\n");
  $("tools-log").scrollTop = $("tools-log").scrollHeight;
}
async function toolsUpdate(id, it) {
  const used = id === "all" ? toolsData.items.some(i => i.newer && i.inUse) : it.inUse;
  const title = id === "all" ? "Обновить все программы обхода?" : "Обновить " + it.name + " до " + it.latest + "?";
  const text = used
    ? "Программа сейчас работает для YouTube: на несколько секунд YouTube пропадёт. Способ проверят до и после обновления. Если станет хуже, вернётся прежняя версия."
    : "Программа сейчас не используется, YouTube ничего не заметит.";
  if (!await confirmBox(title, text, "Обновить")) return;
  $("tools-error").hidden = true;
  try {
    await api("tools/update", { method: "POST", body: { tool: id } });
    toast("Обновление запущено");
  } catch (e) { $("tools-error").textContent = e.message; $("tools-error").hidden = false; }
  refresh();
}
$("btn-tools-all").onclick = () => toolsUpdate("all");
$("btn-tools-check").onclick = async ev => {
  const b = ev.currentTarget, err = $("tools-error");
  b.disabled = true;
  err.hidden = true;
  try { renderTools(await api("tools/check", { method: "POST" })); toast("Проверено"); }
  catch (e) { err.textContent = e.message; err.hidden = false; }
  b.disabled = false;
};

$("btn-upd-check").onclick = async ev => {
  const btn = ev.currentTarget, err = $("upd-error");
  err.hidden = true;
  btn.disabled = true;
  try { updInfo = await api("update/check", { method: "POST" }); renderUpdate(await api("update")); }
  catch (e) { err.textContent = e.message; err.hidden = false; }
  btn.disabled = false;
};
$("btn-upd-start").onclick = async ev => {
  const btn = ev.currentTarget, err = $("upd-error");
  err.hidden = true;
  btn.disabled = true;
  try {
    await api("update/start", { method: "POST", body: { tag: updInfo.tag } });
    updWaiting = true;
    await refresh();
  } catch (e) { err.textContent = e.message; err.hidden = false; }
  btn.disabled = false;
};

// ---------- пользователи ----------
function stateOf(u) {
  if (!u.enabled) return ["off", "Отключён"];
  if (u.online) return ["on", "На связи"];
  if (u.lastHandshake) return ["", "Был " + ago(Date.now() / 1000 - u.lastHandshake)];
  return ["", "Не подключался"];
}
function copyText(text, msg = "Скопировано") {
  if (!text) return;
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(text);
  } else {
    const ta = document.createElement("textarea");
    ta.value = text;
    document.body.appendChild(ta);
    ta.select();
    document.execCommand("copy");
    ta.remove();
  }
  toast(msg);
}

function normMaxIPs(v) {
  const n = Number(v || 0);
  if (n === 0) return 1;
  return n < 0 ? -1 : n;
}
function nextMaxIPs(v) {
  const cur = normMaxIPs(v);
  return cur === 1 ? 2 : (cur === 2 ? -1 : 1);
}
function ipLimitBtnClass(v, activeIPs = 0) {
  const cur = normMaxIPs(v);
  return "tag-btn " + (cur < 0 ? "ip-unlimited" : "ip-limit") + (activeIPs > 0 ? " active" : "");
}
function ipLimitBtnText(v, activeIPs = 0) {
  const cur = normMaxIPs(v);
  const lim = cur < 0 ? "∞" : String(cur);
  return activeIPs > 0 ? `${activeIPs}/${lim} IP` : `${lim} IP`;
}
function ipLimitBtnTitle(v, activeIPs = 0) {
  const cur = normMaxIPs(v);
  const desc = cur < 0 ? "без лимита" : `${cur} IP`;
  const act = activeIPs > 0 ? ` • активно IP: ${activeIPs}` : "";
  return `Лимит активных IP Telegram: ${desc}${act} (нажми: 1 → 2 → ∞)`;
}
function ipLimitToastText(v) {
  const cur = normMaxIPs(v);
  return cur === 1 ? "1 активный IP" : (cur === 2 ? "2 активных IP" : "без лимита IP");
}

async function cycleUserMaxIPs(u, btnEl) {
  const enc = encodeURIComponent(u.name);
  const prevVal = normMaxIPs(u.tgMaxIps);
  const nextVal = nextMaxIPs(prevVal);
  const activeIPs = u.tgActiveIps || 0;

  if (btnEl) {
    btnEl.className = ipLimitBtnClass(nextVal, activeIPs);
    btnEl.textContent = ipLimitBtnText(nextVal, activeIPs);
    btnEl.title = ipLimitBtnTitle(nextVal, activeIPs);
    btnEl.blur();
  }

  try {
    const info = await api("users/" + enc + "/telegram");
    await api("users/" + enc + "/telegram", {
      method: "POST",
      body: { mtproto: info.mtproto, web: info.web, secret: info.secret, max_ips: nextVal }
    });
    u.tgMaxIps = nextVal;
    toast(`Лимит Telegram для ${u.name}: ${ipLimitToastText(nextVal)}`);
    refresh(true);
  } catch (e) {
    if (btnEl) {
      btnEl.className = ipLimitBtnClass(prevVal, activeIPs);
      btnEl.textContent = ipLimitBtnText(prevVal, activeIPs);
      btnEl.title = ipLimitBtnTitle(prevVal, activeIPs);
    }
    toast("Ошибка: " + e.message);
  }
}

async function toggleUserTG(u, proto, btnEl) {
  const enc = encodeURIComponent(u.name);
  const newMtproto = proto === "tg" ? !u.tgMtproto : u.tgMtproto;
  const newWeb = proto === "web" ? !u.tgWeb : u.tgWeb;
  const targetVal = proto === "tg" ? newMtproto : newWeb;

  // Мгновенный визуальный отклик
  if (btnEl) {
    btnEl.className = "tag-btn " + (targetVal ? "on" : "off");
    btnEl.title = (proto === "tg" ? "MTProto Proxy: " : "Web-мост: ") + (targetVal ? "включен" : "отключен") + " (нажми для переключения)";
    btnEl.blur();
  }

  try {
    const info = await api("users/" + enc + "/telegram");
    await api("users/" + enc + "/telegram", {
      method: "POST",
      body: { mtproto: newMtproto, web: newWeb, secret: info.secret, max_ips: normMaxIPs(info.max_ips) }
    });
    u.tgMtproto = newMtproto;
    u.tgWeb = newWeb;
    toast((proto === "tg" ? "MTProto Proxy " : "Web мост ") + (targetVal ? "включен" : "отключен") + " для " + u.name);
    refresh(true);
  } catch (e) {
    // При ошибке возвращаем прежний цвет
    if (btnEl) {
      btnEl.className = "tag-btn " + (!targetVal ? "on" : "off");
      btnEl.title = (proto === "tg" ? "MTProto Proxy: " : "Web-мост: ") + (!targetVal ? "включен" : "отключен") + " (нажми для переключения)";
    }
    toast("Ошибка: " + e.message);
  }
}

// ---------- сортировка пользователей ----------
// Направление по умолчанию: имя по алфавиту, остальное сначала большие и новые.
const USER_SORTS = { name: "asc", created: "desc", speed: "desc", month: "desc" };
let userSort = loadUserSort(), usersHover = false, usersOrder = [], lastUsers = null;
function loadUserSort() {
  try {
    const v = JSON.parse(localStorage.getItem("usersSort") || "null");
    if (v && USER_SORTS[v.key] && (v.dir === "asc" || v.dir === "desc")) return v;
  } catch (e) { /* хранилище браузера недоступно */ }
  return { key: "name", dir: "asc" };
}
function saveUserSort() {
  try { localStorage.setItem("usersSort", JSON.stringify(userSort)); } catch (e) { /* не страшно */ }
}
const byName = (a, b) => a.name.localeCompare(b.name, "ru", { sensitivity: "base", numeric: true });
function userSortValue(u, key) {
  if (key === "created") return u.created || 0;
  if (key === "speed") return u.online ? (u.downBps || 0) + (u.upBps || 0) : -1;
  return (u.monthDown || 0) + (u.monthUp || 0);
}
function sortUsers(list, key, dir) {
  const sign = dir === "asc" ? 1 : -1;
  return [...list].sort((a, b) => {
    if (key === "name") return sign * byName(a, b);
    if (key === "created" && !a.created !== !b.created) return a.created ? -1 : 1; // без даты всегда в конце
    const d = userSortValue(a, key) - userSortValue(b, key);
    return d ? sign * d : byName(a, b);
  });
}
// orderUsers: пока курсор над списком, порядок не меняется (новые в конце), чтобы строки не прыгали.
function orderUsers(list) {
  if (usersHover && usersOrder.length) {
    const pos = new Map(usersOrder.map((n, i) => [n, i]));
    const known = list.filter(u => pos.has(u.name)).sort((a, b) => pos.get(a.name) - pos.get(b.name));
    return known.concat(sortUsers(list.filter(u => !pos.has(u.name)), userSort.key, userSort.dir));
  }
  return sortUsers(list, userSort.key, userSort.dir);
}
function renderUserSort() {
  document.querySelectorAll("#users-sort [data-sort]").forEach(b => {
    const on = b.dataset.sort === userSort.key;
    b.setAttribute("aria-pressed", on);
    b.textContent = b.textContent.replace(/ [↑↓]$/, "") + (on ? (userSort.dir === "asc" ? " ↑" : " ↓") : "");
  });
}
document.querySelectorAll("#users-sort [data-sort]").forEach(b => {
  b.onclick = () => {
    const key = b.dataset.sort;
    if (key === userSort.key) userSort.dir = userSort.dir === "asc" ? "desc" : "asc";
    else userSort = { key, dir: USER_SORTS[key] };
    saveUserSort();
    renderUserSort();
    usersOrder = [];
    if (lastUsers) renderUsers(lastUsers, true);
  };
});
$("users-list").addEventListener("mouseenter", () => { usersHover = true; });
$("users-list").addEventListener("mouseleave", () => {
  usersHover = false;
  if (lastUsers && !document.querySelector("#users-list button:focus")) renderUsers(lastUsers, true);
});
renderUserSort();

function renderUsers(list, force = false) {
  const box = $("users-list");
  lastUsers = list;
  if (!force && document.querySelector("#users-list button:focus")) return; // не сбивать фокус при фоновом обновлении
  if (!list.length) {
    box.replaceChildren(el("p", "empty", "Пользователей пока нет. Впиши имя и нажми «Создать»."));
    return;
  }
  list = orderUsers(list);
  usersOrder = list.map(u => u.name);
  const root = el("div", "users");
  for (const u of list) {
    const row = el("div", "user");
    const a = el("div");
    a.append(el("span", "user-name", u.name), el("span", "user-ip", u.ip));

    const tgCol = el("div", "user-tg-col");
    const tgActive = (u.tgDirectConns || 0) > 0;
    const btnTG = el("button", "tag-btn " + (u.tgMtproto ? "on" : "off") + (tgActive ? " active" : ""), "TG" + (tgActive ? ` (${u.tgDirectConns})` : ""));
    btnTG.type = "button";
    btnTG.title = "MTProto Proxy: " + (u.tgMtproto ? "включен" : "отключен") + (tgActive ? ` • активно: ${u.tgDirectConns}` : "") + " (нажми для переключения)";
    btnTG.onclick = () => toggleUserTG(u, "tg", btnTG);

    const webActive = (u.tgWebConns || 0) > 0;
    const btnWeb = el("button", "tag-btn " + (u.tgWeb ? "on" : "off") + (webActive ? " active" : ""), "WEB" + (webActive ? ` (${u.tgWebConns})` : ""));
    btnWeb.type = "button";
    btnWeb.title = "Web-мост: " + (u.tgWeb ? "включен" : "отключен") + (webActive ? ` • активно: ${u.tgWebConns}` : "") + " (нажми для переключения)";
    btnWeb.onclick = () => toggleUserTG(u, "web", btnWeb);

    const activeIPs = u.tgActiveIps || 0;
    const btnIP = el("button", ipLimitBtnClass(u.tgMaxIps, activeIPs), ipLimitBtnText(u.tgMaxIps, activeIPs));
    btnIP.type = "button";
    btnIP.title = ipLimitBtnTitle(u.tgMaxIps, activeIPs);
    btnIP.onclick = () => cycleUserMaxIPs(u, btnIP);

    tgCol.append(btnTG, btnWeb, btnIP);

    const [cls, text] = stateOf(u);
    const st = el("div");
    const tagEl = el("span", "tag " + cls, text);
    if (u.tgConns > 0) {
      tagEl.title = `Telegram: ${u.tgConns} активных соед.` + (activeIPs > 0 ? ` (${activeIPs} IP)` : "");
    }
    st.append(tagEl);
    const sp = el("div");
    sp.append(el("span", "cap", "Скорость"), el("span", "", u.online ? bits(u.downBps + u.upBps) : "нет"));
    const tot = el("div");
    tot.append(el("span", "cap", "За месяц"), el("span", "", bytes(u.monthDown + u.monthUp)));
    const act = el("div", "actions");
    act.append(btn("QR-код", () => openQR(u.name, "wg")));
    act.append(btn("Секрет", () => openSecretDialog(u.name)));
    act.append(btn(u.enabled ? "Отключить" : "Включить", () => toggle(u)));
    act.append(btn("Удалить", () => remove(u)));
    row.append(a, tgCol, st, sp, tot, act);
    root.append(row);
  }
  box.replaceChildren(root);
}
function btn(text, fn) {
  const b = el("button", "small", text);
  b.type = "button";
  b.onclick = async () => {
    b.disabled = true;
    try { await fn(); } catch (e) { toast(e.message); }
    b.disabled = false;
    b.blur();
  };
  return b;
}

let curQRUser = "";
let curQRTab = "wg";
let curQRTGInfo = null;

async function switchQRTab(tab) {
  curQRTab = tab;
  $("qr-tab-wg").setAttribute("aria-pressed", tab === "wg");
  $("qr-tab-tg").setAttribute("aria-pressed", tab === "tg");
  $("qr-tab-web").setAttribute("aria-pressed", tab === "web");

  const enc = encodeURIComponent(curQRUser);
  const img = $("qr-img");
  const hint = $("qr-hint");
  const fileBtn = $("qr-file");
  const tgConnect = $("qr-tg-connect");
  const tgCopy = $("qr-tg-copy");
  const linkBox = $("qr-link-box");
  const linkInp = $("qr-link-input");
  const emptyCard = $("qr-empty-card");
  const emptyTitle = $("qr-empty-title");
  const emptyDesc = $("qr-empty-desc");
  const emptyAction = $("qr-empty-action");

  if (tab === "wg") {
    img.hidden = false;
    img.src = "api/users/" + enc + "/qr.svg";
    emptyCard.hidden = true;
    hint.hidden = false;
    hint.textContent = "Отсканируй код в приложении AmneziaVPN или AmneziaWG либо скачай файл настроек.";
    hint.style.color = "";
    fileBtn.hidden = false;
    tgConnect.hidden = true;
    tgCopy.hidden = true;
    linkBox.hidden = true;
    return;
  }

  // Load telegram info if not loaded yet
  if (!curQRTGInfo || curQRTGInfo.name !== curQRUser) {
    try {
      curQRTGInfo = await api("users/" + enc + "/telegram");
    } catch (e) {
      img.hidden = true;
      emptyCard.hidden = false;
      emptyTitle.textContent = "Ошибка загрузки";
      emptyDesc.textContent = "Не удалось загрузить данные Telegram: " + e.message;
      emptyAction.hidden = true;
      hint.hidden = true;
      fileBtn.hidden = true;
      tgConnect.hidden = true;
      tgCopy.hidden = true;
      linkBox.hidden = true;
      return;
    }
  }

  fileBtn.hidden = true;

  if (tab === "tg") {
    const link = curQRTGInfo.mtproto_link || "";
    if (link && curQRTGInfo.mtproto) {
      img.hidden = false;
      img.src = "api/users/" + enc + "/telegram/qr.svg?type=mtproto";
      emptyCard.hidden = true;
      hint.hidden = false;
      hint.textContent = curQRTGInfo.server_mtproto_enabled
        ? "Отсканируй в Telegram или камерой для быстрого подключения."
        : "Внимание: MTProto прокси отключен на сервере (раздел Telegram).";
      hint.style.color = curQRTGInfo.server_mtproto_enabled ? "" : "var(--warn)";
      linkBox.hidden = false;
      linkInp.value = link;
      tgConnect.hidden = false;
      tgConnect.href = link;
      tgCopy.hidden = false;
      tgCopy.onclick = () => copyText(link, "MTProto ссылка скопирована");
    } else {
      img.hidden = true;
      emptyCard.hidden = false;
      if (!curQRTGInfo.mtproto) {
        emptyTitle.textContent = "MTProto прокси отключен";
        emptyDesc.textContent = "MTProto выключен для этого пользователя.";
        emptyAction.hidden = false;
        emptyAction.className = "small primary";
        emptyAction.textContent = "Включить";
        emptyAction.onclick = async () => {
          emptyAction.disabled = true;
          try {
            await api("users/" + enc + "/telegram", {
              method: "POST",
              body: { mtproto: true, web: curQRTGInfo.web, secret: curQRTGInfo.secret, max_ips: normMaxIPs(curQRTGInfo.max_ips) }
            });
            curQRTGInfo.mtproto = true;
            toast("MTProto Proxy включен для " + curQRUser);
            refresh(true);
            curQRTGInfo = null;
            await switchQRTab("tg");
          } catch (e) {
            toast("Ошибка: " + e.message);
          } finally {
            emptyAction.disabled = false;
          }
        };
      } else {
        emptyTitle.textContent = "MTProto отключен на сервере";
        emptyDesc.textContent = "MTProto выключен в основных настройках Telegram.";
        emptyAction.hidden = false;
        emptyAction.className = "small";
        emptyAction.textContent = "Настройки Telegram";
        emptyAction.onclick = () => {
          $("qr-dialog").close();
          go("telegram");
        };
      }
      hint.hidden = true;
      linkBox.hidden = true;
      tgConnect.hidden = true;
      tgCopy.hidden = true;
    }
  } else if (tab === "web") {
    const link = curQRTGInfo.web_link || "";
    if (link && curQRTGInfo.web && curQRTGInfo.web_domain_configured) {
      img.hidden = false;
      img.src = "api/users/" + enc + "/telegram/qr.svg?type=web";
      emptyCard.hidden = true;
      hint.hidden = false;
      hint.textContent = curQRTGInfo.server_web_enabled
        ? "Отсканируй в Telegram или камерой для быстрого подключения."
        : "Внимание: Web-мост выключен в основных настройках Telegram.";
      hint.style.color = curQRTGInfo.server_web_enabled ? "" : "var(--warn)";
      linkBox.hidden = false;
      linkInp.value = link;
      tgConnect.hidden = false;
      tgConnect.href = link;
      tgCopy.hidden = false;
      tgCopy.onclick = () => copyText(link, "Ссылка Web-прокси скопирована");
    } else {
      img.hidden = true;
      emptyCard.hidden = false;
      if (!curQRTGInfo.web) {
        emptyTitle.textContent = "Web-мост отключен";
        emptyDesc.textContent = "Доступ к Web-мосту выключен для этого пользователя.";
        emptyAction.hidden = false;
        emptyAction.className = "small primary";
        emptyAction.textContent = "Включить";
        emptyAction.onclick = async () => {
          emptyAction.disabled = true;
          try {
            await api("users/" + enc + "/telegram", {
              method: "POST",
              body: { mtproto: curQRTGInfo.mtproto, web: true, secret: curQRTGInfo.secret, max_ips: normMaxIPs(curQRTGInfo.max_ips) }
            });
            curQRTGInfo.web = true;
            toast("Web мост включен для " + curQRUser);
            refresh(true);
            curQRTGInfo = null;
            await switchQRTab("web");
          } catch (e) {
            toast("Ошибка: " + e.message);
          } finally {
            emptyAction.disabled = false;
          }
        };
      } else if (!curQRTGInfo.web_domain_configured) {
        emptyTitle.textContent = "Домен не настроен";
        emptyDesc.textContent = "Чтобы веб-мост заработал, укажи публичный домен в разделе Telegram (например, tg.example.com).";
        emptyAction.hidden = false;
        emptyAction.className = "small";
        emptyAction.textContent = "Настроить домен в Telegram";
        emptyAction.onclick = () => {
          $("qr-dialog").close();
          go("telegram");
        };
      } else {
        emptyTitle.textContent = "Веб-мост не активен";
        emptyDesc.textContent = "Включи Web-мост в разделе Telegram.";
        emptyAction.hidden = false;
        emptyAction.className = "small";
        emptyAction.textContent = "Открыть настройки Telegram";
        emptyAction.onclick = () => {
          $("qr-dialog").close();
          go("telegram");
        };
      }
      hint.hidden = true;
      linkBox.hidden = true;
      tgConnect.hidden = true;
      tgCopy.hidden = true;
    }
  }
}

async function openQR(name, initialTab = "wg") {
  curQRUser = name;
  curQRTGInfo = null;
  const tabs = document.querySelector(".qr-tabs");
  if (tabs) tabs.hidden = false;
  $("qr-file").style.display = "";
  const enc = encodeURIComponent(name);
  $("qr-title").textContent = name;
  $("qr-file").href = "api/users/" + enc + "/conf";
  $("qr-file").setAttribute("download", name + ".conf");
  await switchQRTab(initialTab);
  $("qr-dialog").showModal();
}

$("qr-tab-wg").onclick = () => switchQRTab("wg");
$("qr-tab-tg").onclick = () => switchQRTab("tg");
$("qr-tab-web").onclick = () => switchQRTab("web");
$("qr-close").onclick = () => $("qr-dialog").close();

let curSecUser = "";
let curSecMaxIPs = 1;

function syncSecIPPills(val) {
  curSecMaxIPs = normMaxIPs(val);
  document.querySelectorAll("#sec-ip-pills button[data-max-ips]").forEach(b => {
    b.setAttribute("aria-pressed", String(Number(b.dataset.maxIps) === curSecMaxIPs));
  });
}

document.querySelectorAll("#sec-ip-pills button[data-max-ips]").forEach(b => {
  b.onclick = () => syncSecIPPills(Number(b.dataset.maxIps));
});

async function openSecretDialog(name) {
  curSecUser = name;
  $("sec-name").textContent = name;
  const err = $("sec-error");
  err.hidden = true;
  try {
    const info = await api("users/" + encodeURIComponent(name) + "/telegram");
    $("sec-input").value = info.secret || "";
    syncSecIPPills(info.max_ips);
    $("secret-dialog").showModal();
  } catch (e) {
    toast("Ошибка: " + e.message);
  }
}

$("sec-close").onclick = () => $("secret-dialog").close();

$("sec-random").onclick = async () => {
  if (!curSecUser) return;
  try {
    const info = await api("users/" + encodeURIComponent(curSecUser) + "/telegram/secret", { method: "POST" });
    $("sec-input").value = info.secret || "";
    toast("Секрет сгенерирован");
  } catch (e) {
    toast("Ошибка: " + e.message);
  }
};

$("sec-save").onclick = async () => {
  if (!curSecUser) return;
  const err = $("sec-error");
  err.hidden = true;
  const secret = $("sec-input").value.trim().toLowerCase();

  if (secret.length !== 32 || !/^[0-9a-f]{32}$/.test(secret)) {
    err.textContent = "Секрет должен состоять ровно из 32 шестнадцатеричных символов (0-9, a-f)";
    err.hidden = false;
    return;
  }

  try {
    const info = await api("users/" + encodeURIComponent(curSecUser) + "/telegram");
    await api("users/" + encodeURIComponent(curSecUser) + "/telegram", {
      method: "POST",
      body: { mtproto: info.mtproto, web: info.web, secret, max_ips: curSecMaxIPs }
    });
    toast("Настройки сохранены");
    $("secret-dialog").close();
    refresh(true);
  } catch (e) {
    err.textContent = e.message;
    err.hidden = false;
  }
};

async function toggle(u) {
  if (document.activeElement) document.activeElement.blur();
  const name = encodeURIComponent(u.name);
  if (u.enabled) {
    await api("users/" + name + "/disable", { method: "POST" });
    toast("Пользователь " + u.name + " отключён", async () => {
      await api("users/" + name + "/enable", { method: "POST" });
      refresh(true);
    });
  } else {
    await api("users/" + name + "/enable", { method: "POST" });
    toast("Пользователь " + u.name + " включён");
  }
  refresh(true);
}
async function remove(u) {
  const yes = await confirmBox("Удалить " + u.name + "?",
    "Его файл настроек перестанет работать навсегда. Чтобы вернуть доступ, придётся создать пользователя заново.", "Удалить");
  if (!yes) return;
  await api("users/" + encodeURIComponent(u.name), { method: "DELETE" });
  toast("Пользователь " + u.name + " удалён");
  refresh(true);
}
let addTGOn = true;
let addWebOn = true;
let addMaxIPs = 1;

if ($("add-tg-btn")) {
  $("add-tg-btn").onclick = () => {
    addTGOn = !addTGOn;
    $("add-tg-btn").className = "tag-btn " + (addTGOn ? "on" : "off");
  };
}

if ($("add-web-btn")) {
  $("add-web-btn").onclick = () => {
    addWebOn = !addWebOn;
    $("add-web-btn").className = "tag-btn " + (addWebOn ? "on" : "off");
  };
}

if ($("add-ip-btn")) {
  $("add-ip-btn").onclick = () => {
    addMaxIPs = nextMaxIPs(addMaxIPs);
    $("add-ip-btn").className = ipLimitBtnClass(addMaxIPs, 0);
    $("add-ip-btn").textContent = ipLimitBtnText(addMaxIPs, 0);
    $("add-ip-btn").title = ipLimitBtnTitle(addMaxIPs, 0);
  };
}

$("add-form").onsubmit = async ev => {
  ev.preventDefault();
  const err = $("add-error"), inp = $("add-name"), b = ev.target.querySelector("button[type=submit]");
  err.hidden = true;
  b.disabled = true;
  try {
    const name = inp.value.trim();
    await api("users", { method: "POST", body: { name, tg_mtproto: addTGOn, tg_web: addWebOn, tg_max_ips: addMaxIPs } });
    inp.value = "";
    await refresh(true);
    openQR(name);
  } catch (e) { err.textContent = e.message; err.hidden = false; }
  b.disabled = false;
};

// ---------- график ----------
const SVG = "http://www.w3.org/2000/svg";
function s(tag, attrs) {
  const e = document.createElementNS(SVG, tag);
  for (const k in attrs) e.setAttribute(k, attrs[k]);
  return e;
}
function niceMax(v) {
  if (v <= 0) return 1000;
  const p = Math.pow(10, Math.floor(Math.log10(v)));
  for (const m of [1, 2, 5, 10]) if (m * p >= v) return m * p;
  return 10 * p;
}
function timeLabel(t, span) {
  const d = new Date(t * 1000);
  const two = n => String(n).padStart(2, "0");
  if (span > 2 * 86400) return two(d.getDate()) + "." + two(d.getMonth() + 1);
  const hm = two(d.getHours()) + ":" + two(d.getMinutes());
  return span < 1200 ? hm + ":" + two(d.getSeconds()) : hm;
}
function legend(series) {
  const l = el("div", "legend");
  for (const x of series) {
    const k = el("span");
    const icon = s("svg", { width: x.bar ? 10 : 18, height: x.bar ? 10 : 6 });
    if (x.bar) icon.append(s("rect", { width: 10, height: 10, rx: 2, class: "f-" + x.c + "-c" }));
    else icon.append(s("line", { x1: 0, x2: 18, y1: 3, y2: 3, class: "line c-" + x.c + (x.dash ? " dash" : "") }));
    k.append(icon, document.createTextNode(x.name));
    l.append(k);
  }
  return l;
}
function drawChart(box, points, step, series) {
  box.classList.remove("loading");
  const usable = points.filter(p => series.some(x => p[x.k] != null));
  if (usable.length < 2) {
    box.replaceChildren(el("p", "no-data", "Данные появятся через несколько минут"));
    return;
  }
  const W = Math.max(280, box.clientWidth), H = 210, L = 74, R = 74, T = 10, B = 24;
  const max = niceMax(Math.max(...points.flatMap(p => series.map(x => p[x.k] || 0))));
  const t0 = points[0].t, t1 = points[points.length - 1].t;
  const X = t => L + (t - t0) / Math.max(1, t1 - t0) * (W - L - R);
  const Y = v => T + (1 - v / max) * (H - T - B);
  const svg = s("svg", { viewBox: `0 0 ${W} ${H}`, height: H, tabindex: 0, role: "img", "aria-label": "График скорости. Стрелками влево и вправо можно перемещаться по точкам." });
  for (let i = 0; i <= 2; i++) {
    const v = max * i / 2, y = Y(v);
    svg.append(s("line", { x1: L, x2: W - R, y1: y, y2: y, class: "grid-l" }));
    const t = s("text", { x: L - 8, y: y + 4, "text-anchor": "end", class: "axis" });
    t.textContent = bits(v);
    svg.append(t);
  }
  const ticks = Math.max(2, Math.min(6, Math.floor((W - L - R) / 90)));
  for (let i = 0; i <= ticks; i++) {
    const tt = t0 + (t1 - t0) * i / ticks;
    const t = s("text", { x: X(tt), y: H - 6, "text-anchor": i === 0 ? "start" : i === ticks ? "end" : "middle", class: "axis" });
    t.textContent = timeLabel(tt, t1 - t0);
    svg.append(t);
  }
  const ends = [];
  for (const x of series) {
    let d = "", prev = null, lastPt = null;
    for (const p of points) {
      const v = p[x.k];
      if (v == null) { prev = null; continue; }
      d += (prev != null && p.t - prev <= step * 2.5 ? "L" : "M") + X(p.t).toFixed(1) + " " + Y(v).toFixed(1);
      prev = p.t;
      lastPt = p;
    }
    if (!x.dash) {
      for (const seg of d.split("M").filter(Boolean)) {
        const nums = seg.split("L").map(q => q.trim().split(" "));
        if (nums.length < 2) continue;
        svg.append(s("path", { d: "M" + seg + "L" + nums[nums.length - 1][0] + " " + Y(0) + "L" + nums[0][0] + " " + Y(0) + "Z", class: "area f-" + x.c + (x.c === "via" || x.c === "dir" ? "-c" : "") }));
      }
    }
    svg.append(s("path", { d, class: "line c-" + x.c + (x.dash ? " dash" : "") }));
    if (lastPt) ends.push({ x, y: Y(lastPt[x.k]), px: X(lastPt.t) });
  }
  ends.sort((a, b) => a.y - b.y);
  for (let i = 1; i < ends.length; i++) if (ends[i].y - ends[i - 1].y < 14) ends[i].y = ends[i - 1].y + 14;
  for (const e of ends) {
    const t = s("text", { x: e.px + 8, y: Math.min(e.y + 4, H - B), class: "tag-t" });
    t.textContent = e.x.short;
    svg.append(t);
  }
  const hair = s("line", { y1: T, y2: H - B, class: "hair", visibility: "hidden" });
  svg.append(hair);
  const dots = series.map(x => {
    const c = s("circle", { r: 4, class: "dot f-" + x.c + (x.c === "via" || x.c === "dir" ? "-c" : ""), visibility: "hidden" });
    svg.append(c);
    return c;
  });
  let cur = -1;
  const tip = $("tip");
  const show = (i, cx, cy) => {
    cur = i;
    const p = points[i], px = X(p.t);
    hair.setAttribute("x1", px); hair.setAttribute("x2", px); hair.setAttribute("visibility", "visible");
    const kids = [el("time", "", new Date(p.t * 1000).toLocaleString("ru-RU", { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit" }))];
    series.forEach((x, n) => {
      const v = p[x.k];
      if (v == null) dots[n].setAttribute("visibility", "hidden");
      else { dots[n].setAttribute("cx", px); dots[n].setAttribute("cy", Y(v)); dots[n].setAttribute("visibility", "visible"); }
      const row = el("div");
      const icon = s("svg", { viewBox: "0 0 16 4" });
      icon.append(s("line", { x1: 0, x2: 16, y1: 2, y2: 2, class: "line c-" + x.c + (x.dash ? " dash" : "") }));
      row.append(icon, document.createTextNode(x.name), el("b", "", bits(v)));
      kids.push(row);
    });
    tip.replaceChildren(...kids);
    tip.hidden = false;
    const r = svg.getBoundingClientRect();
    const ax = cx != null ? cx : r.left + px / W * r.width, ay = cy != null ? cy : r.top + 20;
    const w = tip.offsetWidth, h = tip.offsetHeight;
    tip.style.left = Math.max(8, Math.min(innerWidth - w - 8, ax + 14)) + "px";
    tip.style.top = Math.max(8, Math.min(innerHeight - h - 8, ay - h - 10)) + "px";
  };
  const hide = () => {
    hair.setAttribute("visibility", "hidden");
    dots.forEach(c => c.setAttribute("visibility", "hidden"));
    tip.hidden = true;
    cur = -1;
  };
  const near = ev => {
    const r = svg.getBoundingClientRect();
    const t = t0 + ((ev.clientX - r.left) / r.width * W - L) / Math.max(1, W - L - R) * (t1 - t0);
    let best = 0;
    points.forEach((p, i) => { if (Math.abs(p.t - t) < Math.abs(points[best].t - t)) best = i; });
    return best;
  };
  svg.addEventListener("pointermove", ev => show(near(ev), ev.clientX, ev.clientY));
  svg.addEventListener("pointerleave", hide);
  svg.addEventListener("blur", hide);
  svg.addEventListener("keydown", ev => {
    if (ev.key !== "ArrowLeft" && ev.key !== "ArrowRight") return;
    ev.preventDefault();
    const i = cur < 0 ? points.length - 1 : cur + (ev.key === "ArrowLeft" ? -1 : 1);
    show(Math.max(0, Math.min(points.length - 1, i)));
  });
  box.replaceChildren(legend(series), svg);
}

const S_RX = { k: "rx", c: "rx", name: "Принято", short: "принято" };
const S_TX = { k: "tx", c: "tx", name: "Отдано", short: "отдано", dash: true };
function renderCharts(d) {
  const pts = d.points;
  const s1 = pts.map(p => ({ t: p.t, rx: p.s1Rx, tx: p.s1Tx }));
  const s2 = pts.map(p => ({ t: p.t, rx: p.s2Rx, tx: p.s2Tx }));
  const split = pts.map(p => ({ t: p.t, via: p.via, dir: p.direct }));
  drawChart($("chart-s1"), s1, d.step, [S_RX, S_TX]);
  drawChart($("chart-s2"), s2, d.step, [S_RX, S_TX]);
  drawChart($("chart-split"), split, d.step, [
    { k: "via", c: "via", name: "Через сервер 2", short: "сервер 2" },
    { k: "dir", c: "dir", name: "Напрямую, Россия", short: "напрямую", dash: true },
  ]);
}

// ---------- страница трафика ----------
function setAll(key, text, bad) {
  document.querySelectorAll(`[data-v="${key}"]`).forEach(e => {
    e.textContent = text;
    e.classList.toggle("bad-state", !!bad);
  });
}
function setFlow(key, bps) {
  const on = bps > 1000;
  document.querySelectorAll(`[data-flow="${key}"]`).forEach(e => {
    e.classList.toggle("on", on);
    e.classList.toggle("fast", bps > 20e6);
    e.style.strokeWidth = on ? String(Math.min(6, 2.5 + Math.log10(Math.max(1, bps / 1e5)))) : "";
  });
}
function fitPills() {
  document.querySelectorAll(".pill").forEach(g => {
    const t = g.querySelector("text"), r = g.querySelector("rect");
    let w = 0;
    try { w = t.getComputedTextLength(); } catch (_) { return; }
    if (!w) return;
    const cx = Number(t.getAttribute("x"));
    r.setAttribute("width", w + 22);
    r.setAttribute("x", cx - (w + 22) / 2);
  });
}
function renderRoute(d) {
  const n = d.summary.now, s2On = !!n.s2;
  const s2Bps = s2On ? n.s2Rx + n.s2Tx : 0;
  setAll("dev", bits(n.devices));
  setAll("via", bits(n.via));
  setAll("direct", bits(n.direct));
  setAll("s2", s2On ? bits(s2Bps) : "нет данных");
  setAll("online", "подключено: " + d.online);
  const s2name = d.uplink.label && d.uplink.exits > 1 ? short(d.uplink.label, 15) : "на связи";
  setAll("s2state", d.uplink.ok ? s2name : "нет связи", !d.uplink.ok);
  $("s2-hint").textContent = d.uplink.label && d.uplink.exits > 1
    ? "Скорость на внешнем интерфейсе. Сейчас: " + d.uplink.label
    : "Скорость на внешнем интерфейсе";
  const yt = ytData && ytData.mode !== "exit";
  setAll("direct-name", yt ? "российские сайты и YouTube" : "российские сайты");
  setAll("direct-short", yt ? "Россия и YouTube" : "российские сайты");
  setFlow("dev", n.devices);
  setFlow("via", n.via);
  setFlow("direct", n.direct);
  setFlow("s2", s2Bps);
  fitPills();
}
function tile(label, value, sub) {
  const t = el("div", "tile");
  t.append(el("span", "t-label", label), el("span", "t-value", value), el("span", "t-sub", sub));
  return t;
}
function renderTiles(d) {
  const S = d.summary, n = S.now;
  const dev = S.today.via + S.today.direct;
  $("tiles").replaceChildren(
    tile("Сервер 1 сейчас", bits(n.s1Rx + n.s1Tx), "за месяц " + bytes(S.month.s1Rx + S.month.s1Tx)),
    tile("Сервер 2 сейчас", n.s2 ? bits(n.s2Rx + n.s2Tx) : "нет данных", "за месяц " + bytes(S.month.s2Rx + S.month.s2Tx)),
    tile("Устройства сегодня", bytes(dev), "за месяц " + bytes(S.month.via + S.month.direct)),
    tile("Подключено", String(d.online), "пользователей всего: " + d.users.length),
  );
}
function table(id, head, rows) {
  const t = $(id);
  const thead = el("tr");
  head.forEach((h, i) => thead.append(el("th", i ? "num" : "", h)));
  const body = rows.map(r => {
    const tr = el("tr");
    r.forEach((c, i) => tr.append(el("td", i ? "num" : "", c)));
    return tr;
  });
  t.replaceChildren(thead, ...body);
}
function hbars(id, rows, empty) {
  const box = $(id);
  if (!rows.length) { box.replaceChildren(el("p", "no-data", empty)); return; }
  const max = Math.max(1, ...rows.map(r => r.v));
  const g = el("div", "hbars");
  for (const r of rows) {
    const track = el("span", "h-track"), fill = el("span", "h-fill " + (r.c || ""));
    fill.style.width = Math.max(0.8, r.v / max * 100) + "%";
    track.append(fill);
    g.append(el("span", "h-label", r.label), track, el("span", "h-val", bytes(r.v)));
  }
  box.replaceChildren(g);
}
function dailyChart(days) {
  const box = $("chart-daily");
  if (!days.some(d => d.via + d.direct > 0)) {
    box.replaceChildren(el("p", "no-data", "Данные появятся в течение суток"));
    return;
  }
  const W = Math.max(280, box.clientWidth || 560), H = 200, L = 58, R = 6, T = 8, B = 22;
  const vals = days.map(d => d.via + d.direct);
  const unit = Math.pow(1024, 3);
  const niceB = v => { const p = Math.pow(1024, Math.floor(Math.log(Math.max(v, 1)) / Math.log(1024))); const q = v / p; for (const m of [1, 2, 5, 10, 20, 50, 100, 200, 500, 1000]) if (m >= q) return m * p; return 1000 * p; };
  const max = niceB(Math.max(...vals));
  const Y = v => T + (1 - v / max) * (H - T - B);
  const step = (W - L - R) / days.length, bw = Math.max(3, step - 2);
  const svg = s("svg", { viewBox: `0 0 ${W} ${H}`, height: H, role: "img", "aria-label": "Трафик устройств по дням, столбцы" });
  for (let i = 0; i <= 2; i++) {
    const v = max * i / 2, y = Y(v);
    svg.append(s("line", { x1: L, x2: W - R, y1: y, y2: y, class: "grid-l" }));
    const t = s("text", { x: L - 8, y: y + 4, "text-anchor": "end", class: "axis" });
    t.textContent = bytes(v);
    svg.append(t);
  }
  const tip = $("tip");
  days.forEach((d, i) => {
    const x = L + i * step + 1;
    const yVia = Y(d.via), yAll = Y(d.via + d.direct);
    if (d.via > 0) svg.append(s("rect", { x, y: yVia, width: bw, height: Math.max(1, Y(0) - yVia), rx: 2, class: "f-via-c" }));
    if (d.direct > 0) svg.append(s("rect", { x, y: yAll, width: bw, height: Math.max(1, yVia - yAll - 2), rx: 2, class: "f-dir-c" }));
    if (i % Math.ceil(days.length / Math.floor((W - L) / 54)) === 0) {
      const t = s("text", { x: x + bw / 2, y: H - 6, "text-anchor": "middle", class: "axis" });
      t.textContent = d.day.slice(8) + "." + d.day.slice(5, 7);
      svg.append(t);
    }
    const hit = s("rect", { x: L + i * step, y: T, width: step, height: H - T - B, class: "bar-hit" });
    hit.addEventListener("pointermove", ev => {
      const row = (name, c, v) => { const r = el("div"); const ic = s("svg", { viewBox: "0 0 16 4" }); ic.append(s("line", { x1: 0, x2: 16, y1: 2, y2: 2, class: "line c-" + c })); r.append(ic, document.createTextNode(name), el("b", "", bytes(v))); return r; };
      tip.replaceChildren(el("time", "", d.day.slice(8) + "." + d.day.slice(5, 7) + "." + d.day.slice(0, 4)), row("Через сервер 2", "via", d.via), row("Напрямую", "dir", d.direct));
      tip.hidden = false;
      tip.style.left = Math.max(8, Math.min(innerWidth - tip.offsetWidth - 8, ev.clientX + 14)) + "px";
      tip.style.top = Math.max(8, ev.clientY - tip.offsetHeight - 10) + "px";
    });
    hit.addEventListener("pointerleave", () => { tip.hidden = true; });
    svg.append(hit);
  });
  box.replaceChildren(legend([{ c: "via", name: "Через сервер 2", bar: true }, { c: "dir", name: "Напрямую, Россия", bar: true }]), svg);
}
function renderTotals(d) {
  const S = d.summary, M = S.month;
  dailyChart(S.daily);
  hbars("month-bars", [
    { label: "Сервер 1 принял", v: M.s1Rx, c: "rx" },
    { label: "Сервер 1 отдал", v: M.s1Tx, c: "tx" },
    { label: "Сервер 2 принял", v: M.s2Rx, c: "rx" },
    { label: "Сервер 2 отдал", v: M.s2Tx, c: "tx" },
    { label: "Через сервер 2", v: M.via, c: "via" },
    { label: "Напрямую", v: M.direct, c: "dir" },
  ], "За месяц данных пока нет");
  hbars("user-bars", d.users.map(u => ({ label: u.name, v: u.monthDown + u.monthUp })).sort((a, b) => b.v - a.v), "Пользователей пока нет");
  const row = (name, f) => [name, f(S.today), f(S.month), f(S.prevMonth)];
  table("totals", ["", "Сегодня", "Этот месяц", "Прошлый месяц"], [
    row("Сервер 1, принято", t => bytes(t.s1Rx)),
    row("Сервер 1, отдано", t => bytes(t.s1Tx)),
    row("Сервер 2, принято", t => bytes(t.s2Rx)),
    row("Сервер 2, отдано", t => bytes(t.s2Tx)),
    row("Устройства через сервер 2", t => bytes(t.via)),
    row("Устройства напрямую", t => bytes(t.direct)),
  ]);
  table("user-totals", ["Пользователь", "Скорость", "Сегодня", "За месяц"],
    d.users.map(u => [u.name, u.online ? bits(u.downBps + u.upBps) : "нет",
      bytes(u.todayDown + u.todayUp), bytes(u.monthDown + u.monthUp)]));
  table("daily-rows", ["День", "Через сервер 2", "Напрямую"],
    S.daily.filter(x => x.via + x.direct > 0).reverse().map(x => [x.day.slice(8) + "." + x.day.slice(5, 7), bytes(x.via), bytes(x.direct)]));
}
function renderTraffic(d) {
  renderRoute(d);
  renderTiles(d);
  // Пока открыта подсказка, графики не перерисовываем: иначе она останется висеть без своего столбца.
  if ($("tip").hidden) {
    renderCharts(d);
    renderTotals(d);
  }
  document.querySelectorAll("[data-range]").forEach(b => b.setAttribute("aria-pressed", b.dataset.range === range));
}
document.querySelectorAll("[data-table]").forEach(b => {
  b.onclick = () => { const t = $(b.dataset.table); t.hidden = !t.hidden; b.textContent = t.hidden ? "Таблица" : "Скрыть таблицу"; };
});
document.querySelectorAll("[data-range]").forEach(b => {
  b.onclick = () => {
    range = b.dataset.range;
    document.querySelectorAll(".chart").forEach(c => c.classList.add("loading"));
    refresh();
  };
});
let rz = null;
addEventListener("resize", () => {
  clearTimeout(rz);
  rz = setTimeout(() => { if (page === "traffic" && last) { renderCharts(last); renderTotals(last); fitPills(); } }, 150);
});

// ---------- страница серверов ----------
function meter(label, value, share) {
  const m = el("div", "meter"), top = el("div", "meter-top"), bar = el("div", "meter-bar"), fill = el("i", share > 0.85 ? "high" : "");
  top.append(el("span", "", label), el("b", "", value));
  fill.style.width = Math.min(100, Math.max(1, share * 100)) + "%";
  bar.append(fill);
  m.append(top, bar);
  return m;
}
function hostCard(id, title, h, wanRx, wanTx, emptyText, state) {
  const box = $(id);
  const head = el("div", "host-head");
  head.append(el("h2", "", title), el("span", "tag " + state[0], state[1]));
  const kids = [head];
  if (!h) {
    kids.push(el("p", "", emptyText));
    box.replaceChildren(...kids);
    return;
  }
  const row = el("div", "host-rows");
  const pair = (k, v) => { const s1 = el("span", "", k + " "); s1.append(el("b", "", v)); return s1; };
  row.append(pair("Принимает", bits(wanRx)), pair("Отдаёт", bits(wanTx)));
  const c = cpuInfo(h);
  kids.push(row, meter("Процессор", c.text, c.frac));
  kids.push(meter("Память", bytes(h.memTotal - h.memAvail) + " из " + bytes(h.memTotal), (h.memTotal - h.memAvail) / Math.max(1, h.memTotal)));
  kids.push(meter("Диск занят", bytes(h.diskTotal - h.diskFree) + " из " + bytes(h.diskTotal), (h.diskTotal - h.diskFree) / Math.max(1, h.diskTotal)));
  const up = el("div", "host-rows");
  up.append(pair("Без перезагрузки", uptime(h.uptime)));
  kids.push(up);
  box.replaceChildren(...kids);
}
// cpuInfo: настоящая загрузка процессора и средняя за 5 минут. Старый агент на сервере 2
// присылает только среднюю нагрузку (load average): тогда показываем её с пометкой.
function cpuInfo(h) {
  const pct = v => num(Math.min(100, Math.max(0, v * 100)), 0) + " %";
  if (typeof h.cpu !== "number") {
    const l = h.load1 / Math.max(1, h.cpus);
    return { text: pct(l) + " (по средней нагрузке)", frac: Math.min(1, l) };
  }
  if (h.cpu < 0) return { text: "измеряется…", frac: 0 };
  return { text: pct(h.cpu) + ", за 5 мин " + pct(h.cpuAvg), frac: Math.min(1, h.cpu) };
}
function short(t, n) { return t.length > n ? t.slice(0, n - 1) + "…" : t; }
function renderServers(d, x) {
  const n = d.summary.now;
  hostCard("host-1", "Сервер 1", n.s1, n.s1Rx, n.s1Tx, "", ["on", "Работает"]);
  renderExits(x);
  const name = d.uplink.label ? "«" + d.uplink.label + "»" : "сервер 2";
  $("uplink-state").textContent = d.uplink.ok
    ? "Связь с " + (d.uplink.label ? "сервером " + name : "сервером 2") + " есть, последнее рукопожатие " + ago(d.uplink.handshakeAge) + "."
    : "Связи с " + (d.uplink.label ? "сервером " + name : "сервером 2") + " нет. Нажми «Переподключить» и проверь, включён ли сервер.";
}

// ---------- обслуживание серверов ----------
let sysData = null;
const sysDate = t => new Date(t * 1000).toLocaleString("ru-RU", { day: "numeric", month: "long", hour: "2-digit", minute: "2-digit" });
function renderSystem(sd) {
  sysData = sd;
  const running = sd.job.state === "running";
  $("sys-list").replaceChildren(...sd.servers.map(sv => {
    const row = el("div", "exit");
    const info = el("div"), title = el("div", "exit-title");
    title.append(document.createTextNode(sv.label));
    if (sv.active) title.append(el("span", "tag brand", "Через него идёт трафик"));
    if (sv.reboot) title.append(el("span", "tag warn", "Нужна перезагрузка"));
    if (sv.updates > 0) title.append(el("span", "tag warn", "Обновлений: " + sv.updates + (sv.security ? ", из них безопасности: " + sv.security : "")));
    else if (sv.updates === 0) title.append(el("span", "tag on", "Обновлений нет"));
    const sub = [];
    if (sv.error) sub.push("не удалось проверить: " + sv.error);
    sub.push(sv.checked ? "проверено " + sysDate(sv.checked) : "ещё не проверялось");
    info.append(title, el("div", "exit-sub", sub.join(" · ")));
    const act = el("div", "actions");
    if (sv.updates > 0) {
      const up = btn("Установить обновления", () => sysUpgrade(sv));
      up.disabled = running;
      act.append(up);
    }
    const rs = btn("Перезапустить каскад", () => sysRestart(sv)), rb = btn("Перезагрузить", () => sysReboot(sv));
    rs.disabled = rb.disabled = running;
    rb.classList.add("danger");
    act.append(rs, rb);
    row.append(info, act);
    return row;
  }));
  $("btn-sys-check").disabled = running;
  const msg = $("sys-msg"), who = (sd.servers.find(v => v.target === sd.job.target) || {}).label || "";
  msg.hidden = sd.job.state === "idle";
  if (running) {
    msg.className = "upd-msg";
    msg.textContent = sd.job.action === "upgrade" ? "Устанавливаю обновления: " + who + "…" : "Проверяю обновления на серверах…";
  } else if (sd.job.state === "done" && sd.job.action === "upgrade") {
    msg.className = "upd-msg " + (sd.job.result === "ok" ? "ok" : "bad");
    msg.textContent = sd.job.result === "ok" ? "Обновления на «" + who + "» установлены." : sd.job.result;
  } else if (sd.job.state === "done") {
    msg.className = "upd-msg ok";
    msg.textContent = "Проверено.";
  } else if (sd.job.state === "failed") {
    msg.className = "upd-msg bad";
    msg.textContent = "Прервалось. Подробности в журнале ниже.";
  }
  const log = sd.log || [];
  $("sys-log").hidden = !log.length || sd.job.state === "idle";
  $("sys-log").textContent = log.join("\n");
  $("sys-log").scrollTop = $("sys-log").scrollHeight;
}
async function sysDo(path, target, okText) {
  $("sys-error").hidden = true;
  try { await api("system/" + path, { method: "POST", body: { target } }); toast(okText); }
  catch (e) { $("sys-error").textContent = e.message; $("sys-error").hidden = false; }
  refresh();
}
function sysTrafficNote(sv) {
  if (sv.target === "entry") return "Все устройства потеряют связь";
  if (!sv.active) return "Трафик через этот сервер сейчас не идёт, устройства ничего не заметят.";
  const x = exitsData;
  return x && x.auto && x.items.length > 1
    ? "Через этот сервер сейчас идёт зарубежный трафик. Автопереключение переведёт его на другой сервер, а потом вернёт."
    : "Через этот сервер сейчас идёт зарубежный трафик: зарубежные сайты на устройствах пропадут";
}
async function sysReboot(sv) {
  const note = sysTrafficNote(sv);
  const text = sv.target === "entry"
    ? note + " на 1–2 минуты. Панель тоже станет недоступна и откроется сама, когда сервер поднимется."
    : (sv.active && !note.includes("Автопереключение") ? note + " на 1–2 минуты." : note);
  if (!await confirmBox("Перезагрузить «" + sv.label + "»?", text, "Перезагрузить")) return;
  sysDo("reboot", sv.target, sv.target === "entry"
    ? "Сервер 1 перезагружается. Панель откроется сама через 1–2 минуты"
    : "«" + sv.label + "» перезагружается");
}
async function sysRestart(sv) {
  const text = sv.target === "entry"
    ? "Туннели, сервер имён и программа обхода на сервере 1 перезапустятся, а правила применятся заново. Связь у всех устройств пропадёт на несколько секунд. Сам сервер не перезагружается."
    : "Туннель каскада на этом сервере перезапустится. " + (sv.active ? "Зарубежные сайты на устройствах пропадут на несколько секунд." : "Трафик через него сейчас не идёт, устройства ничего не заметят.");
  if (!await confirmBox("Перезапустить каскад на «" + sv.label + "»?", text, "Перезапустить")) return;
  toast("Перезапускаю…");
  sysDo("restart", sv.target, "Каскад на «" + sv.label + "» перезапущен");
}
async function sysUpgrade(sv) {
  const text = "Займёт несколько минут. Связь обычно не прерывается, иногда службы перезапускаются на секунды. Если обновится ядро, понадобится перезагрузка: панель покажет метку «Нужна перезагрузка».";
  if (!await confirmBox("Установить обновления Ubuntu на «" + sv.label + "» (" + sv.updates + ")?", text, "Установить")) return;
  sysDo("upgrade", sv.target, "Установка обновлений запущена");
}
$("btn-sys-check").onclick = () => sysDo("check", "entry", "Проверка запущена");

// ---------- выходные серверы ----------
let exitsData = null, xaddTimer = null;
const XADD_STEPS = ["Данные", "Настройка сервера", "Туннель", "Статистика"];
function exitState(e) {
  if (e.ok) return ["on", "На связи"];
  return ["off", "Нет связи"];
}
function exitRow(e, total) {
  const row = el("div", "exit" + (e.active ? " active" : ""));
  const info = el("div"), title = el("div", "exit-title");
  title.append(document.createTextNode(e.label));
  if (e.active) title.append(el("span", "tag brand", "Через него идёт трафик"));
  if (e.primary && !e.active) title.append(el("span", "tag warn", "Основной"));
  else if (e.primary && total > 1) title.append(el("span", "tag", "Основной"));
  const st = exitState(e);
  title.append(el("span", "tag " + st[0], st[1]));
  const sub = [e.ip, "SSH " + e.sshPort];
  if (e.handshakeAge >= 0) sub.push("рукопожатие " + ago(e.handshakeAge));
  info.append(title, el("div", "exit-sub", sub.join(" · ")));

  const stats = el("div", "exit-stats");
  const pair = (k, v) => { const p = el("span", "", k + " "); p.append(el("b", "", v)); return p; };
  if (e.host) {
    const h = e.host;
    stats.append(pair("Принимает", bits(e.rxBps)), pair("Отдаёт", bits(e.txBps)),
      pair("Процессор", cpuInfo(h).text),
      pair("Память", num((h.memTotal - h.memAvail) / Math.max(1, h.memTotal) * 100, 0) + " %"),
      pair("Без перезагрузки", uptime(h.uptime)));
  } else {
    stats.append(el("span", "", "Статистики нет. Поставить: awg-cascade agent-install " + e.id));
  }

  const act = el("div", "actions");
  if (!e.active) act.append(btn("Переключить на него", () => exitUse(e)));
  else if (!e.primary) act.append(btn("Сделать основным", () => exitUse(e)));
  act.append(btn("Переименовать", () => exitRename(e)), btn("Переподключить", () => exitReconnect(e)));
  const del = btn("Удалить", () => exitDelete(e));
  del.classList.add("danger");
  if (total < 2) { del.disabled = true; del.title = "Это единственный сервер 2. Сначала добавь другой"; }
  act.append(del);
  info.append(stats);
  row.append(info, act);
  return row;
}
function renderExits(x) {
  exitsData = x;
  const box = $("exits");
  if (!x.items.length) {
    box.replaceChildren(el("p", "empty", "Сервер 2 ещё не подключён."));
  } else {
    box.replaceChildren(...x.items.map(e => exitRow(e, x.items.length)));
  }
  $("xadd-open").disabled = !x.items.length || x.items.length >= x.max;
  $("auto-tag").className = "tag " + (x.auto ? "on" : "off");
  $("auto-tag").textContent = x.auto ? "Включено" : "Выключено";
  $("auto-btn").textContent = x.auto ? "Выключить" : "Включить";
  $("auto-hint").textContent = x.items.length > 1
    ? "Если сервер, через который идёт трафик, не отвечает около минуты, трафик перейдёт на другой. Когда основной сервер снова ответит, трафик вернётся на него."
    : "Нужно хотя бы два сервера: если сервер, через который идёт трафик, не отвечает около минуты, трафик перейдёт на другой.";
  const ev = x.events || [];
  $("exit-events").hidden = !ev.length;
  $("exit-events-list").replaceChildren(...ev.map(e => {
    const li = el("li"), t = el("time", "", new Date(e.t * 1000).toLocaleString("ru-RU", { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" }));
    li.append(t, document.createTextNode(e.text));
    return li;
  }));
}
async function exitDo(path, opt, okText) {
  try { await api(path, opt); toast(okText); }
  catch (e) { toast(e.message); }
  refresh();
}
async function exitUse(e) {
  const title = e.active ? "Сделать «" + e.label + "» основным?" : "Переключить на «" + e.label + "»?";
  const text = e.active
    ? "Трафик уже идёт через этот сервер. Автопереключение будет возвращать трафик на него."
    : "Зарубежный трафик всех устройств пойдёт через этот сервер, он станет основным. Открытые соединения переподключатся.";
  if (!await confirmBox(title, text, e.active ? "Сделать основным" : "Переключить")) return;
  exitDo("exits/" + e.id + "/use", { method: "POST" }, "Трафик идёт через «" + e.label + "»");
}
async function exitReconnect(e) {
  const text = e.active ? "Зарубежные сайты на устройствах пропадут на несколько секунд." : "Трафик через этот сервер сейчас не идёт, устройства ничего не заметят.";
  if (!await confirmBox("Переподключить «" + e.label + "»?", text, "Переподключить")) return;
  toast("Переподключаю…");
  exitDo("exits/" + e.id + "/reconnect", { method: "POST" }, "Связь с «" + e.label + "» восстановлена");
}
async function exitDelete(e) {
  const text = "С сервера будет снят туннель каскада и закрыт вход для сервера 1." +
    (e.active ? " Трафик сначала перейдёт на другой сервер." : "");
  if (!await confirmBox("Удалить «" + e.label + "»?", text, "Удалить")) return;
  toast("Удаляю…");
  exitDo("exits/" + e.id, { method: "DELETE" }, "Сервер «" + e.label + "» удалён");
}
let renameId = null;
function exitRename(e) {
  renameId = e.id;
  $("rename-input").value = e.label;
  $("rename-error").hidden = true;
  $("rename-dialog").showModal();
  $("rename-input").select();
}
$("rename-cancel").onclick = () => $("rename-dialog").close();
$("rename-form").onsubmit = async ev => {
  ev.preventDefault();
  const err = $("rename-error");
  err.hidden = true;
  try {
    await api("exits/" + renameId + "/rename", { method: "POST", body: { label: $("rename-input").value } });
    $("rename-dialog").close();
    toast("Название сохранено");
    refresh();
  } catch (e) { err.textContent = e.message; err.hidden = false; }
};
$("auto-btn").onclick = async ev => {
  if (!exitsData) return;
  const on = !exitsData.auto;
  ev.target.disabled = true;
  await exitDo("exits/auto", { method: "POST", body: { on } }, on ? "Автопереключение включено" : "Автопереключение выключено");
  ev.target.disabled = false;
};

function xaddShow(run) { $("xadd-form").hidden = run; $("xadd-run").hidden = !run; }
function renderXadd(j) {
  const step = j.step || 0, done = !j.running;
  $("xadd-steps").replaceChildren(...XADD_STEPS.map((name, i) => {
    const n = i + 1;
    const cls = done && !j.failed ? "done" : n < step ? "done" : n === step && !done ? "now" : "";
    return el("li", cls, name);
  }));
  const log = j.log || [];
  $("xadd-log").textContent = log.join("\n");
  $("xadd-log").hidden = !log.length;
  $("xadd-log").scrollTop = $("xadd-log").scrollHeight;
  if (j.running) {
    $("xadd-run-title").textContent = "Подключаю сервер";
    $("xadd-run-text").textContent = "Обычно это занимает несколько минут. Окно можно закрыть: подключение продолжится.";
  } else if (j.failed) {
    $("xadd-run-title").textContent = "Сервер не добавлен";
    $("xadd-run-text").textContent = j.error || "Подробности ниже";
  } else {
    $("xadd-run-title").textContent = "Сервер добавлен";
    $("xadd-run-text").textContent = "Чтобы пустить трафик через него, нажми «Переключить на него» в списке серверов.";
  }
  $("xadd-back").hidden = !j.failed || j.running;
}
async function pollXadd() {
  clearTimeout(xaddTimer);
  xaddTimer = null;
  let x;
  try { x = await api("exits"); } catch (_) { xaddTimer = setTimeout(pollXadd, 2000); return; }
  renderXadd(x.job);
  if (x.job.running) xaddTimer = setTimeout(pollXadd, 1500);
  else if (page === "servers") refresh();
}
$("xadd-open").onclick = async () => {
  $("xadd-error").hidden = true;
  const x = exitsData || await api("exits");
  if (x.job && x.job.running) { xaddShow(true); renderXadd(x.job); $("xadd-dialog").showModal(); pollXadd(); return; }
  $("xadd-form").reset();
  $("xadd-port").value = 22;
  xaddShow(false);
  $("xadd-dialog").showModal();
  $("xadd-ip").focus();
};
$("xadd-cancel").onclick = () => $("xadd-dialog").close();
$("xadd-close").onclick = () => $("xadd-dialog").close();
$("xadd-back").onclick = () => { $("xadd-pass").value = ""; xaddShow(false); $("xadd-pass").focus(); };
$("xadd-dialog").addEventListener("close", () => { clearTimeout(xaddTimer); xaddTimer = null; refresh(); });
$("xadd-form").onsubmit = async ev => {
  ev.preventDefault();
  const err = $("xadd-error");
  err.hidden = true;
  try {
    await api("exits", { method: "POST", body: {
      ip: $("xadd-ip").value.trim(), port: Number($("xadd-port").value),
      password: $("xadd-pass").value, label: $("xadd-label").value,
    } });
    $("xadd-pass").value = "";
    xaddShow(true);
    renderXadd({ running: true, step: 1, log: [] });
    pollXadd();
  } catch (e) { err.textContent = e.message; err.hidden = false; }
};

// ---------- страница YouTube ----------
const MARK = { good: ["on", "Помогло"], bad: ["off", "Не помогло"] };
function optRow(o) {
  const row = el("div", "opt" + (o.active ? " active" : ""));
  const info = el("div"), title = el("div", "opt-title");
  title.append(document.createTextNode(o.name));
  if (o.active) title.append(el("span", "tag brand", "Сейчас включено"));
  if (MARK[o.mark]) title.append(el("span", "tag " + MARK[o.mark][0], MARK[o.mark][1]));
  info.append(title, el("div", "opt-desc", o.desc));
  const side = el("div", "opt-side");
  if (!o.active) side.append(ytBtn("Включить", o.run));
  else if (o.markId) {
    side.append(ytBtn("Помогло", () => setMark(o.markId, "good")));
    side.append(ytBtn(o.next ? "Не помогло, следующий" : "Не помогло", async () => {
      await setMark(o.markId, "bad");
      if (o.next) await o.next();
    }));
  }
  row.append(info, side);
  return row;
}
function ytBtn(text, fn) {
  const b = el("button", "small", text);
  b.type = "button";
  b.onclick = async () => {
    const err = $("yt-error");
    err.hidden = true;
    document.querySelectorAll("#page-youtube button").forEach(x => { x.disabled = true; });
    try { await fn(); } catch (e) { err.textContent = e.message; err.hidden = false; }
    await refresh();
    document.querySelectorAll("#page-youtube button").forEach(x => { x.disabled = false; });
  };
  return b;
}
async function setMark(id, mark) { await api("youtube/mark", { method: "POST", body: { id, mark } }); }
async function setMode(mode) {
  await api("youtube/mode", { method: "POST", body: { mode } });
  toast("Режим изменён. Переподключи VPN на устройстве и проверь видео.");
}
async function setPreset(id) {
  if (id === "warp") toast("Подключаю WARP, это может занять до двух минут");
  await api("youtube/preset", { method: "POST", body: { id } });
  toast("Способ включён. Переподключи VPN на устройстве и проверь видео.");
}
function appVia2Row(on) {
  const row = el("div", "opt" + (on ? " active" : ""));
  const info = el("div"), title = el("div", "opt-title");
  title.append(document.createTextNode("Главная и поиск приложения через сервер 2"));
  title.append(el("span", "tag " + (on ? "on" : "off"), on ? "Включено" : "Выключено"));
  info.append(title, el("div", "opt-desc", "В приложении YouTube на телефонах главная и поиск идут через сервер 2, а видео остаётся на сервере 1. С сервера 1 этот адрес глушат, и без этого приложение показывает пустую главную. Трафика через сервер 2 немного, но приложение может показывать рекламу."));
  const side = el("div", "opt-side");
  side.append(ytBtn(on ? "Выключить" : "Включить", async () => {
    await api("youtube/app-via2", { method: "POST", body: { on: !on } });
    toast("Готово. Переподключи VPN на телефоне и перезапусти приложение YouTube.");
  }));
  row.append(info, side);
  return row;
}
function renderYoutube(y) {
  ytData = y;
  if (document.querySelector("#page-youtube button:focus")) return;
  $("yt-base").replaceChildren(
    optRow({ name: "Через сервер 2", desc: "Самый надёжный вариант. Российский сервер не участвует в обходе.", active: y.mode === "exit", run: () => setMode("exit") }),
    optRow({ name: "С сервера 1 без обхода", desc: "YouTube идёт напрямую. Подойдёт, если хостер его не замедляет.", active: y.mode === "direct", mark: y.directMark, markId: "direct", run: () => setMode("direct"), next: () => setPreset(y.presets[0].id) }),
  );
  if (y.mode !== "exit") $("yt-base").append(appVia2Row(y.appVia2 === true));
  renderAuto(y.auto || { state: "idle", items: [] }, y);
  const blocks = [];
  let box = null, head = null;
  y.presets.forEach((p, i) => {
    if (p.group !== head) {
      head = p.group;
      box = el("div", "card opts");
      blocks.push(el("h3", "opt-group", head), box);
    }
    const nxt = y.presets[i + 1];
    box.append(optRow({ name: p.name, desc: p.desc, mark: p.mark, markId: p.id, active: y.mode === "bypass" && y.preset === p.id,
      run: () => setPreset(p.id), next: nxt ? () => setPreset(nxt.id) : () => setMode("exit") }));
  });
  $("yt-presets").replaceChildren(...blocks);
  renderSearch(y.search || { state: "idle" });
}
let autoShowDetails = false;
function renderAuto(a, y) {
  const box = $("yt-auto");
  if (!box) return;
  const row = el("div", "opt" + (a.state === "running" ? " active" : ""));
  const info = el("div"), title = el("div", "opt-title");
  title.append(document.createTextNode("Автоподбор стратегии (быстрый)"));
  let desc = "За 1–2 минуты проверяет все готовые стратегии (tpws, zapret2 nfqws2, ByeDPI) на соединениях к YouTube, Google Video и служебному адресу приложений YouTube. Включает лучшую: сначала ту, что подходит и браузеру, и приложениям на телефонах." + (y && y.appVia2 ? " Главная и поиск приложения идут через сервер 2, поэтому способу достаточно открывать видео." : "");
  if (a.state === "running") {
    const pct = a.total > 0 ? Math.round((a.current / a.total) * 100) : 0;
    title.append(el("span", "tag brand", `Проверка ${a.current || 1} из ${a.total || 16}`));
    desc = (a.currentName ? `Сейчас проверяется: «${a.currentName}» (${a.currentId}). ` : "Подготовка к проверке... ") + "Страницу можно не закрывать — результаты обновляются на ходу.";
    const bar = el("div", "meter-bar auto-bar"), fill = el("i", "");
    fill.style.width = Math.max(4, pct) + "%";
    bar.append(fill);
    info.append(title, el("div", "opt-desc", desc), bar);
  } else {
    const appsNote = " Но служебный адрес приложений YouTube с сервера 1 не открылся ни с одной стратегией: в браузере YouTube будет работать, а приложение на телефоне может не показывать главную и поиск. Для телефонов включи выше «Главная и поиск приложения через сервер 2».";
    if (a.state === "done" && a.result === "found") {
      title.append(el("span", "tag on", "Подобрана: " + (a.bestName || a.best)));
      if (a.bestApps === false) title.append(el("span", "tag warn", "Только для браузера"));
      desc = `Лучшая стратегия «${a.bestName || a.best}» автоматически включена и отмечена «Помогло».` +
        (a.bestApps === false ? appsNote : " Она подходит и браузеру, и приложениям. Если длинное видео всё же буферизуется, выбери другую из прошедших проверку ниже.");
    } else if (a.state === "done" && a.result === "nobypass") {
      title.append(el("span", "tag on", "Обход не нужен"));
      if (a.bestApps === false) title.append(el("span", "tag warn", "Только для браузера"));
      desc = "Сервер 1 открывает YouTube и Google Video напрямую без замедления. Включён режим «С сервера 1 без обхода»." + (a.bestApps === false ? appsNote : "");
    } else if (a.state === "done") {
      title.append(el("span", "tag warn", "Стратегия не найдена"));
      desc = "Ни один из быстрых способов не дал стабильного ответа от серверов YouTube. Рекомендуется режим «Через сервер 2» или глубокий подбор blockcheck2.";
    } else if (a.state === "failed") {
      title.append(el("span", "tag warn", "Прервался"));
      desc = "Автоподбор был прерван. Можно запустить его заново.";
    }
    info.append(title, el("div", "opt-desc", desc));
  }
  const side = el("div", "opt-side");
  if (a.state === "running") {
    const stopBtn = el("button", "small danger", "Остановить");
    stopBtn.type = "button";
    stopBtn.onclick = async () => {
      stopBtn.disabled = true;
      try {
        await api("youtube/stop", { method: "POST" });
        toast("Автоподбор остановлен");
        renderAuto({ ...a, state: "failed" }, y);
      } catch (err) {
        toast("Ошибка остановки: " + err.message);
      }
    };
    side.append(stopBtn);
  } else {
    if (Array.isArray(a.items) && a.items.length > 0) {
      const toggle = el("button", "small ghost", autoShowDetails ? "Скрыть отчёт" : `Отчёт (${a.items.filter(x => x.status === "ok" || x.status === "web").length}/${a.items.length})`);
      toggle.type = "button";
      toggle.onclick = () => { autoShowDetails = !autoShowDetails; renderAuto(a, y); };
      side.append(toggle);
    }
    side.append(ytBtn(a.state === "idle" ? "Подобрать автоматически" : "Проверить заново", async () => {
      autoShowDetails = true;
      await api("youtube/auto", { method: "POST" });
      toast("Быстрый автоподбор запущен (1–2 мин)");
    }));
  }
  row.append(info, side);
  const kids = [row];
  if (Array.isArray(a.items) && a.items.length > 0 && (a.state === "running" || autoShowDetails)) {
    const list = el("div", "auto-items");
    a.items.forEach(it => {
      const item = el("div", "auto-item");
      const left = el("div", "auto-item-left");
      const works = it.status === "ok" || it.status === "web";
      const badge = el("span", "tag " + (it.status === "ok" ? "on" : it.status === "web" ? "warn" : "off"), works ? `${it.ms} мс` : "Сбой");
      left.append(badge, el("strong", "", it.name), el("span", "dim", it.group));
      if (it.status === "web") left.append(el("span", "dim", "только браузер, не приложения"));
      else if (it.status === "ok") left.append(el("span", "dim", "браузер и приложения"));
      const right = el("div", "auto-item-right");
      const isActive = (it.id === "direct" && y.mode === "direct") || (it.id !== "direct" && y.mode === "bypass" && y.preset === it.id);
      if (isActive) {
        right.append(el("span", "tag brand", "Активно"));
      } else if (a.state !== "running" && works) {
        right.append(ytBtn("Включить", () => it.id === "direct" ? setMode("direct") : setPreset(it.id)));
      }
      item.append(left, right);
      list.append(item);
    });
    kids.push(list);
  }
  box.replaceChildren(...kids);
}
let searchAsk = false;
function renderSearch(s) {
  const row = el("div", "opt" + (s.state === "running" ? " active" : ""));
  const info = el("div"), title = el("div", "opt-title");
  title.append(document.createTextNode("Автоподбор через blockcheck2"));
  let desc = "Проверяет сотни вариантов zapret2 против YouTube прямо с сервера 1. Занимает до 2 часов, на это время YouTube идёт с сервера 1 без обхода.";
  if (s.state === "running") {
    title.append(el("span", "tag brand", "Идёт подбор"));
    const t = s.started ? new Date(s.started * 1000).toLocaleTimeString("ru-RU", { hour: "2-digit", minute: "2-digit" }) : "";
    desc = "Начат" + (t ? " в " + t : "") + ". Страницу можно закрыть. Пока идёт подбор, не обновляй программу: обновление его прервёт.";
  } else if (s.state === "done" && s.result === "found") {
    const nf = ytData && ytData.presets ? ytData.presets.filter(p => /^f\d+$/.test(p.id)).length : 0;
    title.append(el("span", "tag on", nf > 1 ? "Найдено вариантов: " + nf : "Найден способ"));
    desc = nf > 1
      ? "Все прошедшие проверку варианты появились выше в группе «Найдено глубоким подбором», сначала те, что подошли большему числу адресов. Включай по одному и проверяй видео на каждом устройстве, особенно на телевизоре и в приложении на телефоне."
      : "Он появился выше в группе «Подбор» → «Подобранный на этом сервере». Включи его и проверь видео.";
  } else if (s.state === "done" && s.result === "timeout") {
    title.append(el("span", "tag warn", "Не успел"));
    desc = "Подбор не уложился в 2 часа и остановился, не дойдя до конца списка. Рабочих вариантов к этому моменту не нашлось. Можно запустить снова или выбрать «Через сервер 2».";
  } else if (s.state === "done" && s.result === "nobypass") {
    title.append(el("span", "tag on", "Обход не нужен"));
    desc = "YouTube с этого сервера открывается без обхода. Выбери «С сервера 1 без обхода».";
  } else if (s.state === "done") {
    title.append(el("span", "tag warn", "Не найден"));
    desc = "Рабочий способ не нашёлся. Попробуй способы из списка выше или «Через сервер 2».";
  } else if (s.state === "failed") {
    title.append(el("span", "tag warn", "Прервался"));
    desc = "Подбор не закончился, например из-за перезагрузки или обновления. Можно запустить снова.";
  }
  info.append(title, el("div", "opt-desc", desc));
  const side = el("div", "opt-side");
  if (s.state === "running") {
    const stopBtn = el("button", "small danger", "Остановить");
    stopBtn.type = "button";
    stopBtn.onclick = async () => {
      stopBtn.disabled = true;
      try {
        await api("youtube/stop", { method: "POST" });
        toast("Подбор остановлен");
        renderSearch({ ...s, state: "failed" });
      } catch (err) {
        toast("Ошибка остановки: " + err.message);
      }
    };
    side.append(stopBtn);
  } else {
    if (!searchAsk) {
      const b = el("button", "small", s.state === "idle" ? "Запустить подбор" : "Подобрать заново");
      b.type = "button";
      b.onclick = () => { searchAsk = true; renderSearch(s); };
      side.append(b);
    } else {
      info.append(el("div", "opt-desc search-warn", "На время подбора YouTube пойдёт без обхода, видео может тормозить. Запустить?"));
      side.append(ytBtn("Да, запустить", async () => {
        searchAsk = false;
        await api("youtube/search", { method: "POST" });
        toast("Подбор запущен, займёт до 50 минут");
      }));
      const no = el("button", "small", "Отмена");
      no.type = "button";
      no.onclick = () => { searchAsk = false; renderSearch(s); };
      side.append(no);
    }
  }
  row.append(info, side);
  $("yt-search").replaceChildren(row);
}

$("btn-check").onclick = async ev => {
  const b = ev.target, box = $("check-result");
  b.disabled = true;
  try {
    const r = await api("check", { method: "POST" });
    box.replaceChildren(...r.lines.filter(l => l.text !== "все проверки пройдены").map(l => el("li", l.ok ? "ok" : "no", l.text)));
    box.hidden = false;
    toast(r.ok ? "Все проверки пройдены" : "Есть непройденные проверки");
  } catch (e) { toast(e.message); }
  b.disabled = false;
};
$("btn-reconnect").onclick = async ev => {
  const b = ev.target;
  const name = last && last.uplink && last.uplink.label ? "«" + last.uplink.label + "»" : "сервер 2";
  if (!await confirmBox("Переподключить " + name + "?", "Зарубежные сайты на устройствах пропадут на несколько секунд.", "Переподключить")) return;
  b.disabled = true;
  try { await api("reconnect", { method: "POST" }); toast("Связь восстановлена"); refresh(); }
  catch (e) { toast(e.message); }
  b.disabled = false;
};
$("pass-form").onsubmit = async ev => {
  ev.preventDefault();
  const err = $("pass-error");
  err.hidden = true;
  try {
    await api("password", { method: "POST", body: { old: $("pass-old").value, new: $("pass-new").value } });
    ev.target.reset();
    toast("Пароль изменён");
  } catch (e) { err.textContent = e.message; err.hidden = false; }
};

// ---------- запуск ----------
(async () => {
  const tok = new URLSearchParams(location.search).get("setup");
  if (tok) {
    setupToken = tok;
    history.replaceState(null, "", location.pathname + location.hash); // ключ не остаётся в адресе и истории
  }
  const h = await api("hello");
  needUser = h.needUser;
  if (!h.admin) { showSetup(setupToken ? "admin-form" : "setup-wait"); return; }
  await enter();
})().catch(() => {});

// ---------- telegram ----------
let tgData = null;
let tgUpstream = "direct";

function renderTelegram(t) {
  tgData = t;
  const isEditing = document.activeElement && [
    $("tg-port"), $("tg-tls-domain"), $("tg-secret"), $("tg-web-domain"), $("tg-web-port")
  ].includes(document.activeElement);

  // MTProto Header Tag & Toggle Button
  const tag = $("tg-status-tag");
  const toggleBtn = $("tg-toggle-btn");
  if (t.running) {
    tag.textContent = "Работает";
    tag.className = "tag on";
    toggleBtn.textContent = "Отключить";
    toggleBtn.className = "small danger";
  } else if (t.enabled) {
    tag.textContent = "Запуск...";
    tag.className = "tag warn";
    toggleBtn.textContent = "Отключить";
    toggleBtn.className = "small danger";
  } else {
    tag.textContent = "Отключен";
    tag.className = "tag off";
    toggleBtn.textContent = "Включить";
    toggleBtn.className = "small";
  }

  // Web Header Tag & Toggle Button
  const webTag = $("tg-web-status-tag");
  const webToggleBtn = $("tg-web-toggle-btn");
  if (t.web_running) {
    webTag.textContent = "Работает";
    webTag.className = "tag on";
    webToggleBtn.textContent = "Отключить";
    webToggleBtn.className = "small danger";
  } else if (t.web_enabled && t.enabled) {
    webTag.textContent = "Запуск...";
    webTag.className = "tag warn";
    webToggleBtn.textContent = "Отключить";
    webToggleBtn.className = "small danger";
  } else {
    webTag.textContent = "Отключен";
    webTag.className = "tag off";
    webToggleBtn.textContent = "Включить";
    webToggleBtn.className = "small";
  }

  $("tg-conn").textContent = t.connections || 0;

  if (!isEditing) {
    $("tg-port").value = t.port || 8443;
    $("tg-tls-domain").value = t.tls_domain || "ya.ru";
    $("tg-secret").value = t.secret || "";
    $("tg-web-domain").value = t.web_domain || "";
    $("tg-web-port").value = t.web_port || 8085;
    setUpstreamPills(t.upstream || "direct");
  }

  // Connect box
  const cbox = $("tg-connect-box");
  if (t.enabled && t.mtproto_link) {
    cbox.hidden = false;
    $("tg-app-link").href = t.mtproto_link;
    $("tg-preview-link").value = t.mtproto_link;
  } else {
    cbox.hidden = true;
  }

  // Web connect box
  const wbox = $("tg-web-connect-box");
  if (t.enabled && t.web_enabled && t.web_link) {
    wbox.hidden = false;
    if ($("tg-web-app-link")) $("tg-web-app-link").href = t.web_link;
    $("tg-web-preview").value = t.web_link;
  } else {
    wbox.hidden = true;
  }
}

function setUpstreamPills(up) {
  tgUpstream = up;
  $("tg-up-direct").setAttribute("aria-pressed", String(up !== "cascade"));
  $("tg-up-cascade").setAttribute("aria-pressed", String(up === "cascade"));
}

$("tg-up-direct").onclick = () => setUpstreamPills("direct");
$("tg-up-cascade").onclick = () => setUpstreamPills("cascade");

async function saveTelegram(patch) {
  const current = tgData || {};
  const cfg = {
    enabled: patch.enabled !== undefined ? patch.enabled : current.enabled,
    port: parseInt($("tg-port").value, 10) || current.port || 8443,
    tls_domain: $("tg-tls-domain").value.trim() || current.tls_domain || "ya.ru",
    secret: $("tg-secret").value.trim().toLowerCase() || current.secret || "",
    upstream: tgUpstream,
    web_enabled: patch.web_enabled !== undefined ? patch.web_enabled : current.web_enabled,
    web_domain: $("tg-web-domain").value.trim(),
    web_port: parseInt($("tg-web-port").value, 10) || current.web_port || 8085
  };
  const res = await api("telegram/apply", {
    method: "POST",
    body: cfg
  });
  renderTelegram(res);
  return res;
}

$("tg-toggle-btn").onclick = async () => {
  if (!tgData) return;
  const newEnabled = !tgData.enabled;
  try {
    await saveTelegram({ enabled: newEnabled });
    toast(newEnabled ? "MTProto Proxy включен" : "MTProto Proxy отключен");
  } catch (err) {
    toast("Ошибка: " + err.message);
  }
};

$("tg-web-toggle-btn").onclick = async () => {
  if (!tgData) return;
  const newWeb = !tgData.web_enabled;
  try {
    await saveTelegram({ web_enabled: newWeb });
    toast(newWeb ? "Web-мост включен" : "Web-мост отключен");
  } catch (err) {
    toast("Ошибка: " + err.message);
  }
};

$("tg-new-secret").onclick = async () => {
  try {
    const st = await api("telegram/secret", { method: "POST" });
    if (st && st.secret) {
      renderTelegram(st);
      toast("Сгенерирован новый секрет");
    }
  } catch (err) {
    toast("Ошибка генерации: " + err.message);
  }
};

$("tg-form").onsubmit = async (ev) => {
  ev.preventDefault();
  try {
    await saveTelegram({});
    toast("Настройки MTProto сохранены");
  } catch (err) {
    toast("Ошибка сохранения: " + err.message);
  }
};

$("tg-web-form").onsubmit = async (ev) => {
  ev.preventDefault();
  try {
    await saveTelegram({});
    toast("Настройки Web-моста сохранены");
  } catch (err) {
    toast("Ошибка сохранения: " + err.message);
  }
};

$("tg-copy-link").onclick = () => {
  if (tgData && tgData.mtproto_link) {
    navigator.clipboard.writeText(tgData.mtproto_link);
    toast("Ссылка скопирована");
  }
};

$("tg-web-copy").onclick = () => {
  if (tgData && tgData.web_link) {
    navigator.clipboard.writeText(tgData.web_link);
    toast("Веб-ссылка скопирована");
  }
};

function openTelegramQR(title, type) {
  const tabs = document.querySelector(".qr-tabs");
  if (tabs) tabs.hidden = true;
  $("qr-title").textContent = title;
  $("qr-img").hidden = false;
  $("qr-img").src = "api/telegram/qr.svg?type=" + type;
  $("qr-empty-card").hidden = true;
  $("qr-file").hidden = true;
  const link = type === "web" ? (tgData && tgData.web_link) : (tgData && tgData.mtproto_link);
  if (link) {
    $("qr-link-box").hidden = false;
    $("qr-link-input").value = link;
    $("qr-tg-connect").hidden = false;
    $("qr-tg-connect").href = link;
    $("qr-tg-copy").hidden = false;
    $("qr-tg-copy").onclick = () => copyText(link, "Ссылка скопирована");
  } else {
    $("qr-link-box").hidden = true;
    $("qr-tg-connect").hidden = true;
    $("qr-tg-copy").hidden = true;
  }
  $("qr-hint").hidden = false;
  $("qr-hint").style.color = "";
  $("qr-hint").textContent = "Отсканируй QR-код камерой телефона или в Telegram для подключения к прокси.";
  $("qr-dialog").showModal();
}

$("tg-qr-link").onclick = () => openTelegramQR("MTProto Proxy", "mtproto");
$("tg-web-qr").onclick = () => openTelegramQR("Telegram Web Proxy", "web");
