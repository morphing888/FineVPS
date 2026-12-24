package main

import (
	"context"
	"encoding/json"
	"net/http"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// Обслуживание серверов: перезагрузка, перезапуск каскада, обновления Ubuntu.
// Сами команды выполняет awg-cascade system; проверка и установка обновлений идут в фоне.

var sysTargetRe = regexp.MustCompile(`^(entry|[0-9]{1,2})$`)

const systemEvery = 24 * time.Hour

func (a *App) systemLog() string { return filepath.Join(a.cfg.State, "system", "job.log") }

func (a *App) systemGet(w http.ResponseWriter, r *http.Request) {
	out, err := a.runCLI(r.Context(), "system", "json")
	out = strings.TrimSpace(out)
	var st map[string]any
	if err != nil || json.Unmarshal([]byte(out), &st) != nil {
		writeErr(w, http.StatusBadGateway, "Не удалось прочитать сведения о серверах")
		return
	}
	lines := tailLog(a.systemLog())
	if len(lines) > logLines {
		lines = lines[len(lines)-logLines:]
	}
	if lines == nil {
		lines = []string{}
	}
	st["log"] = lines
	writeJSON(w, st)
}

func (a *App) systemCheck(w http.ResponseWriter, r *http.Request) {
	a.cliOK(w, r, "system", "check", "--start")
}

// systemAction: POST /api/system/{action} с {"target":"entry"|"N"}.
func (a *App) systemAction(w http.ResponseWriter, r *http.Request) {
	action := r.PathValue("action")
	var req struct {
		Target string `json:"target"`
	}
	if json.NewDecoder(r.Body).Decode(&req) != nil || !sysTargetRe.MatchString(req.Target) {
		writeErr(w, http.StatusBadRequest, "неизвестный сервер")
		return
	}
	switch action {
	case "reboot", "restart":
		a.cliOK(w, r, "system", action, req.Target)
	case "upgrade":
		a.cliOK(w, r, "system", "upgrade", req.Target, "--start")
	default:
		writeErr(w, http.StatusNotFound, "неизвестная команда")
	}
}

// watchSystem: первая проверка обновлений через несколько минут после запуска, дальше раз в сутки.
func (a *App) watchSystem(ctx context.Context, first time.Duration) {
	t := time.NewTimer(first)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			_, _ = a.runCLI(ctx, "system", "check", "--start")
			t.Reset(systemEvery)
		}
	}
}
