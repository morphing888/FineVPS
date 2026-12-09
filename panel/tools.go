package main

import (
	"context"
	"encoding/json"
	"net/http"
	"path/filepath"
	"strings"
	"time"
)

// Программы обхода YouTube: zapret2, tpws, ByeDPI, wgcf. Проверка новых версий раз в сутки
// и обновление по кнопке. Само обновление и откат делает awg-cascade tools.

var toolIDs = map[string]bool{"all": true, "zapret2": true, "tpws": true, "byedpi": true, "wgcf": true}

const toolsEvery = 24 * time.Hour

func (a *App) toolsLog() string { return filepath.Join(a.cfg.State, "tools", "job.log") }

func (a *App) toolsGet(w http.ResponseWriter, r *http.Request) {
	out, err := a.runCLI(r.Context(), "tools", "json")
	out = strings.TrimSpace(out)
	var st map[string]any
	if err != nil || json.Unmarshal([]byte(out), &st) != nil {
		writeErr(w, http.StatusBadGateway, "Не удалось прочитать сведения о программах обхода")
		return
	}
	lines := tailLog(a.toolsLog())
	if len(lines) > logLines {
		lines = lines[len(lines)-logLines:]
	}
	if lines == nil {
		lines = []string{}
	}
	st["log"] = lines
	writeJSON(w, st)
}

func (a *App) toolsCheck(w http.ResponseWriter, r *http.Request) {
	if out, err := a.runCLI(r.Context(), "tools", "check"); err != nil {
		writeErr(w, http.StatusConflict, lastLine(out))
		return
	}
	a.toolsGet(w, r)
}

func (a *App) toolsUpdate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Tool string `json:"tool"`
	}
	if json.NewDecoder(r.Body).Decode(&req) != nil || !toolIDs[req.Tool] {
		writeErr(w, http.StatusBadRequest, "неизвестная программа")
		return
	}
	a.cliOK(w, r, "tools", "update", req.Tool, "--start")
}

// watchTools: первая проверка через несколько минут после запуска панели, дальше раз в сутки.
func (a *App) watchTools(ctx context.Context, first time.Duration) {
	t := time.NewTimer(first)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			_, _ = a.runCLI(ctx, "tools", "check")
			t.Reset(toolsEvery)
		}
	}
}
