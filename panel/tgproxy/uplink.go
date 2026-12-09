package tgproxy

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

var uplinkRe = regexp.MustCompile(`^awgup[a-z0-9]{1,10}$`)

// activeUplink: туннель активного сервера 2. Его записывает awg-cascade при переключении.
func activeUplink(stateDir string) string {
	b, err := os.ReadFile(filepath.Join(stateDir, "exits", "active"))
	if err == nil {
		if v := strings.TrimSpace(string(b)); uplinkRe.MatchString(v) {
			return v
		}
	}
	return "awguplink"
}
