package tgproxy

import (
	"os"
	"path/filepath"
	"testing"
)

func TestActiveUplink(t *testing.T) {
	dir := t.TempDir()
	if v := activeUplink(dir); v != "awguplink" {
		t.Fatalf("без файла: %s", v)
	}
	_ = os.MkdirAll(filepath.Join(dir, "exits"), 0o700)
	for in, want := range map[string]string{"awgup3\n": "awgup3", "awguplink": "awguplink", "eth0\n": "awguplink", "awgup3; id": "awguplink"} {
		_ = os.WriteFile(filepath.Join(dir, "exits", "active"), []byte(in), 0o600)
		if v := activeUplink(dir); v != want {
			t.Fatalf("%q: %s", in, v)
		}
	}
}
