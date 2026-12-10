package main

import (
	"encoding/json"
	"math"
	"strings"
	"testing"
)

func TestParseProcStat(t *testing.T) {
	// user nice system idle iowait irq softirq steal guest guest_nice
	text := "cpu  100 0 50 800 20 0 30 0 40 0\ncpu0 100 0 50 800 20 0 30 0 40 0\nintr 1\n"
	total, idle, ok := parseProcStat(text)
	if !ok || total != 1000 || idle != 820 {
		t.Fatalf("%d %d %v", total, idle, ok)
	}
	for _, bad := range []string{"", "intr 1", "cpu 1 2 x 4 5", "cpu 1 2"} {
		if _, _, ok := parseProcStat(bad); ok {
			t.Fatalf("%q принят", bad)
		}
	}
}

func TestCPUMeter(t *testing.T) {
	var m cpuMeter
	if now, avg := m.get(); now != -1 || avg != -1 {
		t.Fatal("до замеров должно быть -1")
	}
	m.add(1000, 800)
	if now, _ := m.get(); now != -1 {
		t.Fatal("один замер ещё не даёт загрузку")
	}
	m.add(1100, 875) // занято 25 из 100
	m.add(1200, 975) // простой
	m.add(1200, 975) // время не сдвинулось: замер пропускается
	now, avg := m.get()
	if now != 0 || math.Abs(avg-0.125) > 1e-9 {
		t.Fatalf("%v %v", now, avg)
	}
	for i := 0; i < cpuSamples+20; i++ {
		m.add(uint64(1300+100*i), 975) // всё время занято
	}
	if now, avg := m.get(); now != 1 || avg != 1 || len(m.ring) != cpuSamples {
		t.Fatalf("%v %v %d", now, avg, len(m.ring))
	}
}

// Старый агент сервера 2 не присылает cpu: поле остаётся пустым, и панель берёт load1.
func TestHostJSONOldAgent(t *testing.T) {
	var h Host
	if err := json.Unmarshal([]byte(`{"load1":0.5,"cpus":1}`), &h); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(h)
	if h.CPU != nil || strings.Contains(string(b), `"cpu"`) {
		t.Fatalf("%s", b)
	}
	cur := readHost("lo")
	b, _ = json.Marshal(cur)
	if cur.CPU == nil || !strings.Contains(string(b), `"cpu":`) {
		t.Fatalf("%s", b)
	}
}
