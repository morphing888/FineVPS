package main

import (
	"bufio"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Counter: счётчики интерфейса в байтах.
type Counter struct {
	Rx uint64 `json:"rx"`
	Tx uint64 `json:"tx"`
}

// Host: состояние сервера.
type Host struct {
	Version string  `json:"version"`
	Wan     Counter `json:"wan"`
	Tunnel  Counter `json:"tunnel"`
	Load1   float64 `json:"load1"`
	CPUs    int     `json:"cpus"`
	// CPU: настоящая загрузка процессора за последние секунды, 0..1; CPUAvg: в среднем за 5 минут.
	// -1, пока замеров ещё нет. Старый агент сервера 2 их не присылает: тогда nil,
	// и панель показывает загрузку по Load1.
	CPU       *float64 `json:"cpu,omitempty"`
	CPUAvg    *float64 `json:"cpuAvg,omitempty"`
	MemTotal  uint64   `json:"memTotal"`
	MemAvail  uint64   `json:"memAvail"`
	DiskTotal uint64   `json:"diskTotal"`
	DiskFree  uint64   `json:"diskFree"`
	Uptime    int64    `json:"uptime"`
}

func parseNetDev(text string) map[string]Counter {
	out := map[string]Counter{}
	for _, line := range strings.Split(text, "\n") {
		name, rest, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		f := strings.Fields(rest)
		if len(f) < 16 {
			continue
		}
		rx, err1 := strconv.ParseUint(f[0], 10, 64)
		tx, err2 := strconv.ParseUint(f[8], 10, 64)
		if err1 == nil && err2 == nil {
			out[strings.TrimSpace(name)] = Counter{rx, tx}
		}
	}
	return out
}

func readNetDev() map[string]Counter {
	b, err := os.ReadFile("/proc/net/dev")
	if err != nil {
		return map[string]Counter{}
	}
	return parseNetDev(string(b))
}

// parseDefaultIf ищет в /proc/net/route интерфейс маршрута по умолчанию.
func parseDefaultIf(text string) string {
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) >= 8 && f[1] == "00000000" && f[7] == "00000000" {
			return f[0]
		}
	}
	return ""
}

func defaultIf() string {
	b, err := os.ReadFile("/proc/net/route")
	if err != nil {
		return ""
	}
	return parseDefaultIf(string(b))
}

func parseMeminfo(text string) (total, avail uint64) {
	for _, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		v, err := strconv.ParseUint(f[1], 10, 64)
		if err != nil {
			continue
		}
		switch f[0] {
		case "MemTotal:":
			total = v * 1024
		case "MemAvailable:":
			avail = v * 1024
		}
	}
	return
}

// parseProcStat: из первой строки /proc/stat всё время процессора и время простоя (idle + iowait).
func parseProcStat(text string) (total, idle uint64, ok bool) {
	line, _, _ := strings.Cut(text, "\n")
	f := strings.Fields(line)
	if len(f) < 5 || f[0] != "cpu" {
		return 0, 0, false
	}
	for i, v := range f[1:] {
		if i >= 8 { // guest и guest_nice уже входят в user и nice
			break
		}
		n, err := strconv.ParseUint(v, 10, 64)
		if err != nil {
			return 0, 0, false
		}
		total += n
		if i == 3 || i == 4 {
			idle += n
		}
	}
	return total, idle, true
}

// cpuWindow: замеры раз в cpuStep, среднее за cpuSamples шагов.
const (
	cpuStep    = 2 * time.Second
	cpuSamples = 150 // 5 минут
)

type cpuMeter struct {
	mu           sync.Mutex
	prevT, prevI uint64
	have         bool
	ring         []float64
	last         float64
}

func (m *cpuMeter) add(total, idle uint64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.have && total > m.prevT {
		dt, di := total-m.prevT, idle-m.prevI
		if di > dt {
			di = dt
		}
		m.last = float64(dt-di) / float64(dt)
		m.ring = append(m.ring, m.last)
		if len(m.ring) > cpuSamples {
			m.ring = m.ring[len(m.ring)-cpuSamples:]
		}
	}
	m.prevT, m.prevI, m.have = total, idle, true
}

func (m *cpuMeter) get() (now, avg float64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.ring) == 0 {
		return -1, -1
	}
	var sum float64
	for _, v := range m.ring {
		sum += v
	}
	return m.last, sum / float64(len(m.ring))
}

var (
	cpuM    cpuMeter
	cpuOnce sync.Once
)

func cpuSample() {
	if b, err := os.ReadFile("/proc/stat"); err == nil {
		if t, i, ok := parseProcStat(string(b)); ok {
			cpuM.add(t, i)
		}
	}
}

// cpuStart: замеры в фоне с первого запроса; первый результат через cpuStep.
func cpuStart() {
	cpuOnce.Do(func() {
		cpuSample()
		go func() {
			for range time.Tick(cpuStep) {
				cpuSample()
			}
		}()
	})
}

func readHost(tunnel string) Host {
	cpuStart()
	h := Host{Version: version, CPUs: runtime.NumCPU()}
	now, avg := cpuM.get()
	h.CPU, h.CPUAvg = &now, &avg
	dev := readNetDev()
	h.Wan = dev[defaultIf()]
	h.Tunnel = dev[tunnel]
	if b, err := os.ReadFile("/proc/loadavg"); err == nil {
		if f := strings.Fields(string(b)); len(f) > 0 {
			h.Load1, _ = strconv.ParseFloat(f[0], 64)
		}
	}
	if b, err := os.ReadFile("/proc/meminfo"); err == nil {
		h.MemTotal, h.MemAvail = parseMeminfo(string(b))
	}
	var st syscall.Statfs_t
	if syscall.Statfs("/", &st) == nil {
		h.DiskTotal = st.Blocks * uint64(st.Bsize)
		h.DiskFree = st.Bavail * uint64(st.Bsize)
	}
	if b, err := os.ReadFile("/proc/uptime"); err == nil {
		if f := strings.Fields(string(b)); len(f) > 0 {
			if v, err := strconv.ParseFloat(f[0], 64); err == nil {
				h.Uptime = int64(v)
			}
		}
	}
	return h
}

// msk: границы суток и месяцев считаем по Москве, что бы ни стояло на сервере.
var msk = time.FixedZone("MSK", 3*3600)

func dayKey(t time.Time) string   { return t.In(msk).Format("2006-01-02") }
func monthKey(t time.Time) string { return t.In(msk).Format("2006-01") }
