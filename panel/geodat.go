package main

// Разбор наборов geosite.dat и geoip.dat (формат Xray/V2Ray, protobuf). Их выкладывают на GitHub
// RuNet Freedom, Loyalsoldier, DanielLavrushin и v2fly; из них же собирает списки сайт GeoExport.
//
//	GeoSiteList { repeated GeoSite entry = 1 }
//	GeoSite     { string country_code = 1; repeated Domain domain = 2 }
//	Domain      { Type type = 1; string value = 2 }   Type: 0 ключевое слово, 1 шаблон, 2 домен, 3 точное имя
//	GeoIPList   { repeated GeoIP entry = 1 }
//	GeoIP       { string country_code = 1; repeated CIDR cidr = 2 }
//	CIDR        { bytes ip = 1; uint32 prefix = 2 }
//
// Каскад и Keenetic умеют только домены и точные имена, поэтому ключевые слова и шаблоны
// пропускаются и считаются отдельно.

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sort"
	"strings"
)

var errDat = errors.New("файл набора повреждён")

// pbField перебирает поля сообщения protobuf: номер, тип и значение (число или байты).
func pbFields(b []byte, fn func(num int, wire int, v uint64, data []byte) error) error {
	for len(b) > 0 {
		key, n := uvarint(b)
		if n <= 0 {
			return errDat
		}
		b = b[n:]
		num, wire := int(key>>3), int(key&7)
		switch wire {
		case 0:
			v, n := uvarint(b)
			if n <= 0 {
				return errDat
			}
			b = b[n:]
			if err := fn(num, wire, v, nil); err != nil {
				return err
			}
		case 2:
			l, n := uvarint(b)
			if n <= 0 || uint64(len(b)-n) < l {
				return errDat
			}
			data := b[n : n+int(l)]
			b = b[n+int(l):]
			if err := fn(num, wire, 0, data); err != nil {
				return err
			}
		case 5:
			if len(b) < 4 {
				return errDat
			}
			b = b[4:]
		case 1:
			if len(b) < 8 {
				return errDat
			}
			b = b[8:]
		default:
			return errDat
		}
	}
	return nil
}

func uvarint(b []byte) (uint64, int) {
	var x uint64
	for i := 0; i < len(b) && i < 10; i++ {
		x |= uint64(b[i]&0x7f) << (7 * i)
		if b[i] < 0x80 {
			return x, i + 1
		}
	}
	return 0, 0
}

// datScan читает набор по одной категории, не загружая файл целиком: в наборе RuNet Freedom
// около 100 МБ. want решает по имени (в нижнем регистре), нужно ли тело категории;
// ненужные пропускаются без чтения в память.
func datScan(r io.Reader, want func(name string) bool, fn func(name string, body []byte) error) error {
	br := bufio.NewReaderSize(r, 1<<16)
	for {
		key, err := binary.ReadUvarint(br)
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return errDat
		}
		if key&7 != 2 {
			return errDat
		}
		l, err := binary.ReadUvarint(br)
		if err != nil || l > 1<<30 {
			return errDat
		}
		lr := &io.LimitedReader{R: br, N: int64(l)}
		eb := bufio.NewReader(lr)
		var head []byte // начало категории, если имя стоит не первым полем
		name := ""
		if key>>3 == 1 {
			tag, err := binary.ReadUvarint(eb)
			if err != nil {
				return errDat
			}
			if tag == 1<<3|2 {
				n, err := binary.ReadUvarint(eb)
				if err != nil || n > 1024 {
					return errDat
				}
				nb := make([]byte, n)
				if _, err := io.ReadFull(eb, nb); err != nil {
					return errDat
				}
				name = strings.ToLower(string(nb))
			} else {
				head = pbV(tag)
			}
		}
		if key>>3 == 1 && (name == "" || want(name)) {
			body, err := io.ReadAll(eb)
			if err != nil || lr.N != 0 {
				return errDat
			}
			body = append(head, body...)
			if name == "" {
				_ = pbFields(body, func(n, w int, _ uint64, d []byte) error {
					if n == 1 && w == 2 {
						name = strings.ToLower(string(d))
					}
					return nil
				})
				if !want(name) {
					continue
				}
			}
			if err := fn(name, body); err != nil {
				return err
			}
			continue
		}
		if _, err := io.Copy(io.Discard, eb); err != nil || lr.N != 0 {
			return errDat
		}
	}
}

func pbV(v uint64) []byte {
	var b []byte
	for v >= 0x80 {
		b = append(b, byte(v)|0x80)
		v >>= 7
	}
	return append(b, byte(v))
}

// datEntries перебирает категории набора, уже прочитанного в память.
func datEntries(file []byte, fn func(name string, body []byte) error) error {
	return datScan(bytes.NewReader(file), func(string) bool { return true }, fn)
}

// siteDomains: домены категории geosite и число пропущенных ключевых слов и шаблонов.
func siteDomains(entry []byte) (domains []string, other int, err error) {
	err = pbFields(entry, func(num, wire int, _ uint64, d []byte) error {
		if num != 2 || wire != 2 {
			return nil
		}
		typ, val := uint64(0), ""
		if err := pbFields(d, func(n, w int, v uint64, s []byte) error {
			switch {
			case n == 1 && w == 0:
				typ = v
			case n == 2 && w == 2:
				val = string(s)
			}
			return nil
		}); err != nil {
			return err
		}
		val = strings.TrimSuffix(strings.ToLower(val), ".")
		if (typ == 2 || typ == 3) && domainRe.MatchString(val) {
			domains = append(domains, val)
		} else {
			other++
		}
		return nil
	})
	return
}

// ipNets: сети IPv4 категории geoip и число сетей IPv6.
func ipNets(entry []byte) (nets []string, v6 int, err error) {
	err = pbFields(entry, func(num, wire int, _ uint64, d []byte) error {
		if num != 2 || wire != 2 {
			return nil
		}
		var ip []byte
		prefix := uint64(0)
		if err := pbFields(d, func(n, w int, v uint64, s []byte) error {
			switch {
			case n == 1 && w == 2:
				ip = s
			case n == 2 && w == 0:
				prefix = v
			}
			return nil
		}); err != nil {
			return err
		}
		switch {
		case len(ip) == 4 && prefix <= 32:
			n := net.IPNet{IP: net.IP(ip).Mask(net.CIDRMask(int(prefix), 32)), Mask: net.CIDRMask(int(prefix), 32)}
			nets = append(nets, n.String())
		case len(ip) == 16:
			v6++
		}
		return nil
	})
	return
}

type datCategory struct {
	Name  string `json:"name"`
	Count int    `json:"count"`           // домены или сети IPv4
	Other int    `json:"other,omitempty"` // ключевые слова и шаблоны или сети IPv6
}

// countEntry: сколько в категории доменов (сетей IPv4) и прочего, без сбора списка.
func countEntry(body []byte, kind string) (count, other int, err error) {
	err = pbFields(body, func(num, wire int, _ uint64, d []byte) error {
		if num != 2 || wire != 2 {
			return nil
		}
		typ, l, ok := uint64(0), 0, false
		if e := pbFields(d, func(n, w int, v uint64, s []byte) error {
			switch {
			case kind == "site" && n == 1 && w == 0:
				typ = v
			case kind == "site" && n == 2 && w == 2:
				ok = domainRe.MatchString(strings.TrimSuffix(strings.ToLower(string(s)), "."))
			case kind == "ip" && n == 1 && w == 2:
				l = len(s)
			case kind == "ip" && n == 2 && w == 0:
				ok = v <= 32
			}
			return nil
		}); e != nil {
			return e
		}
		switch {
		case kind == "site" && ok && (typ == 2 || typ == 3) || kind == "ip" && l == 4 && ok:
			count++
		case kind == "site" || l == 16:
			other++
		}
		return nil
	})
	return
}

// datIndex: все категории набора с размерами. kind: site или ip.
func datIndex(r io.Reader, kind string) ([]datCategory, error) {
	var out []datCategory
	err := datScan(r, func(string) bool { return true }, func(name string, body []byte) error {
		c := datCategory{Name: name}
		var err error
		c.Count, c.Other, err = countEntry(body, kind)
		out = append(out, c)
		return err
	})
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, err
}

// datGet: домены или сети одной категории. found — нашлась ли категория.
func datGet(r io.Reader, kind, cat string) (list []string, other int, found bool, err error) {
	cat = strings.ToLower(cat)
	err = datScan(r, func(name string) bool { return name == cat && !found }, func(name string, body []byte) error {
		found = true
		var e error
		if kind == "site" {
			list, other, e = siteDomains(body)
		} else {
			list, other, e = ipNets(body)
		}
		return e
	})
	return
}

// cmdGeo: awg-cascade-panel geo list site|ip ФАЙЛ  |  geo get site|ip ФАЙЛ КАТЕГОРИЯ
// Каскад вызывает её, когда собирает списки сервисов.
func cmdGeo(args []string) {
	if len(args) < 3 || (args[1] != "site" && args[1] != "ip") || (args[0] == "get") != (len(args) == 4) {
		fmt.Fprintln(os.Stderr, "использование: geo list site|ip ФАЙЛ | geo get site|ip ФАЙЛ КАТЕГОРИЯ")
		os.Exit(2)
	}
	file, err := os.Open(args[2])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer file.Close()
	switch args[0] {
	case "list":
		idx, err := datIndex(file, args[1])
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		for _, c := range idx {
			fmt.Printf("%s %d %d\n", c.Name, c.Count, c.Other)
		}
	case "get":
		list, other, found, err := datGet(file, args[1], args[3])
		if err != nil || !found {
			if err == nil {
				err = fmt.Errorf("в наборе нет категории %s", args[3])
			}
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		for _, v := range list {
			fmt.Println(v)
		}
		if other > 0 {
			fmt.Fprintf(os.Stderr, "пропущено: %d\n", other)
		}
	default:
		fmt.Fprintln(os.Stderr, "неизвестная команда geo", args[0])
		os.Exit(2)
	}
}
