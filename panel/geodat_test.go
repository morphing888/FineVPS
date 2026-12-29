package main

import (
	"bytes"
	"strings"
	"testing"
)

// Запись protobuf для тестов: поле с байтами и поле-число.
func pbB(num int, data []byte) []byte {
	return append(append(pbV(uint64(num)<<3|2), pbV(uint64(len(data)))...), data...)
}
func pbN(num int, v uint64) []byte { return append(pbV(uint64(num)<<3), pbV(v)...) }

type tDomain struct {
	typ uint64
	val string
}

func makeSite(cats map[string][]tDomain) []byte {
	var file []byte
	for name, ds := range cats {
		e := pbB(1, []byte(strings.ToUpper(name)))
		for _, d := range ds {
			var dm []byte
			if d.typ != 0 {
				dm = pbN(1, d.typ)
			}
			dm = append(dm, pbB(2, []byte(d.val))...)
			dm = append(dm, pbB(3, pbB(1, []byte("ads")))...) // атрибут: пропускается
			e = append(e, pbB(2, dm)...)
		}
		file = append(file, pbB(1, e)...)
	}
	return file
}

func makeIP(cats map[string][][]byte) []byte {
	var file []byte
	for name, cidrs := range cats {
		e := pbB(1, []byte(strings.ToUpper(name)))
		for _, c := range cidrs {
			e = append(e, pbB(2, append(pbB(1, c[:len(c)-1]), pbN(2, uint64(c[len(c)-1]))...))...)
		}
		file = append(file, pbB(1, e)...)
	}
	return file
}

func TestGeoSite(t *testing.T) {
	f := makeSite(map[string][]tDomain{
		"youtube":  {{2, "youtube.com"}, {3, "www.youtube.com"}, {0, "youtube"}, {1, `^yt\d+\.com$`}, {2, "YTimg.COM."}},
		"telegram": {{2, "t.me"}, {2, "bad domain"}},
	})
	idx, err := datIndex(bytes.NewReader(f), "site")
	if err != nil || len(idx) != 2 || idx[0].Name != "telegram" || idx[0].Count != 1 || idx[0].Other != 1 ||
		idx[1].Name != "youtube" || idx[1].Count != 3 || idx[1].Other != 2 {
		t.Fatalf("%v %+v", err, idx)
	}
	list, other, found, err := datGet(bytes.NewReader(f), "site", "YouTube")
	if err != nil || !found || other != 2 || strings.Join(list, " ") != "youtube.com www.youtube.com ytimg.com" {
		t.Fatalf("%v %v %d %v", err, found, other, list)
	}
	if _, _, found, _ := datGet(bytes.NewReader(f), "site", "netflix"); found {
		t.Fatal("нашлась несуществующая категория")
	}
}

func TestGeoIP(t *testing.T) {
	v6 := append(make([]byte, 16), 32)
	v6[0] = 0x20
	f := makeIP(map[string][][]byte{
		"telegram": {{91, 108, 4, 77, 22}, {149, 154, 160, 0, 20}, v6, {1, 2, 3, 4, 40}},
	})
	list, v6n, found, err := datGet(bytes.NewReader(f), "ip", "telegram")
	if err != nil || !found || v6n != 1 || strings.Join(list, " ") != "91.108.4.0/22 149.154.160.0/20" {
		t.Fatalf("%v %v %d %v", err, found, v6n, list)
	}
	idx, _ := datIndex(bytes.NewReader(f), "ip")
	if len(idx) != 1 || idx[0].Count != 2 || idx[0].Other != 1 {
		t.Fatalf("%+v", idx)
	}
}

func TestGeoBroken(t *testing.T) {
	f := makeSite(map[string][]tDomain{"youtube": {{2, "youtube.com"}}})
	for _, b := range [][]byte{f[:len(f)-3], {0xff, 0xff, 0xff}, {0x0a, 0x80}} {
		if _, err := datIndex(bytes.NewReader(b), "site"); err == nil {
			t.Fatalf("испорченный файл принят: %x", b)
		}
	}
}
