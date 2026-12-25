// ytsniff — пассивный слушатель TLS ClientHello (SNI) на интерфейсах OpenWrt.
//
// Контракт (совместим с ttcore.sh, tspu-test _monitor, ggc/live_join.awk):
//   ytsniff -i br-lan,tailscale0 -t 180 -f googlevideo.com
//   stdout: «соединений<TAB>хост<TAB>IP1,IP2» (по убыванию соединений)
//   stderr: первая строка «ytsniff: ...» (используется ttcore selftest)
//   -t: 1..1800 секунд; после истечения выходит с кодом 0.
package main

import (
	"bufio"
	"encoding/binary"
	"flag"
	"fmt"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const snapLen = 4096

type flow struct {
	serverIP string
	buf      []byte
	reported bool
	seen     time.Time
}

type hostStat struct {
	count int
	ips   map[string]bool
}

func htons(v uint16) uint16 { return (v << 8) & 0xff00 | v >> 8 }

func ifIndex(name string) (int, error) {
	b, err := os.ReadFile("/sys/class/net/" + name + "/ifindex")
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(strings.TrimSpace(string(b)))
}

// parseSNI извлекает server_name из TLS ClientHello. Возвращает "" если
// запись ещё не собрана целиком (ждаем следующие сегменты TCP).
func parseSNI(p []byte) string {
	if len(p) < 5 || p[0] != 0x16 || p[1] != 0x03 || p[2] > 0x04 {
		return ""
	}
	recLen := int(binary.BigEndian.Uint16(p[3:5]))
	if len(p) < 5+recLen || recLen < 4 {
		return ""
	}
	h := p[5 : 5+recLen]
	if h[0] != 0x01 || len(h) < 4 {
		return ""
	}
	hl := int(h[1])<<16 | int(h[2])<<8 | int(h[3])
	if hl > len(h)-4 {
		return ""
	}
	h = h[4 : 4+hl]
	q := 0
	// client_version(2) + random(32)
	if len(h) < 34 {
		return ""
	}
	q += 34
	sidLen, n := readU8(h, q)
	if !n {
		return ""
	}
	q += 1 + sidLen
	csLen, n := readU16(h, q)
	if !n {
		return ""
	}
	q += 2 + csLen
	cmLen, n := readU8(h, q)
	if !n {
		return ""
	}
	q += 1 + cmLen
	extLen, n := readU16(h, q)
	if !n {
		return ""
	}
	q += 2
	end := q + extLen
	if end > len(h) {
		end = len(h)
	}
	for q+4 <= end {
		typ := binary.BigEndian.Uint16(h[q : q+2])
		ln := int(binary.BigEndian.Uint16(h[q+2 : q+4]))
		q += 4
		if q+ln > end {
			break
		}
		data := h[q : q+ln]
		q += ln
		if typ != 0x0000 || len(data) < 5 {
			continue
		}
		listLen := int(binary.BigEndian.Uint16(data[0:2]))
		if listLen > len(data)-2 {
			listLen = len(data) - 2
		}
		p2 := 2
		for p2+3 <= 2+listLen {
			nameType := data[p2]
			nameLen := int(binary.BigEndian.Uint16(data[p2+1 : p2+3]))
			p2 += 3
			if p2+nameLen > len(data) {
				break
			}
			if nameType == 0 && nameLen > 0 {
				return strings.ToLower(strings.TrimSuffix(string(data[p2:p2+nameLen]), "."))
			}
			p2 += nameLen
		}
	}
	return ""
}

func readU8(b []byte, i int) (int, bool) {
	if i+1 > len(b) {
		return 0, false
	}
	return int(b[i]), true
}

func readU16(b []byte, i int) (int, bool) {
	if i+2 > len(b) {
		return 0, false
	}
	return int(binary.BigEndian.Uint16(b[i : i+2])), true
}

func ipStr(b []byte) string {
	return net.IP(b).String()
}

// parsePacket возвращает (flowKey, srcPort, dstPort, clientPayload, serverIP)
// для TCP-пакетов; ok=false для всего остального.
func parsePacket(p []byte) (key string, sport, dport uint16, payload []byte, serverIP string, ok bool) {
	off := 0
	if len(p) < 14 {
		return "", 0, 0, nil, "", false
	}
	ethType := binary.BigEndian.Uint16(p[12:14])
	off = 14
	for ethType == 0x8100 || ethType == 0x88a8 {
		if len(p) < off+4 {
			return "", 0, 0, nil, "", false
		}
		ethType = binary.BigEndian.Uint16(p[off+2 : off+4])
		off += 4
	}
	var src, dst []byte
	var proto byte
	var ipPayload []byte
	switch ethType {
	case 0x0800: // IPv4
		if len(p) < off+20 || p[off]>>4 != 4 {
			return "", 0, 0, nil, "", false
		}
		ihl := int(p[off]&0x0f) * 4
		if ihl < 20 || len(p) < off+ihl {
			return "", 0, 0, nil, "", false
		}
		total := int(binary.BigEndian.Uint16(p[off+2 : off+4]))
		if total < ihl {
			total = len(p) - off
		}
		if off+total > len(p) {
			total = len(p) - off
		}
		proto = p[off+9]
		src, dst = p[off+12:off+16], p[off+16:off+20]
		ipPayload = p[off+ihl : off+total]
	case 0x86dd: // IPv6
		if len(p) < off+40 || p[off]>>4 != 6 {
			return "", 0, 0, nil, "", false
		}
		proto = p[off+6]
		src, dst = p[off+8:off+24], p[off+24:off+40]
		pos := off + 40
		plen := int(binary.BigEndian.Uint16(p[off+4 : off+6]))
		end := pos + plen
		if end > len(p) {
			end = len(p)
		}
		for proto == 0 || proto == 43 || proto == 44 || proto == 60 {
			if pos+2 > end {
				return "", 0, 0, nil, "", false
			}
			nh := p[pos]
			ln := int(p[pos+1]) + 1
			if proto == 44 {
				ln = 8
			}
			pos += ln
			proto = nh
		}
		ipPayload = p[pos:end]
	default:
		return "", 0, 0, nil, "", false
	}
	if proto != 6 || len(ipPayload) < 20 {
		return "", 0, 0, nil, "", false
	}
	tcp := ipPayload
	sport = binary.BigEndian.Uint16(tcp[0:2])
	dport = binary.BigEndian.Uint16(tcp[2:4])
	dataOff := int(tcp[12]>>4) * 4
	if dataOff < 20 || dataOff > len(tcp) {
		return "", 0, 0, nil, "", false
	}
	flags := tcp[13]
	payload = tcp[dataOff:]
	srcIP, dstIP := ipStr(src), ipStr(dst)
	sKey := srcIP + ":" + strconv.Itoa(int(sport))
	dKey := dstIP + ":" + strconv.Itoa(int(dport))
	if sKey < dKey {
		key = sKey + ">" + dKey
	} else {
		key = dKey + ">" + sKey
	}
	// Клиентский поток: исходящий на 443 (или любой SYN без ACK), serverIP = dst.
	if dport == 443 || (flags&0x02 != 0 && flags&0x10 == 0) {
		serverIP = dstIP
	} else {
		serverIP = srcIP
	}
	return key, sport, dport, payload, serverIP, true
}

// availableIfaces оставляет только существующие интерфейсы; если ни одного
// нет (например, x86_64 OpenWrt без br-lan/tailscale0), берём все не-loopback
// интерфейсы из /sys/class/net — чтобы сниффер работал и на x86_64.
func availableIfaces(requested []string) []string {
	var out []string
	seen := make(map[string]bool)
	for _, name := range requested {
		if _, err := ifIndex(name); err == nil && !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	if len(out) > 0 {
		return out
	}
	entries, err := os.ReadDir("/sys/class/net")
	if err != nil {
		return nil
	}
	for _, e := range entries {
		name := e.Name()
		if name == "lo" || seen[name] {
			continue
		}
		if _, err := ifIndex(name); err == nil {
			seen[name] = true
			out = append(out, name)
		}
	}
	return out
}

func listen(ifaces []string, duration time.Duration, filter string, flows map[string]*flow, stats map[string]*hostStat) ([]string, error) {
	var fds []int
	var bound []string
	defer func() {
		for _, fd := range fds {
			syscall.Close(fd)
		}
	}()
	proto := int(htons(syscall.ETH_P_ALL))
	for _, name := range ifaces {
		idx, err := ifIndex(name)
		if err != nil {
			continue // отсутствующие интерфейсы пропускаются, как в оригинале
		}
		fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, proto)
		if err != nil {
			return nil, fmt.Errorf("ytsniff: bind %s: %v", name, err)
		}
		sa := &syscall.SockaddrLinklayer{Protocol: uint16(proto), Ifindex: idx}
		if err := syscall.Bind(fd, sa); err != nil {
			syscall.Close(fd)
			return nil, fmt.Errorf("ytsniff: bind %s: %v", name, err)
		}
		tv := syscall.NsecToTimeval(int64(200 * time.Millisecond))
		syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)
		fds = append(fds, fd)
		bound = append(bound, name)
	}
	if len(fds) == 0 {
		return nil, fmt.Errorf("ytsniff: bind: нет доступных интерфейсов из %q", strings.Join(ifaces, ","))
	}
	buf := make([]byte, snapLen)
	deadline := time.Now().Add(duration)
	for time.Now().Before(deadline) {
		for _, fd := range fds {
			n, _, err := syscall.Recvfrom(fd, buf, 0)
			if err != nil || n < 20 {
				continue
			}
			key, sport, dport, payload, serverIP, ok := parsePacket(buf[:n])
			if !ok {
				continue
			}
			f := flows[key]
			if f == nil {
				if len(flows) > 20000 {
					for k, v := range flows {
						if time.Since(v.seen) > 2*time.Minute {
							delete(flows, k)
						}
					}
				}
				f = &flow{serverIP: serverIP, seen: time.Now()}
				flows[key] = f
			}
			f.seen = time.Now()
			if f.reported || sport == 443 || len(payload) == 0 {
				continue
			}
			if dport != 443 && (len(payload) < 5 || payload[0] != 0x16) {
				continue
			}
			if len(f.buf) < snapLen {
				take := snapLen - len(f.buf)
				if len(payload) < take {
					take = len(payload)
				}
				f.buf = append(f.buf, payload[:take]...)
			}
			host := parseSNI(f.buf)
			if host == "" {
				continue
			}
			f.reported = true
			if filter != "" && !strings.HasSuffix(host, filter) {
				continue
			}
			st := stats[host]
			if st == nil {
				st = &hostStat{ips: make(map[string]bool)}
				stats[host] = st
			}
			st.count++
			if serverIP != "" {
				st.ips[serverIP] = true
			}
		}
	}
	return bound, nil
}

func main() {
	fs := flag.NewFlagSet("ytsniff", flag.ContinueOnError)
	ifaces := fs.String("i", "br-lan,tailscale0", "интерфейсы через запятую (отсутствующие пропускаются)")
	sec := fs.Int("t", 180, "сколько секунд слушать (1..1800)")
	filterPtr := fs.String("f", "googlevideo.com", "показывать только хосты, оканчивающиеся на это (пусто — все)")
	fs.SetOutput(os.Stderr)
	if err := fs.Parse(os.Args[1:]); err != nil {
		os.Exit(2)
	}
	if *sec < 1 || *sec > 1800 {
		fmt.Fprintln(os.Stderr, "ytsniff: -t 1..1800")
		os.Exit(2)
	}
	list := strings.Split(*ifaces, ",")
	for i := range list {
		list[i] = strings.TrimSpace(list[i])
	}
	list = availableIfaces(list)
	filter := strings.ToLower(strings.TrimSpace(*filterPtr))
	flows := make(map[string]*flow)
	stats := make(map[string]*hostStat)
	fmt.Fprintf(os.Stderr, "ytsniff: слушаю %s, %d с, фильтр %q\n", strings.Join(list, ","), *sec, filter)
	_, err := listen(list, time.Duration(*sec)*time.Second, filter, flows, stats)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	names := make([]string, 0, len(stats))
	for h := range stats {
		names = append(names, h)
	}
	sort.Slice(names, func(i, j int) bool {
		if stats[names[i]].count != stats[names[j]].count {
			return stats[names[i]].count > stats[names[j]].count
		}
		return names[i] < names[j]
	})
	out := bufio.NewWriter(os.Stdout)
	for _, h := range names {
		st := stats[h]
		ips := make([]string, 0, len(st.ips))
		for ip := range st.ips {
			ips = append(ips, ip)
		}
		sort.Strings(ips)
		fmt.Fprintf(out, "%d\t%s\t%s\n", st.count, h, strings.Join(ips, ","))
	}
	out.Flush()
}
