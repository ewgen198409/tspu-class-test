// utlscurl — curl-совместимый клиент с TLS-отпечатком браузера (uTLS).
//
// Контракт (совместим с blockcheck2.sh, tspu-test, ttcore.sh):
//   -Unsupported flags / http:// -> делегирование в /usr/bin/curl (как в оригинале);
//   -HTTPS + --connect-to (или явно заданный UTLS_HELLO) -> собственный
//    uTLS-handshake с отпечатком UTLS_HELLO=chrome|ios|safari|firefox|edge.
//   -Поддерживаемые метрики -w: http_code, time_total, time_connect,
//    time_appconnect, time_starttransfer, ssl_verify_result, size_download,
//    url_effective.
package main

import (
	"bufio"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	utls "github.com/refraction-networking/utls"
)

type opts struct {
	args         []string
	url          string
	method       string
	output       string
	dumpHeader   string
	writeOut     string
	userAgent    string
	maxTime      float64
	connectTo    []string
	tls13        bool
	tls12        bool
	tlsMax       string
	head         bool
	silent       bool
	showError    bool
	verbose      bool
	disallowed   bool
	helloSet     bool
}

func parse(args []string) *opts {
	o := &opts{args: args, method: "GET", userAgent: "curl/8.5.0", maxTime: 30}
	setVal := func(flag, v string) {
		switch flag {
		case "o":
			o.output = v
		case "D":
			o.dumpHeader = v
		case "w":
			o.writeOut = v
		case "A":
			o.userAgent = v
		case "m":
			o.maxTime, _ = strconv.ParseFloat(v, 64)
		case "connect-to":
			o.connectTo = append(o.connectTo, v)
		case "tls-max":
			o.tlsMax = v
		}
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			if i+1 < len(args) {
				o.url = args[i+1]
			}
			break
		}
		if strings.HasPrefix(a, "--") {
			name, v, hasVal := strings.Cut(a[2:], "=")
			switch name {
			case "silent":
				o.silent = true
			case "show-error":
				o.showError = true
			case "verbose":
				o.verbose = true
			case "head":
				o.head = true
				o.method = "HEAD"
			case "tlsv1.3":
				o.tls13 = true
			case "tlsv1.2":
				o.tls12 = true
			case "output", "dump-header", "write-out", "user-agent",
				"max-time", "connect-to", "tls-max":
				if !hasVal {
					if i+1 < len(args) {
						i++
						v = args[i]
					} else {
						v = ""
					}
				}
				setVal(name, v)
			default:
				// Любой неподдерживаемый флаг (в т.ч. -H, -d, -k, --http3-only) -> curl.
				o.disallowed = true
			}
			continue
		}
		if len(a) > 1 && a[0] == '-' {
			// Сгруппированные короткие флаги curl: -sS, -Ss, -Is, -o/dev/null.
			for j := 1; j < len(a); j++ {
				c := a[j]
				switch c {
				case 's':
					o.silent = true
				case 'S':
					o.showError = true
				case 'v':
					o.verbose = true
				case 'I':
					o.head = true
					o.method = "HEAD"
				case 'o', 'D', 'w', 'A', 'm':
					var v string
					if j+1 < len(a) {
						v = a[j+1:]
					} else if i+1 < len(args) {
						i++
						v = args[i]
					}
					setVal(string(c), v)
					j = len(a)
				default:
					o.disallowed = true
				}
			}
			continue
		}
		if o.url == "" {
			o.url = a
		} else {
			o.disallowed = true
		}
	}
	return o
}

func helloID(name string) (utls.ClientHelloID, bool) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "", "chrome", "android":
		return utls.HelloChrome_Auto, true
	case "ios":
		return utls.HelloIOS_Auto, true
	case "safari":
		return utls.HelloSafari_Auto, true
	case "firefox":
		return utls.HelloFirefox_Auto, true
	case "edge":
		return utls.HelloEdge_Auto, true
	}
	return utls.ClientHelloID{}, false
}

// classify повторяет решение оригинального utlscurl: нативные запросы — только
// HTTPS с --connect-to (прогон blockcheck2) либо явно заданный UTLS_HELLO с
// простым GET/HEAD (проверка профиля отпечатка). Всё остальное отдаём curl,
// чтобы не ломать проверки возможностей libcurl в blockcheck2.sh.
func classify(o *opts) (bool, string) {
	if o.disallowed || o.url == "" || o.tls12 {
		return false, "unsupported option"
	}
	if !strings.HasPrefix(o.url, "https://") {
		return false, "plain http"
	}
	if o.tlsMax != "" && o.tlsMax != "1.3" {
		return false, "tls-max<1.3"
	}
	hasConnect := len(o.connectTo) > 0
	if !hasConnect && !o.helloSet {
		return false, "no --connect-to and no UTLS_HELLO"
	}
	if _, err := url.Parse(o.url); err != nil {
		return false, "bad url"
	}
	return true, ""
}

func connectTarget(u *url.URL, connects []string) string {
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		port = "443"
	}
	for _, c := range connects {
		p := strings.Split(c, ":")
		if len(p) < 3 || len(p) > 4 {
			continue
		}
		h1, p1, h2 := p[0], p[1], p[2]
		if h1 != host || (p1 != "" && p1 != port) || h2 == "" {
			continue
		}
		p2 := port
		if len(p) == 4 && p[2] != "" {
			p2 = p[3]
		}
		return net.JoinHostPort(h2, p2)
	}
	return net.JoinHostPort(host, port)
}

type timings struct {
	connect    float64
	appConnect float64
	total      float64
	code       int
	verify     int
	downloaded int64
}

func expandWriteOut(s string, u *url.URL, t timings) string {
	code := "000"
	if t.code > 0 {
		code = strconv.Itoa(t.code)
	}
	repl := map[string]string{
		"http_code":           code,
		"time_total":          fmt.Sprintf("%.6f", t.total),
		"time_connect":        fmt.Sprintf("%.6f", t.connect),
		"time_appconnect":     fmt.Sprintf("%.6f", t.appConnect),
		"time_starttransfer":  fmt.Sprintf("%.6f", t.total),
		"ssl_verify_result":   strconv.Itoa(t.verify),
		"size_download":       strconv.FormatInt(t.downloaded, 10),
		"url_effective":       u.String(),
		"num_connects":        "1",
		"content_type":        "",
		"speed_download":      "0",
	}
	for k, v := range repl {
		s = strings.ReplaceAll(s, "%{"+k+"}", v)
	}
	return s
}

func fail(o *opts, u *url.URL, t timings, code int, format string, a ...any) int {
	if o.writeOut != "" {
		fmt.Print(expandWriteOut(o.writeOut, u, t))
	}
	if !o.silent || o.showError {
		fmt.Fprintf(os.Stderr, "curl: (%d) "+format+"\n", append([]any{code}, a...)...)
	}
	return code
}

func logLine(msg string) {
	if p := os.Getenv("UTLSCURL_LOG"); p != "" {
		if f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644); err == nil {
			fmt.Fprintln(f, msg)
			f.Close()
		}
	}
}

func delegate(args []string) int {
	logLine("delegated: " + strings.Join(args, " "))
	c := exec.Command("/usr/bin/curl", args...)
	c.Stdin = os.Stdin
	c.Stdout = os.Stdout
	c.Stderr = os.Stderr
	if err := c.Run(); err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return ee.ExitCode()
		}
		fmt.Fprintf(os.Stderr, "utlscurl: cannot exec /usr/bin/curl: %v\n", err)
		return 127
	}
	return 0
}

func runNative(o *opts, u *url.URL, hello utls.ClientHelloID) int {
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		port = "443"
	}
	reqTarget := u.RequestURI()
	if reqTarget == "" {
		reqTarget = "/"
	}
	hostHeader := host
	if u.Port() != "" {
		hostHeader = u.Host
	}
	t0 := time.Now()
	t := timings{}
	timeout := time.Duration(o.maxTime * float64(time.Second))
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	target := connectTarget(u, o.connectTo)
	raw, err := net.DialTimeout("tcp", target, timeout)
	if err != nil {
		return fail(o, u, t, 28, "Connection timed out: %v", err)
	}
	defer raw.Close()
	raw.SetDeadline(t0.Add(timeout))
	t.connect = time.Since(t0).Seconds()

	cfg := &utls.Config{
		ServerName:         host,
		InsecureSkipVerify: false,
		MinVersion:         utls.VersionTLS12,
		MaxVersion:         utls.VersionTLS13,
		NextProtos:         []string{"http/1.1"},
	}
	if o.tls13 {
		cfg.MinVersion = utls.VersionTLS13
	}
	uconn := utls.UClient(raw, cfg, hello)
	// Парроты Chrome/iOS включают h2 в ALPN, а мы шлём HTTP/1.1-запрос:
	// принудительно оставляем http/1.1 в ALPN, сохраняя остальной отпечаток.
	if err := uconn.BuildHandshakeState(); err != nil {
		return fail(o, u, t, 35, "TLS init error: %v", err)
	}
	for _, ext := range uconn.Extensions {
		if alpn, ok := ext.(*utls.ALPNExtension); ok {
			alpn.AlpnProtocols = []string{"http/1.1"}
		}
	}
	if err := uconn.BuildHandshakeState(); err != nil {
		return fail(o, u, t, 35, "TLS init error: %v", err)
	}
	if err := uconn.Handshake(); err != nil {
		var uae x509.UnknownAuthorityError
		if errors.As(err, &uae) {
			t.verify = 60
			return fail(o, u, t, 60, "SSL certificate problem: %v", err)
		}
		return fail(o, u, t, 35, "TLS connect error: %v", err)
	}
	t.appConnect = time.Since(t0).Seconds()

	req := fmt.Sprintf("%s %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\nAccept: */*\r\nConnection: close\r\n\r\n",
		o.method, reqTarget, hostHeader, o.userAgent)
	if _, err := io.WriteString(uconn, req); err != nil {
		return fail(o, u, t, 55, "Send failure: %v", err)
	}
	br := bufio.NewReader(uconn)
	resp, err := http.ReadResponse(br, &http.Request{Method: o.method})
	if err != nil {
		return fail(o, u, t, 56, "Failure when receiving data: %v", err)
	}
	t.code = resp.StatusCode

	var out io.Writer = os.Stdout
	if o.output != "" && o.output != "/dev/null" {
		f, err := os.Create(o.output)
		if err != nil {
			return fail(o, u, t, 23, "Failed to write %s: %v", o.output, err)
		}
		defer f.Close()
		out = f
	}
	if o.dumpHeader != "" && o.dumpHeader != "/dev/null" {
		if f, err := os.Create(o.dumpHeader); err == nil {
			resp.Write(f)
			f.Close()
		}
	}
	var hdrBuf strings.Builder
	resp.Write(&hdrBuf)
	if o.head && (o.output == "" || o.output == "/dev/null") {
		io.WriteString(out, hdrBuf.String())
	} else if o.method != "HEAD" {
		n, _ := io.Copy(out, resp.Body)
		t.downloaded = n
	}
	resp.Body.Close()
	t.total = time.Since(t0).Seconds()
	if o.writeOut != "" {
		fmt.Print(expandWriteOut(o.writeOut, u, t))
	}
	if o.verbose {
		fmt.Fprintf(os.Stderr, "* Connected to %s (%s)\n* TLS: %s %s\n", target, host, hello.Client, hello.Version)
	}
	return 0
}

func main() {
	o := parse(os.Args[1:])
	helloName := os.Getenv("UTLS_HELLO")
	o.helloSet = helloName != ""
	hello, ok := helloID(helloName)
	if !ok {
		// Неизвестный отпечаток: безопасный откат на curl.
		fmt.Fprintf(os.Stderr, "utlscurl: unknown UTLS_HELLO=%q\n", helloName)
		os.Exit(delegate(o.args))
	}
	if native, why := classify(o); native {
		u, err := url.Parse(o.url)
		if err == nil {
			logLine(fmt.Sprintf("utls hello=%s url=%s", strings.ToLower(helloName), o.url))
			os.Exit(runNative(o, u, hello))
		}
	} else if os.Getenv("UTLSCURL_LOG") != "" {
		logLine("delegated: " + why + ": " + strings.Join(o.args, " "))
	}
	os.Exit(delegate(o.args))
}
