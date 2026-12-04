package agent

import (
	"bufio"
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// Deterministic ingestion of scanner output files (nmap -oX, nuclei -jsonl,
// httpx -json, ffuf -of json, gobuster -o json, nikto -Format xml,
// wpscan --format json, whatweb --log-json, arjun -o json). The rules are
// the bbot parser's: only typed fields are read and validated, and every
// free-text field the target shapes (banner, product, title, template name,
// extracted value, nikto description, wpscan finding detail) is kept only
// inside one Go-quoted fact detail. It never reaches a summary, a notable
// item or an instruction.

// scanNotableMax caps the notable items returned per type.
const scanNotableMax = 20

// scanMaxItems caps the assets and facts one file may yield. The records past
// it are counted, not ingested, and the result is marked truncated.
const scanMaxItems = 50000

// scanIngest is what one scanner file yields: counters, the insert_assets
// items, the facts, and a capped list of notable items per type.
type scanIngest struct {
	Events, Ports, Skipped, Oversized, OverCap int
	Truncated                                  bool
	hosts, urls                                map[string]bool
	Assets                                     []assetInputItem
	Facts                                      []factItem
	Notable                                    map[string][]string
}

func newScanIngest() *scanIngest {
	return &scanIngest{hosts: map[string]bool{}, urls: map[string]bool{}, Notable: map[string][]string{}}
}

func (s *scanIngest) note(kind, item string) {
	if len(s.Notable[kind]) < scanNotableMax {
		s.Notable[kind] = append(s.Notable[kind], item)
	}
}

// full reports whether the item cap is reached; the record is then counted
// in OverCap and dropped. It is checked once per record, so the last record
// admitted may take the total slightly past the cap.
func (s *scanIngest) full() bool {
	if len(s.Assets)+len(s.Facts) < scanMaxItems {
		return false
	}
	s.OverCap++
	s.Truncated = true
	return true
}

// fact records a tool_output fact: the summary is built by the caller from
// typed fields only, the detail is the compact JSON of detail as one Go-quoted
// inert string.
func (s *scanIngest) fact(summary string, detail any) {
	b, _ := json.Marshal(detail)
	s.Facts = append(s.Facts, factItem{Summary: summary, Detail: strconv.Quote(string(b)), Source: factSourceToolOutput})
}

// scanHost returns h as a lower-case IP or hostname, "" when it is neither.
func scanHost(h string) string {
	h = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".")
	if ip := net.ParseIP(h); ip != nil {
		return ip.String()
	}
	if bbotHostRe.MatchString(h) {
		return h
	}
	return ""
}

// scanURL returns raw re-serialized without its userinfo, and its host, when
// it is an http(s) URL with a valid host, "" otherwise.
func scanURL(raw string) (string, string) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return "", ""
	}
	h := scanHost(u.Hostname())
	if h == "" {
		return "", ""
	}
	u.User = nil // credentials never reach an asset, a note or a fact
	return u.String(), h
}

// stripUserinfo removes the userinfo (user:pass@) from raw, a URL or a bare
// host[:port] as a scanner prints it, and keeps every other byte. It is for
// the raw values kept in a fact detail: unlike scanURL it never rejects, and a
// value with no userinfo, or a path with no authority, is returned unchanged.
func stripUserinfo(raw string) string {
	start := 0 // the authority follows "scheme://" or "//"; a bare value is all authority
	if i := strings.Index(raw, "//"); i == 0 || i > 0 && raw[i-1] == ':' && !strings.ContainsAny(raw[:i-1], "/?#@") {
		start = i + 2
	} else if strings.ContainsAny(raw, "/?#") {
		return raw
	}
	auth := raw[start:]
	if j := strings.IndexAny(auth, "/?#"); j >= 0 {
		auth = auth[:j]
	}
	if at := strings.LastIndex(auth, "@"); at >= 0 {
		return raw[:start] + raw[start+at+1:]
	}
	return raw
}

// scanHostOf reads a host from a URL, a host:port or a bare host.
func scanHostOf(s string) string {
	if _, h := scanURL(s); h != "" {
		return h
	}
	if h, _, err := net.SplitHostPort(strings.TrimSpace(s)); err == nil {
		return scanHost(h)
	}
	return scanHost(s)
}

// ---- nmap -oX ----

type nmapHost struct {
	Status struct {
		State string `xml:"state,attr"`
	} `xml:"status"`
	Addrs []struct {
		Addr string `xml:"addr,attr"`
		Type string `xml:"addrtype,attr"`
	} `xml:"address"`
	Names []struct {
		Name string `xml:"name,attr"`
		Type string `xml:"type,attr"`
	} `xml:"hostnames>hostname"`
	Ports []struct {
		Proto string `xml:"protocol,attr"`
		ID    string `xml:"portid,attr"`
		State struct {
			State string `xml:"state,attr"`
		} `xml:"state"`
		Svc struct {
			Name    string   `xml:"name,attr"`
			Product string   `xml:"product,attr"`
			Version string   `xml:"version,attr"`
			Tunnel  string   `xml:"tunnel,attr"`
			CPE     []string `xml:"cpe"`
		} `xml:"service"`
	} `xml:"ports>port"`
	OS []struct {
		Name     string `xml:"name,attr"`
		Accuracy string `xml:"accuracy,attr"`
	} `xml:"os>osmatch"`
}

// readNmapXML streams the file and decodes one <host> element at a time. A file
// cut short keeps the hosts read before the cut and is marked truncated; a file
// with no <nmaprun> root, or with no complete host that fails to parse, is an
// error.
func readNmapXML(r io.Reader, s *scanIngest) error {
	dec := xml.NewDecoder(r)
	root := false
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			if !root {
				return errors.New("no nmaprun element")
			}
			return nil
		}
		if err == nil {
			se, ok := tok.(xml.StartElement)
			root = root || (ok && se.Name.Local == "nmaprun")
			if !ok || se.Name.Local != "host" {
				continue
			}
			var h nmapHost
			if err = dec.DecodeElement(&h, &se); err == nil {
				s.Events++
				s.addNmapHost(h)
				continue
			}
		}
		if s.Events == 0 {
			return err
		}
		s.Truncated = true
		return nil
	}
}

// nmapWebScheme returns the URL scheme of an nmap web service, "" otherwise.
func nmapWebScheme(name, tunnel string) string {
	switch name {
	case "http", "http-alt", "http-proxy":
		if tunnel == "ssl" {
			return "https"
		}
		return "http"
	case "https", "https-alt":
		return "https"
	}
	return ""
}

func (s *scanIngest) addNmapHost(h nmapHost) {
	if h.Status.State != "up" || s.full() {
		return
	}
	ip := ""
	for _, a := range h.Addrs {
		if ip == "" && (a.Type == "ipv4" || a.Type == "ipv6") && net.ParseIP(a.Addr) != nil {
			ip = scanHost(a.Addr)
		}
	}
	if ip == "" {
		s.Skipped++
		return
	}
	s.hosts[ip] = true
	detail := map[string]any{"ip": ip, "hostnames": h.Names, "os": h.OS}
	var bound []string
	for _, n := range h.Names {
		// Only the name the operator scanned is bound to the IP; a PTR name is
		// third-party data and stays in the fact detail.
		if hn := scanHost(n.Name); n.Type == "user" && hn != "" && net.ParseIP(hn) == nil {
			bound = append(bound, hn)
		}
	}
	var open []db.PortService
	var list []string
	var ports []map[string]any
	for _, p := range h.Ports {
		port, err := strconv.Atoi(p.ID)
		if err != nil || port <= 0 || port > 65535 || p.State.State != "open" ||
			(p.Proto != "tcp" && p.Proto != "udp" && p.Proto != "sctp") {
			continue
		}
		name := bbotToken(p.Svc.Name)
		if name == "" {
			name = "unknown"
		}
		s.Ports++
		pp := fmt.Sprintf("%d/%s", port, p.Proto)
		list = append(list, pp)
		open = append(open, db.PortService{Port: port, Service: name})
		ports = append(ports, map[string]any{"port": pp, "service": p.Svc.Name, "product": p.Svc.Product,
			"version": p.Svc.Version, "tunnel": p.Svc.Tunnel, "cpe": p.Svc.CPE})
		s.note("ports", ip+" "+pp+" "+name)
		if scheme := nmapWebScheme(name, p.Svc.Tunnel); scheme != "" && p.Proto == "tcp" {
			u := scheme + "://" + net.JoinHostPort(ip, strconv.Itoa(port))
			s.urls[u] = true
			s.note("urls", u)
			s.Assets = append(s.Assets, assetInputItem{Type: "service", URL: u, IP: ip})
		} else {
			s.Assets = append(s.Assets, assetInputItem{Type: "service", IP: ip, Port: port, ServiceName: name})
		}
	}
	s.Assets = append(s.Assets, assetInputItem{Type: "ip", IP: ip, BoundDomains: bound, OpenPorts: open})
	s.note("hosts", fmt.Sprintf("%s (%d open ports)", ip, len(list)))
	shown := list
	if len(shown) > 50 {
		shown = shown[:50]
	}
	summary := fmt.Sprintf("nmap: host %s has %d open ports: %s", ip, len(list), strings.Join(shown, ", "))
	if len(list) > len(shown) {
		summary += fmt.Sprintf(" and %d more", len(list)-len(shown))
	}
	detail["ports"] = ports
	s.fact(summary, detail)
}

// readJSONLines calls fn with each non-blank line of r, and returns the number
// of lines skipped for exceeding bbotMaxLineBytes. fn must not keep the line:
// its buffer is reused by the next read.
func readJSONLines(r io.Reader, fn func(line []byte)) (int, error) {
	oversized := 0
	br := bufio.NewReaderSize(r, bbotMaxLineBytes)
	for {
		line, err := br.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			for errors.Is(err, bufio.ErrBufferFull) { // drop the rest of the line
				_, err = br.ReadSlice('\n')
			}
			oversized++
			line = nil
		}
		if len(bytes.TrimSpace(line)) > 0 {
			fn(line)
		}
		if errors.Is(err, io.EOF) {
			return oversized, nil
		}
		if err != nil {
			return oversized, err
		}
	}
}

// ---- nuclei -jsonl ----

type nucleiResult struct {
	TemplateID string `json:"template-id"`
	Info       struct {
		Name     string `json:"name"`
		Severity string `json:"severity"`
	} `json:"info"`
	Host        string   `json:"host"`
	MatchedAt   string   `json:"matched-at"`
	MatcherName string   `json:"matcher-name"`
	Extracted   []string `json:"extracted-results"`
}

// addNuclei records one nuclei result as a fact, and the scanned target (not
// the matched path) as an asset when it is valid. No finding: a scanner match
// is unverified until the planner checks it.
func (s *scanIngest) addNuclei(line []byte) {
	var r nucleiResult
	if s.full() {
		return
	}
	if json.Unmarshal(line, &r) != nil {
		s.Skipped++
		return
	}
	host := scanHostOf(r.Host)
	if host == "" {
		host = scanHostOf(r.MatchedAt)
	}
	tid := bbotToken(r.TemplateID)
	if tid == "" || host == "" {
		s.Skipped++
		return
	}
	sev := strings.ToLower(r.Info.Severity)
	switch sev {
	case "info", "low", "medium", "high", "critical":
	default:
		sev = "unknown"
	}
	s.Events++
	s.hosts[host] = true
	if u, _ := scanURL(r.MatchedAt); u != "" {
		s.urls[u] = true
	}
	switch u, _ := scanURL(r.Host); {
	case u != "":
		s.Assets = append(s.Assets, assetInputItem{Type: "service", URL: u})
	case net.ParseIP(host) != nil:
		s.Assets = append(s.Assets, assetInputItem{Type: "ip", IP: host})
	default:
		s.Assets = append(s.Assets, assetInputItem{Type: "subdomain", Domain: host})
	}
	s.note("results", tid+" ("+sev+") on "+host)
	s.fact(fmt.Sprintf("nuclei: template %s (severity %s) matched on %s; unverified scanner result", tid, sev, host),
		map[string]any{"name": r.Info.Name, "host": stripUserinfo(r.Host), "matched_at": stripUserinfo(r.MatchedAt),
			"matcher_name": r.MatcherName, "extracted_results": r.Extracted})
}

// ---- httpx -json ----

type httpxResult struct {
	URL           string          `json:"url"`
	StatusCode    int             `json:"status_code"`
	Title         string          `json:"title"`
	Tech          []string        `json:"tech"`
	Webserver     string          `json:"webserver"`
	ContentLength int64           `json:"content_length"`
	Host          string          `json:"host"`
	IP            string          `json:"ip"`
	TLS           json.RawMessage `json:"tls"`
}

func (s *scanIngest) addHttpx(line []byte) {
	var r httpxResult
	if s.full() {
		return
	}
	if json.Unmarshal(line, &r) != nil {
		s.Skipped++
		return
	}
	u, host := scanURL(r.URL)
	if u == "" {
		s.Skipped++
		return
	}
	s.Events++
	s.hosts[host] = true
	s.urls[u] = true
	item := assetInputItem{Type: "service", URL: u, PageTitle: r.Title, Technologies: r.Tech}
	for _, c := range []string{r.IP, r.Host} {
		if ip := net.ParseIP(strings.TrimSpace(c)); ip != nil {
			item.IP = ip.String()
			break
		}
	}
	if r.StatusCode > 0 {
		item.StatusCode = &r.StatusCode
	}
	if r.ContentLength > 0 {
		item.ContentLength = &r.ContentLength
	}
	s.Assets = append(s.Assets, item)
	s.note("urls", fmt.Sprintf("%s %d", u, r.StatusCode))
	s.fact(fmt.Sprintf("httpx: %s responded with status %d", u, r.StatusCode),
		map[string]any{"title": r.Title, "tech": r.Tech, "webserver": r.Webserver, "content_length": r.ContentLength,
			"host": stripUserinfo(r.Host), "ip": r.IP, "tls": r.TLS})
}

// ---- ffuf -of json ----

type ffufResult struct {
	Input    json.RawMessage `json:"input"`
	Status   int             `json:"status"`
	Length   int64           `json:"length"`
	Words    int             `json:"words"`
	Lines    int             `json:"lines"`
	URL      string          `json:"url"`
	Redirect string          `json:"redirectlocation"`
}

// readFfufJSON walks the top-level object and decodes results[] one element at
// a time. Other keys are skipped. A file cut short keeps the results read
// before the cut and is marked truncated.
func readFfufJSON(r io.Reader, s *scanIngest) error {
	dec := json.NewDecoder(r)
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return errors.New("not a JSON object")
	}
	err := func() error {
		for dec.More() {
			key, err := dec.Token()
			if err != nil {
				return err
			}
			if key != "results" {
				var skip json.RawMessage
				if err := dec.Decode(&skip); err != nil {
					return err
				}
				continue
			}
			if tok, err := dec.Token(); err != nil || tok != json.Delim('[') {
				return errors.New("results is not an array")
			}
			for dec.More() {
				var raw json.RawMessage
				if err := dec.Decode(&raw); err != nil {
					return err
				}
				s.addFfuf(raw)
			}
			if _, err := dec.Token(); err != nil { // ']'
				return err
			}
		}
		_, err := dec.Token() // '}'
		return err
	}()
	if err != nil {
		s.Truncated = true
	}
	return nil
}

func (s *scanIngest) addFfuf(raw json.RawMessage) {
	var r ffufResult
	if s.full() {
		return
	}
	if json.Unmarshal(raw, &r) != nil {
		s.Skipped++
		return
	}
	u, host := scanURL(r.URL)
	if u == "" {
		s.Skipped++
		return
	}
	s.Events++
	s.hosts[host] = true
	s.urls[u] = true
	item := assetInputItem{Type: "service", URL: u}
	if r.Status > 0 {
		item.StatusCode = &r.Status
	}
	if r.Length > 0 {
		item.ContentLength = &r.Length
	}
	s.Assets = append(s.Assets, item)
	s.note("urls", fmt.Sprintf("%s %d", u, r.Status))
	s.fact(fmt.Sprintf("ffuf: %s returned status %d, %d bytes, %d words, %d lines", u, r.Status, r.Length, r.Words, r.Lines),
		map[string]any{"input": r.Input, "redirectlocation": stripUserinfo(r.Redirect)})
}

// ---- gobuster -o json ----

type gobusterResult struct {
	Path   string `json:"path"`
	Status int    `json:"status"`
	Size   int64  `json:"size"`
	URL    string `json:"url"`
}

// readGobusterJSON walks the top-level object and decodes results[] one
// element at a time, mirroring readFfufJSON. A file cut short keeps the
// results read before the cut and is marked truncated.
func readGobusterJSON(r io.Reader, s *scanIngest) error {
	dec := json.NewDecoder(r)
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return errors.New("not a JSON object")
	}
	err := func() error {
		for dec.More() {
			key, err := dec.Token()
			if err != nil {
				return err
			}
			if key != "results" {
				var skip json.RawMessage
				if err := dec.Decode(&skip); err != nil {
					return err
				}
				continue
			}
			if tok, err := dec.Token(); err != nil || tok != json.Delim('[') {
				return errors.New("results is not an array")
			}
			for dec.More() {
				var raw json.RawMessage
				if err := dec.Decode(&raw); err != nil {
					return err
				}
				s.addGobuster(raw)
			}
			if _, err := dec.Token(); err != nil { // ']'
				return err
			}
		}
		_, err := dec.Token() // '}'
		return err
	}()
	if err != nil {
		s.Truncated = true
	}
	return nil
}

func (s *scanIngest) addGobuster(raw json.RawMessage) {
	var r gobusterResult
	if s.full() {
		return
	}
	if json.Unmarshal(raw, &r) != nil {
		s.Skipped++
		return
	}
	u, host := scanURL(r.URL)
	if u == "" {
		s.Skipped++
		return
	}
	s.Events++
	s.hosts[host] = true
	s.urls[u] = true
	item := assetInputItem{Type: "service", URL: u}
	if r.Status > 0 {
		item.StatusCode = &r.Status
	}
	if r.Size > 0 {
		item.ContentLength = &r.Size
	}
	s.Assets = append(s.Assets, item)
	s.note("urls", fmt.Sprintf("%s %d", u, r.Status))
	s.fact(fmt.Sprintf("gobuster: %s returned status %d, %d bytes", u, r.Status, r.Size),
		map[string]any{"path": r.Path})
}

// ---- nikto -Format xml ----

type niktoItem struct {
	Method      string `xml:"method"`
	URI         string `xml:"uri"`
	Description string `xml:"description"`
	OsvdbID     string `xml:"osvdbid"`
	OsvdbType   string `xml:"osvdbtype"`
}

type niktoScanDetails struct {
	TargetIP       string      `xml:"targetip"`
	TargetHostname string      `xml:"targethostname"`
	TargetPort     string      `xml:"targetport"`
	TargetBanner   string      `xml:"targetbanner"`
	Items          []niktoItem `xml:"item"`
}

type niktoDocument struct {
	ScanDetails []niktoScanDetails `xml:"scandetails"`
}

// readNiktoXML decodes the whole document. Nikto files are small (one per
// host); a file with no <nikto> root is refused.
func readNiktoXML(r io.Reader, s *scanIngest) error {
	data, err := io.ReadAll(io.LimitReader(r, scanMaxFileBytes))
	if err != nil {
		return err
	}
	if len(data) == 0 {
		return errors.New("empty file")
	}
	// Quick root check without trusting the payload.
	dec := xml.NewDecoder(bytes.NewReader(data))
	root := false
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		if se, ok := tok.(xml.StartElement); ok {
			root = root || se.Name.Local == "nikto"
			break
		}
	}
	if !root {
		return errors.New("no nikto element")
	}
	var doc niktoDocument
	if err := xml.Unmarshal(data, &doc); err != nil {
		return err
	}
	for _, sd := range doc.ScanDetails {
		s.addNiktoScan(sd)
	}
	return nil
}

func (s *scanIngest) addNiktoScan(sd niktoScanDetails) {
	host := scanHost(sd.TargetHostname)
	if host == "" {
		host = scanHost(sd.TargetIP)
	}
	if host == "" {
		s.Skipped += len(sd.Items)
		return
	}
	s.hosts[host] = true
	port, _ := strconv.Atoi(strings.TrimSpace(sd.TargetPort))
	for _, it := range sd.Items {
		if s.full() {
			return
		}
		// Rebuild the URL from typed fields only; the URI is target-shaped
		// free text and is validated as a path, never trusted as a host.
		uri := strings.TrimSpace(it.URI)
		if uri == "" || !strings.HasPrefix(uri, "/") {
			s.Skipped++
			continue
		}
		// Reject URIs with userinfo or absolute URLs smuggled in.
		if strings.Contains(uri, "://") || strings.Contains(uri, "@") {
			s.Skipped++
			continue
		}
		scheme := "http"
		if port == 443 || port == 8443 {
			scheme = "https"
		}
		hostPort := host
		if port > 0 {
			hostPort = net.JoinHostPort(host, strconv.Itoa(port))
		}
		u := scheme + "://" + hostPort + uri
		clean, h := scanURL(u)
		if clean == "" {
			s.Skipped++
			continue
		}
		s.Events++
		s.hosts[h] = true
		s.urls[clean] = true
		s.Assets = append(s.Assets, assetInputItem{Type: "service", URL: clean})
		method := bbotToken(it.Method)
		if method == "" {
			method = "GET"
		}
		s.note("results", fmt.Sprintf("nikto %s %s on %s", method, clean, h))
		s.fact(fmt.Sprintf("nikto: %s %s on %s; unverified scanner result", method, clean, h),
			map[string]any{"description": it.Description, "osvdbid": it.OsvdbID, "osvdbtype": it.OsvdbType,
				"targetbanner": sd.TargetBanner, "targetip": sd.TargetIP})
	}
}

// ---- wpscan --format json ----

type wpscanFinding struct {
	Type    string `json:"type"`
	URL     string `json:"url"`
	Details string `json:"details"`
}

type wpscanUser struct {
	ID          int    `json:"id"`
	Login       string `json:"login"`
	DisplayName string `json:"display_name"`
}

type wpscanPlugin struct {
	Slug     string `json:"slug"`
	Location string `json:"location"`
	Version  string `json:"version"`
}

type wpscanTheme struct {
	Slug     string `json:"slug"`
	Location string `json:"location"`
	Version  string `json:"version"`
}

type wpscanResult struct {
	TargetURL          string            `json:"target_url"`
	EffectiveURL       string            `json:"effective_url"`
	InterestingFindings []wpscanFinding  `json:"interesting_findings"`
	Users              []wpscanUser      `json:"users"`
	Plugins            []wpscanPlugin    `json:"plugins"`
	Themes             []wpscanTheme     `json:"themes"`
	ConfigBackups      []json.RawMessage `json:"config_backups"`
	DBExports          []json.RawMessage `json:"db_exports"`
}

// readWpscanJSON decodes the single top-level object wpscan writes.
func readWpscanJSON(r io.Reader, s *scanIngest) error {
	data, err := io.ReadAll(io.LimitReader(r, scanMaxFileBytes))
	if err != nil {
		return err
	}
	data = bytes.TrimSpace(data)
	if len(data) == 0 || data[0] != '{' {
		return errors.New("not a JSON object")
	}
	var res wpscanResult
	if err := json.Unmarshal(data, &res); err != nil {
		return err
	}
	s.addWpscan(res)
	return nil
}

func (s *scanIngest) addWpscan(res wpscanResult) {
	if s.full() {
		return
	}
	target := res.EffectiveURL
	if target == "" {
		target = res.TargetURL
	}
	u, host := scanURL(target)
	if u == "" {
		s.Skipped++
		return
	}
	s.Events++
	s.hosts[host] = true
	s.urls[u] = true
	s.Assets = append(s.Assets, assetInputItem{Type: "service", URL: u})
	s.note("urls", u)
	// Interesting findings: one fact per finding, typed summary only.
	for _, f := range res.InterestingFindings {
		if s.full() {
			return
		}
		ftype := bbotToken(f.Type)
		if ftype == "" {
			s.Skipped++
			continue
		}
		fu, _ := scanURL(f.URL)
		if fu == "" {
			fu = u
		}
		s.Events++
		s.note("results", fmt.Sprintf("wpscan %s on %s", ftype, host))
		s.fact(fmt.Sprintf("wpscan: %s on %s; unverified scanner result", ftype, host),
			map[string]any{"url": stripUserinfo(f.URL), "details": f.Details})
	}
	// Users: login is target-shaped; keep it in detail, never in summary.
	for _, usr := range res.Users {
		if s.full() {
			return
		}
		if usr.Login == "" {
			s.Skipped++
			continue
		}
		s.Events++
		s.note("results", fmt.Sprintf("wpscan user %d on %s", usr.ID, host))
		s.fact(fmt.Sprintf("wpscan: user id %d on %s", usr.ID, host),
			map[string]any{"login": usr.Login, "display_name": usr.DisplayName})
	}
	// Plugins and themes: slug is validated as a token.
	for _, p := range res.Plugins {
		if s.full() {
			return
		}
		slug := bbotToken(p.Slug)
		if slug == "" {
			s.Skipped++
			continue
		}
		s.Events++
		s.note("results", fmt.Sprintf("wpscan plugin %s on %s", slug, host))
		s.fact(fmt.Sprintf("wpscan: plugin %s on %s", slug, host),
			map[string]any{"location": stripUserinfo(p.Location), "version": p.Version})
	}
	for _, th := range res.Themes {
		if s.full() {
			return
		}
		slug := bbotToken(th.Slug)
		if slug == "" {
			s.Skipped++
			continue
		}
		s.Events++
		s.note("results", fmt.Sprintf("wpscan theme %s on %s", slug, host))
		s.fact(fmt.Sprintf("wpscan: theme %s on %s", slug, host),
			map[string]any{"location": stripUserinfo(th.Location), "version": th.Version})
	}
	// Config backups and DB exports are sensitive file listings: record
	// their count as one fact, never the raw paths as assets.
	if len(res.ConfigBackups) > 0 || len(res.DBExports) > 0 {
		if s.full() {
			return
		}
		s.Events++
		s.note("results", fmt.Sprintf("wpscan %d config backups, %d db exports on %s", len(res.ConfigBackups), len(res.DBExports), host))
		s.fact(fmt.Sprintf("wpscan: %d config backups and %d db exports on %s; unverified scanner result",
			len(res.ConfigBackups), len(res.DBExports), host),
			map[string]any{"config_backups": len(res.ConfigBackups), "db_exports": len(res.DBExports)})
	}
}

// ---- whatweb --log-json ----

type whatwebResult struct {
	Target     string            `json:"target"`
	HTTPStatus int               `json:"http_status"`
	Plugins    map[string]any    `json:"plugins"`
}

// readWhatwebJSON decodes the JSON array whatweb writes with --log-json.
func readWhatwebJSON(r io.Reader, s *scanIngest) error {
	data, err := io.ReadAll(io.LimitReader(r, scanMaxFileBytes))
	if err != nil {
		return err
	}
	data = bytes.TrimSpace(data)
	if len(data) == 0 || data[0] != '[' {
		return errors.New("not a JSON array")
	}
	var results []whatwebResult
	if err := json.Unmarshal(data, &results); err != nil {
		return err
	}
	for _, res := range results {
		s.addWhatweb(res)
	}
	return nil
}

func (s *scanIngest) addWhatweb(res whatwebResult) {
	if s.full() {
		return
	}
	u, host := scanURL(res.Target)
	if u == "" {
		s.Skipped++
		return
	}
	s.Events++
	s.hosts[host] = true
	s.urls[u] = true
	item := assetInputItem{Type: "service", URL: u}
	if res.HTTPStatus > 0 {
		item.StatusCode = &res.HTTPStatus
	}
	// Technologies from plugin names (validated as tokens).
	var techs []string
	for name := range res.Plugins {
		if tok := bbotToken(name); tok != "" {
			techs = append(techs, tok)
		}
	}
	if len(techs) > 0 {
		item.Technologies = techs
	}
	s.Assets = append(s.Assets, item)
	s.note("urls", fmt.Sprintf("%s %d", u, res.HTTPStatus))
	s.fact(fmt.Sprintf("whatweb: %s responded with status %d", u, res.HTTPStatus),
		map[string]any{"plugins": res.Plugins})
}

// ---- arjun -o json ----

type arjunEntry struct {
	Params  map[string][]string `json:"params"`
	Methods []string            `json:"methods"`
}

// readArjunJSON decodes the object arjun writes: keys are URLs, values hold
// params and methods.
func readArjunJSON(r io.Reader, s *scanIngest) error {
	data, err := io.ReadAll(io.LimitReader(r, scanMaxFileBytes))
	if err != nil {
		return err
	}
	data = bytes.TrimSpace(data)
	if len(data) == 0 || data[0] != '{' {
		return errors.New("not a JSON object")
	}
	var m map[string]arjunEntry
	if err := json.Unmarshal(data, &m); err != nil {
		return err
	}
	// Deterministic order: sort keys.
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		s.addArjun(k, m[k])
	}
	return nil
}

func (s *scanIngest) addArjun(rawURL string, e arjunEntry) {
	if s.full() {
		return
	}
	u, host := scanURL(rawURL)
	if u == "" {
		s.Skipped++
		return
	}
	s.Events++
	s.hosts[host] = true
	s.urls[u] = true
	s.Assets = append(s.Assets, assetInputItem{Type: "service", URL: u})
	s.note("urls", u)
	// Count params from typed fields only.
	getCount, postCount := len(e.Params["get"]), len(e.Params["post"])
	s.fact(fmt.Sprintf("arjun: %s has %d GET and %d POST parameters", u, getCount, postCount),
		map[string]any{"params": e.Params, "methods": e.Methods})
}

// ---- bloodhound-python JSON ----

type bloodhoundNode struct {
	Properties struct {
		ObjectID  string `json:"objectid"`
		Type      string `json:"type"`
		Name      string `json:"name"`
		Enabled   bool   `json:"enabled"`
		HighValue bool   `json:"highvalue"`
	} `json:"Properties"`
	Kind string `json:"Kind"`
}

type bloodhoundFile struct {
	Meta struct {
		Method string `json:"method"`
		Type   string `json:"type"`
		Count  int    `json:"count"`
	} `json:"meta"`
	Data []bloodhoundNode `json:"data"`
}

// bloodhoundType normalizes a BloodHound Kind/Type value (e.g.
// "Domain Controller Account", "UserAccount", "GPO") to a single lowercase
// token with underscores, so multi-word types survive bbotToken's charset
// rule while arbitrary strings still cannot smuggle punctuation or
// instruction-shaped text into a summary.
func bloodhoundType(s string) string {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > 128 {
		return ""
	}
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		switch {
		case r >= 'a' && r <= 'z' || r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == ' ' || r == '-' || r == '.':
			b.WriteByte('_')
		default:
			return ""
		}
	}
	return b.String()
}

// readBloodhoundJSON decodes one BloodHound JSON file (one of the files
// inside bloodhound.zip). The agent unzips the archive first and ingests
// each JSON file separately. AD principals are not asset types, so this
// yields facts only: one summary fact with counts by type, plus one fact
// per high-value principal. Names stay in the quoted detail, never in a
// summary or notable item.
func readBloodhoundJSON(r io.Reader, s *scanIngest) error {
	data, err := io.ReadAll(io.LimitReader(r, scanMaxFileBytes))
	if err != nil {
		return err
	}
	data = bytes.TrimSpace(data)
	if len(data) == 0 || data[0] != '{' {
		return errors.New("not a JSON object")
	}
	var f bloodhoundFile
	if err := json.Unmarshal(data, &f); err != nil {
		return err
	}
	s.addBloodhound(f)
	return nil
}

func (s *scanIngest) addBloodhound(f bloodhoundFile) {
	if s.full() {
		return
	}
	if len(f.Data) == 0 {
		s.Skipped++
		return
	}
	// Count by validated type token only.
	counts := map[string]int{}
	var highValue []bloodhoundNode
	for _, n := range f.Data {
		typ := bloodhoundType(n.Properties.Type)
		if typ == "" {
			typ = bloodhoundType(n.Kind)
		}
		if typ == "" {
			s.Skipped++
			continue
		}
		counts[typ]++
		if n.Properties.HighValue {
			highValue = append(highValue, n)
		}
	}
	if len(counts) == 0 {
		s.Skipped++
		return
	}
	// Deterministic type list for the summary.
	types := make([]string, 0, len(counts))
	for typ := range counts {
		types = append(types, typ)
	}
	sort.Strings(types)
	var parts []string
	for _, typ := range types {
		parts = append(parts, fmt.Sprintf("%d %s", counts[typ], strings.ReplaceAll(typ, "_", " ")))
	}
	s.Events++
	s.note("results", fmt.Sprintf("bloodhound %d high-value principals", len(highValue)))
	s.fact(fmt.Sprintf("bloodhound: %s; %d high-value principals", strings.Join(parts, ", "), len(highValue)),
		map[string]any{"counts": counts, "high_value": len(highValue)})
	// One fact per high-value principal (capped by full()).
	for _, n := range highValue {
		if s.full() {
			return
		}
		typ := bloodhoundType(n.Properties.Type)
		if typ == "" {
			typ = bloodhoundType(n.Kind)
		}
		if typ == "" {
			s.Skipped++
			continue
		}
		s.Events++
		s.note("results", fmt.Sprintf("bloodhound high-value %s", typ))
		s.fact(fmt.Sprintf("bloodhound: high-value %s", typ),
			map[string]any{"name": n.Properties.Name, "objectid": n.Properties.ObjectID, "enabled": n.Properties.Enabled})
	}
}
