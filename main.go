package main

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/smtp"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
)

type config struct {
	AccessKeyID     string        `json:"accessKeyId"`
	AccessKeySecret string        `json:"accessKeySecret"`
	RegionID        string        `json:"regionId"`
	DomainName      string        `json:"domainName"`
	RecordID        string        `json:"recordId"`
	RR              string        `json:"rr"`
	Type            string        `json:"type"` // A / AAAA
	Interval        time.Duration `json:"-"`
	IntervalRaw     string        `json:"interval"`
	StateFile       string        `json:"stateFile"`
	Email           emailConfig   `json:"email"`
}

type emailConfig struct {
	Enabled   bool     `json:"enabled"`
	Host      string   `json:"host"`
	Port      int      `json:"port"`
	Username  string   `json:"username"`
	Password  string   `json:"password"`
	From      string   `json:"from"`
	To        []string `json:"to"`
	Subject   string   `json:"subject"`
	UseTLS465 bool     `json:"useTLS465"`
}

type aliDNSError struct {
	Code      string `json:"Code"`
	Message   string `json:"Message"`
	RequestId string `json:"RequestId"`
	HostId    string `json:"HostId"`
}

func (e *aliDNSError) Error() string {
	return fmt.Sprintf("AliDNS错误: Code=%s Message=%s RequestId=%s", e.Code, e.Message, e.RequestId)
}

func main() {
	log.SetFlags(log.LstdFlags | log.Lmicroseconds)

	configPath := flag.String("config", "./config.json", "配置文件路径（JSON）")
	flag.Parse()

	cfg, err := loadConfig(*configPath)
	if err != nil {
		log.Fatalf("配置错误: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// 如果没配置 recordId，则按 domainName + rr + type 自动查询
	if cfg.RecordID == "" {
		recordID, err := findRecordID(ctx, cfg.AccessKeyID, cfg.AccessKeySecret, cfg.DomainName, cfg.RR, cfg.Type)
		if err != nil {
			log.Fatalf("自动获取 recordId 失败: %v", err)
		}
		cfg.RecordID = recordID
		log.Printf("已自动获取 recordId: %s", cfg.RecordID)
	}

	lastIP, _ := readState(cfg.StateFile)
	if lastIP != "" {
		log.Printf("读取到上次公网IP: %s", lastIP)
	} else {
		// 尝试用 recordId 从 DNS 侧读取当前值，避免首次运行时因 state 为空而误触发更新
		if v, err := getRecordValue(ctx, cfg.AccessKeyID, cfg.AccessKeySecret, cfg.RecordID); err == nil && v != "" {
			lastIP = v
			_ = writeState(cfg.StateFile, lastIP)
			log.Printf("state 为空，已从 DNS 读取当前记录值作为初始IP: %s", lastIP)
		}
	}

	checkOnce := func() {
		ip, err := getPublicIP(ctx, cfg.Type)
		if err != nil {
			log.Printf("获取公网IP失败: %v", err)
			return
		}

		log.Printf("本次检测到公网IP(%s): %s", cfg.Type, ip)

		if ip == lastIP {
			log.Printf("公网IP未变化: %s", ip)
			return
		}

		log.Printf("公网IP变化: %s -> %s，开始更新DNS记录", lastIP, ip)
		if err := updateAliyunDNS(ctx, cfg.AccessKeyID, cfg.AccessKeySecret, cfg.RecordID, cfg.RR, cfg.Type, ip); err != nil {
			var apiErr *aliDNSError
			if errors.As(err, &apiErr) && apiErr.Code == "DomainRecordDuplicate" {
				// 记录已存在：很可能你有多条相同 RR/Type 的记录，更新会导致重复。
				// 若当前 recordId 的值已经等于目标 ip，则视为成功并写入 state。
				if v, gerr := getRecordValue(ctx, cfg.AccessKeyID, cfg.AccessKeySecret, cfg.RecordID); gerr == nil && v == ip {
					lastIP = ip
					if werr := writeState(cfg.StateFile, lastIP); werr != nil {
						log.Printf("写入状态文件失败(不影响服务运行): %v", werr)
					}
					log.Printf("DNS 当前值已是目标IP(返回 Duplicate)，已同步状态: %s", lastIP)
					maybeSendIPChangedEmail(cfg, lastIP, ip)
					return
				}
			}
			log.Printf("更新DNS失败: %v", err)
			return
		}

		prev := lastIP
		lastIP = ip
		if err := writeState(cfg.StateFile, lastIP); err != nil {
			log.Printf("写入状态文件失败(不影响服务运行): %v", err)
		}
		log.Printf("更新完成，当前公网IP: %s", lastIP)
		maybeSendIPChangedEmail(cfg, prev, lastIP)
	}

	// 启动先跑一次
	checkOnce()

	ticker := time.NewTicker(cfg.Interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			log.Printf("收到退出信号，服务结束")
			return
		case <-ticker.C:
			checkOnce()
		}
	}
}

func loadConfig(path string) (config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return config{}, fmt.Errorf("读取配置文件失败 %q: %w", path, err)
	}

	var cfg config
	if err := json.Unmarshal(b, &cfg); err != nil {
		return config{}, fmt.Errorf("解析配置文件失败(必须是JSON) %q: %w", path, err)
	}

	cfg.AccessKeyID = strings.TrimSpace(cfg.AccessKeyID)
	cfg.AccessKeySecret = strings.TrimSpace(cfg.AccessKeySecret)
	cfg.RegionID = strings.TrimSpace(cfg.RegionID)
	cfg.DomainName = strings.TrimSpace(cfg.DomainName)
	cfg.RecordID = strings.TrimSpace(cfg.RecordID)
	cfg.RR = strings.TrimSpace(cfg.RR)
	cfg.Type = strings.ToUpper(strings.TrimSpace(cfg.Type))
	cfg.StateFile = strings.TrimSpace(cfg.StateFile)
	cfg.IntervalRaw = strings.TrimSpace(cfg.IntervalRaw)
	cfg.Email.Host = strings.TrimSpace(cfg.Email.Host)
	cfg.Email.Username = strings.TrimSpace(cfg.Email.Username)
	cfg.Email.From = strings.TrimSpace(cfg.Email.From)
	cfg.Email.Subject = strings.TrimSpace(cfg.Email.Subject)
	for i := range cfg.Email.To {
		cfg.Email.To[i] = strings.TrimSpace(cfg.Email.To[i])
	}

	if cfg.RegionID == "" {
		cfg.RegionID = "cn-hangzhou"
	}
	if cfg.Type == "" {
		cfg.Type = "A"
	}
	if cfg.IntervalRaw == "" {
		cfg.Interval = 10 * time.Minute
	} else {
		d, err := time.ParseDuration(cfg.IntervalRaw)
		if err != nil {
			return config{}, fmt.Errorf("interval 解析失败: %w", err)
		}
		cfg.Interval = d
	}
	if cfg.StateFile == "" {
		cfg.StateFile = filepath.Join(".", "state", "last_ip.txt")
	}
	if cfg.Email.Port == 0 {
		cfg.Email.Port = 587
	}
	if cfg.Email.Subject == "" {
		cfg.Email.Subject = "公网IP变化通知"
	}

	var missing []string
	if cfg.AccessKeyID == "" {
		missing = append(missing, "accessKeyId")
	}
	if cfg.AccessKeySecret == "" {
		missing = append(missing, "accessKeySecret")
	}
	if cfg.DomainName == "" && cfg.RecordID == "" {
		missing = append(missing, "domainName(或直接提供 recordId)")
	}
	if cfg.RR == "" {
		missing = append(missing, "rr")
	}
	if cfg.Type != "A" && cfg.Type != "AAAA" {
		return config{}, fmt.Errorf("type 只支持 A 或 AAAA，当前为 %q", cfg.Type)
	}
	if cfg.Email.Enabled {
		if cfg.Email.Host == "" || cfg.Email.From == "" || len(cfg.Email.To) == 0 {
			return config{}, fmt.Errorf("email.enabled=true 时，email.host/email.from/email.to 为必填")
		}
	}
	if len(missing) > 0 {
		return config{}, fmt.Errorf("配置缺少字段: %s", strings.Join(missing, ", "))
	}

	return cfg, nil
}

func maybeSendIPChangedEmail(cfg config, oldIP, newIP string) {
	if !cfg.Email.Enabled {
		return
	}
	if strings.TrimSpace(oldIP) == strings.TrimSpace(newIP) || strings.TrimSpace(newIP) == "" {
		return
	}

	body := fmt.Sprintf(
		"域名: %s\nRR: %s\n类型: %s\n旧IP: %s\n新IP: %s\n时间(UTC): %s\n",
		cfg.DomainName, cfg.RR, cfg.Type, oldIP, newIP, time.Now().UTC().Format(time.RFC3339),
	)
	subject := cfg.Email.Subject
	if subject == "" {
		subject = "公网IP变化通知"
	}

	if err := sendEmailSMTP(cfg.Email, subject, body); err != nil {
		log.Printf("发送邮件失败(不影响服务运行): %v", err)
	} else {
		log.Printf("已发送IP变更邮件通知: %s -> %s", oldIP, newIP)
	}
}

func sendEmailSMTP(ec emailConfig, subject, body string) error {
	if ec.Host == "" || ec.Port <= 0 {
		return errors.New("SMTP host/port 为空")
	}

	header := make(map[string]string)
	header["From"] = ec.From
	header["To"] = strings.Join(ec.To, ", ")
	header["Subject"] = subject
	header["MIME-Version"] = "1.0"
	header["Content-Type"] = "text/plain; charset=UTF-8"

	var msg strings.Builder
	for _, k := range []string{"From", "To", "Subject", "MIME-Version", "Content-Type"} {
		msg.WriteString(k)
		msg.WriteString(": ")
		msg.WriteString(header[k])
		msg.WriteString("\r\n")
	}
	msg.WriteString("\r\n")
	msg.WriteString(body)

	addr := fmt.Sprintf("%s:%d", ec.Host, ec.Port)

	var auth smtp.Auth
	if ec.Username != "" {
		auth = smtp.PlainAuth("", ec.Username, ec.Password, ec.Host)
	}

	// 465: implicit TLS
	if ec.UseTLS465 || ec.Port == 465 {
		tlsCfg := &tls.Config{ServerName: ec.Host, MinVersion: tls.VersionTLS12}
		conn, err := tls.Dial("tcp", addr, tlsCfg)
		if err != nil {
			return err
		}
		defer conn.Close()

		c, err := smtp.NewClient(conn, ec.Host)
		if err != nil {
			return err
		}
		defer c.Quit()

		if auth != nil {
			if ok, _ := c.Extension("AUTH"); ok {
				if err := c.Auth(auth); err != nil {
					return err
				}
			}
		}
		if err := c.Mail(ec.From); err != nil {
			return err
		}
		for _, to := range ec.To {
			if err := c.Rcpt(to); err != nil {
				return err
			}
		}
		w, err := c.Data()
		if err != nil {
			return err
		}
		if _, err := w.Write([]byte(msg.String())); err != nil {
			_ = w.Close()
			return err
		}
		return w.Close()
	}

	// 587/25: try STARTTLS if offered
	conn, err := net.DialTimeout("tcp", addr, 10*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()

	c, err := smtp.NewClient(conn, ec.Host)
	if err != nil {
		return err
	}
	defer c.Quit()

	if ok, _ := c.Extension("STARTTLS"); ok {
		tlsCfg := &tls.Config{ServerName: ec.Host, MinVersion: tls.VersionTLS12}
		if err := c.StartTLS(tlsCfg); err != nil {
			return err
		}
	}
	if auth != nil {
		if ok, _ := c.Extension("AUTH"); ok {
			if err := c.Auth(auth); err != nil {
				return err
			}
		}
	}
	if err := c.Mail(ec.From); err != nil {
		return err
	}
	for _, to := range ec.To {
		if err := c.Rcpt(to); err != nil {
			return err
		}
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write([]byte(msg.String())); err != nil {
		_ = w.Close()
		return err
	}
	return w.Close()
}

func getPublicIP(ctx context.Context, recordType string) (string, error) {
	var urls []string
	switch recordType {
	case "A":
		// 明确只取 IPv4，避免在双栈环境拿到 IPv6
		urls = []string{
			"https://api4.ipify.org",
			"https://ipv4.icanhazip.com",
			"https://v4.ident.me",
		}
	case "AAAA":
		urls = []string{
			"https://api6.ipify.org",
			"https://ipv6.icanhazip.com",
			"https://v6.ident.me",
		}
	default:
		return "", fmt.Errorf("不支持的记录类型: %s", recordType)
	}

	httpClient := &http.Client{
		Timeout: 6 * time.Second,
	}

	var lastErr error
	for _, u := range urls {
		ip, err := fetchIP(ctx, httpClient, u)
		if err != nil {
			lastErr = err
			continue
		}

		parsed := net.ParseIP(ip)
		if parsed == nil {
			lastErr = fmt.Errorf("从 %s 获取到非法IP: %q", u, ip)
			continue
		}

		if recordType == "A" && parsed.To4() == nil {
			lastErr = fmt.Errorf("记录类型A需要IPv4，但从 %s 获取到: %q", u, ip)
			continue
		}
		if recordType == "AAAA" {
			// IPv4 的 To16() 也可能非 nil，所以需要先排除 To4() != nil
			if parsed.To4() != nil {
				lastErr = fmt.Errorf("记录类型AAAA需要IPv6，但从 %s 获取到IPv4: %q", u, ip)
				continue
			}
			if parsed.To16() == nil {
				lastErr = fmt.Errorf("记录类型AAAA需要IPv6，但从 %s 获取到: %q", u, ip)
				continue
			}
		}

		// 统一规范输出（去掉 IPv6 可能的压缩差异）
		return parsed.String(), nil
	}

	if lastErr == nil {
		lastErr = errors.New("所有公网IP服务都不可用")
	}
	return "", lastErr
}

func fetchIP(ctx context.Context, httpClient *http.Client, url string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "dns-updater/1.0")

	resp, err := httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("请求 %s 返回状态码 %d", url, resp.StatusCode)
	}

	b, err := io.ReadAll(io.LimitReader(resp.Body, 128))
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

func updateAliyunDNS(ctx context.Context, accessKeyID, accessKeySecret, recordID, rr, recordType, value string) error {
	params := map[string]string{
		"Action":           "UpdateDomainRecord",
		"Version":          "2015-01-09",
		"Format":           "JSON",
		"AccessKeyId":      accessKeyID,
		"SignatureMethod":  "HMAC-SHA1",
		"SignatureVersion": "1.0",
		"SignatureNonce":   signatureNonce(),
		"Timestamp":        time.Now().UTC().Format("2006-01-02T15:04:05Z"),

		"RecordId": recordID,
		"RR":       rr,
		"Type":     recordType,
		"Value":    value,
	}

	canonical := canonicalizedQueryString(params)
	stringToSign := "GET&%2F&" + percentEncode(canonical)
	signature := signHmacSha1Base64(accessKeySecret+"&", stringToSign)

	u := "https://alidns.aliyuncs.com/?" + canonical + "&Signature=" + percentEncode(signature)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "dns-updater/1.0")

	httpClient := &http.Client{Timeout: 10 * time.Second}
	resp, err := httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}

	// 成功也可能不是 200（但通常是 200），这里优先按响应体解析错误信息
	var apiErr aliDNSError
	_ = json.Unmarshal(body, &apiErr)
	if apiErr.Code != "" {
		return &apiErr
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("AliDNS请求失败: http=%d body=%s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}

func getRecordValue(ctx context.Context, accessKeyID, accessKeySecret, recordID string) (string, error) {
	params := map[string]string{
		"Action":           "DescribeDomainRecordInfo",
		"Version":          "2015-01-09",
		"Format":           "JSON",
		"AccessKeyId":      accessKeyID,
		"SignatureMethod":  "HMAC-SHA1",
		"SignatureVersion": "1.0",
		"SignatureNonce":   signatureNonce(),
		"Timestamp":        time.Now().UTC().Format("2006-01-02T15:04:05Z"),

		"RecordId": recordID,
	}

	body, err := callAliDNS(ctx, accessKeySecret, params)
	if err != nil {
		return "", err
	}

	var resp struct {
		Value string `json:"Value"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return "", fmt.Errorf("解析 DescribeDomainRecordInfo 响应失败: %w", err)
	}
	return strings.TrimSpace(resp.Value), nil
}

func findRecordID(ctx context.Context, accessKeyID, accessKeySecret, domainName, rr, recordType string) (string, error) {
	if strings.TrimSpace(domainName) == "" {
		return "", errors.New("domainName 为空")
	}

	// 只取前 50 条通常够用；不够可以再做分页，但家庭/小站点一般不会超。
	params := map[string]string{
		"Action":           "DescribeDomainRecords",
		"Version":          "2015-01-09",
		"Format":           "JSON",
		"AccessKeyId":      accessKeyID,
		"SignatureMethod":  "HMAC-SHA1",
		"SignatureVersion": "1.0",
		"SignatureNonce":   signatureNonce(),
		"Timestamp":        time.Now().UTC().Format("2006-01-02T15:04:05Z"),

		"DomainName":   domainName,
		"RRKeyWord":    rr,
		"TypeKeyWord":  recordType,
		"PageSize":     "50",
		"PageNumber":   "1",
		"SearchMode":   "EXACT",
		"Direction":    "DESC",
		"OrderBy":      "Line",
		"UserClientIp": "",
	}

	body, err := callAliDNS(ctx, accessKeySecret, params)
	if err != nil {
		return "", err
	}

	// 只解析我们需要的字段
	var resp struct {
		TotalCount int `json:"TotalCount"`
		Records    struct {
			Record []struct {
				RecordId string `json:"RecordId"`
				RR       string `json:"RR"`
				Type     string `json:"Type"`
				Value    string `json:"Value"`
			} `json:"Record"`
		} `json:"DomainRecords"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return "", fmt.Errorf("解析 DescribeDomainRecords 响应失败: %w; body=%s", err, strings.TrimSpace(string(body)))
	}

	var hits []string
	for _, r := range resp.Records.Record {
		if strings.EqualFold(r.RR, rr) && strings.EqualFold(r.Type, recordType) {
			if strings.TrimSpace(r.RecordId) != "" {
				hits = append(hits, r.RecordId)
			}
		}
	}

	if len(hits) == 0 {
		return "", fmt.Errorf("未找到匹配记录: domainName=%s rr=%s type=%s（请确认已在控制台创建）", domainName, rr, recordType)
	}
	if len(hits) > 1 {
		return "", fmt.Errorf("匹配到多条记录，无法自动选择: domainName=%s rr=%s type=%s recordIds=%v（请在配置里直接填写 recordId）", domainName, rr, recordType, hits)
	}
	return hits[0], nil
}

func callAliDNS(ctx context.Context, accessKeySecret string, params map[string]string) ([]byte, error) {
	canonical := canonicalizedQueryString(params)
	stringToSign := "GET&%2F&" + percentEncode(canonical)
	signature := signHmacSha1Base64(accessKeySecret+"&", stringToSign)

	u := "https://alidns.aliyuncs.com/?" + canonical + "&Signature=" + percentEncode(signature)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "dns-updater/1.0")

	httpClient := &http.Client{Timeout: 10 * time.Second}
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return nil, err
	}

	var apiErr aliDNSError
	_ = json.Unmarshal(body, &apiErr)
	if apiErr.Code != "" {
		return nil, &apiErr
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("AliDNS请求失败: http=%d body=%s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return body, nil
}

func signatureNonce() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		// 理论上不会失败；退化到时间戳也能保证大概率唯一
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

func canonicalizedQueryString(params map[string]string) string {
	keys := make([]string, 0, len(params))
	for k := range params {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var b strings.Builder
	for i, k := range keys {
		if i > 0 {
			b.WriteByte('&')
		}
		b.WriteString(percentEncode(k))
		b.WriteByte('=')
		b.WriteString(percentEncode(params[k]))
	}
	return b.String()
}

func percentEncode(s string) string {
	// Aliyun 使用 RFC3986 百分号编码：空格必须编码为 %20，且不使用 '+'。
	// url.QueryEscape 会把空格变 '+'，因此需要替换，并补充对 '~' 的处理。
	escaped := url.QueryEscape(s)
	escaped = strings.ReplaceAll(escaped, "+", "%20")
	escaped = strings.ReplaceAll(escaped, "*", "%2A")
	escaped = strings.ReplaceAll(escaped, "%7E", "~")
	return escaped
}

func signHmacSha1Base64(key, data string) string {
	h := hmac.New(sha1.New, []byte(key))
	_, _ = h.Write([]byte(data))
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

func readState(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

func writeState(path, ip string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(ip+"\n"), 0o644)
}
