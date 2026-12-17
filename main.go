package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

type server struct {
	Name string `json:"name"`
	URL  string `json:"url"`
}

type probeResult struct {
	server  server
	status  int
	latency time.Duration
	err     error
}

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(logger)

	token := strings.TrimSpace(os.Getenv("TELEGRAM_BOT_TOKEN"))
	if token == "" {
		slog.Error("TELEGRAM_BOT_TOKEN is required; set a newly rotated token")
		os.Exit(1)
	}

	serverConfigPath := strings.TrimSpace(os.Getenv("SERVER_CONFIG"))
	if serverConfigPath == "" {
		serverConfigPath = "config/servers.json"
	}
	configuredServers, err := loadServers(serverConfigPath)
	if err != nil {
		slog.Error("could not load server configuration", "path", serverConfigPath, "error", err)
		os.Exit(1)
	}
	admins, err := parseAdminIDs(os.Getenv("ADMIN_IDS"))
	if err != nil {
		slog.Error("invalid ADMIN_IDS configuration", "error", err)
		os.Exit(1)
	}
	statePath := strings.TrimSpace(os.Getenv("STATE_FILE"))
	if statePath == "" {
		statePath = "data/availability.json"
	}

	timeout := durationEnv("HTTP_TIMEOUT", 12*time.Second, logger)
	interval := durationEnv("CHECK_INTERVAL", 0, logger)
	skipVerify := boolEnv("TLS_SKIP_VERIFY", false, logger)
	if skipVerify {
		slog.Warn("TLS certificate verification is disabled for probes")
	}

	transport := &http.Transport{
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: skipVerify}, //nolint:gosec // Optional for panels with certificates that do not cover their IP address.
	}
	client := &http.Client{Transport: transport, Timeout: timeout}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	bot := telegramBot{token: token, client: &http.Client{Timeout: 40 * time.Second}, probeClient: client, servers: configuredServers, admins: admins}
	if interval > 0 {
		go runScheduler(ctx, interval, statePath, &bot)
		slog.Info("scheduled checks enabled", "interval", interval.String())
	}
	if err := bot.run(ctx); err != nil && !errors.Is(err, context.Canceled) {
		slog.Error("telegram bot stopped", "error", err)
		os.Exit(1)
	}
}

func loadServers(path string) ([]server, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	var configured []server
	decoder := json.NewDecoder(io.LimitReader(file, 1<<20))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&configured); err != nil {
		return nil, fmt.Errorf("decode JSON: %w", err)
	}
	if len(configured) == 0 {
		return nil, errors.New("at least one server must be configured")
	}
	seen := make(map[string]struct{}, len(configured))
	for i, target := range configured {
		if strings.TrimSpace(target.Name) == "" {
			return nil, fmt.Errorf("server at index %d has an empty name", i)
		}
		if _, ok := seen[target.Name]; ok {
			return nil, fmt.Errorf("duplicate server name %q", target.Name)
		}
		seen[target.Name] = struct{}{}
		parsed, err := url.ParseRequestURI(target.URL)
		if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil {
			return nil, fmt.Errorf("server %q must have a valid HTTPS URL", target.Name)
		}
	}
	return configured, nil
}

func parseAdminIDs(value string) (map[int64]struct{}, error) {
	admins := make(map[int64]struct{})
	for _, part := range strings.Split(value, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		id, err := strconv.ParseInt(part, 10, 64)
		if err != nil || id <= 0 {
			return nil, fmt.Errorf("%q is not a valid positive Telegram user ID", part)
		}
		admins[id] = struct{}{}
	}
	if len(admins) == 0 {
		return nil, errors.New("at least one Telegram user ID is required")
	}
	return admins, nil
}

func durationEnv(key string, fallback time.Duration, logger *slog.Logger) time.Duration {
	value := strings.TrimSpace(os.Getenv(key))
	if value == "" {
		return fallback
	}
	d, err := time.ParseDuration(value)
	if err != nil || d < 0 {
		logger.Warn("invalid duration; using default", "variable", key, "default", fallback.String())
		return fallback
	}
	return d
}

func boolEnv(key string, fallback bool, logger *slog.Logger) bool {
	value := strings.TrimSpace(os.Getenv(key))
	if value == "" {
		return fallback
	}
	b, err := strconv.ParseBool(value)
	if err != nil {
		logger.Warn("invalid boolean; using default", "variable", key)
		return fallback
	}
	return b
}

func probe(ctx context.Context, client *http.Client, target server) probeResult {
	started := time.Now()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.URL, nil)
	if err != nil {
		return probeResult{server: target, latency: time.Since(started), err: err}
	}
	req.Header.Set("User-Agent", "vpn-checker/1.0")
	resp, err := client.Do(req)
	latency := time.Since(started)
	if err != nil {
		return probeResult{server: target, latency: latency, err: err}
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 32*1024))
	_ = resp.Body.Close()
	result := probeResult{server: target, status: resp.StatusCode, latency: latency}
	if resp.StatusCode >= http.StatusInternalServerError {
		result.err = fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return result
}

func checkAll(ctx context.Context, client *http.Client, servers []server) []probeResult {
	results := make([]probeResult, 0, len(servers))
	for _, target := range servers {
		result := probe(ctx, client, target)
		if result.err != nil {
			slog.Warn("service probe failed", "service", target.Name, "latency_ms", result.latency.Milliseconds(), "error", shortError(result.err))
		} else {
			slog.Info("service probe succeeded", "service", target.Name, "status", result.status, "latency_ms", result.latency.Milliseconds())
		}
		results = append(results, result)
	}
	return results
}

type monitorStatus string

const (
	monitorUnknown monitorStatus = "unknown"
	monitorUp      monitorStatus = "up"
	monitorDown    monitorStatus = "down"
	monitorConfirm               = 3
)

type monitorState struct {
	Status            monitorStatus `json:"status"`
	ConfigFingerprint string        `json:"config_fingerprint"`
	UpdatedAt         time.Time     `json:"updated_at"`
	UpStreak          int           `json:"-"`
	DownStreak        int           `json:"-"`
}

func runScheduler(ctx context.Context, interval time.Duration, statePath string, bot *telegramBot) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	states, err := loadMonitorStates(statePath, bot.servers)
	if err != nil {
		slog.Warn("could not restore monitor states; starting with unknown states", "error", err)
		states = make(map[string]*monitorState)
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			for _, target := range bot.servers {
				if ctx.Err() != nil {
					return
				}
				result := probe(ctx, bot.probeClient, target)
				state := states[target.Name]
				fingerprint := serverFingerprint(target)
				if state == nil || state.ConfigFingerprint != fingerprint {
					state = &monitorState{Status: monitorUnknown, ConfigFingerprint: fingerprint}
					states[target.Name] = state
				}
				previous := state.Status
				healthy := result.err == nil && result.status == http.StatusOK
				if healthy {
					state.UpStreak++
					state.DownStreak = 0
				} else {
					state.DownStreak++
					state.UpStreak = 0
				}
				slog.Info("scheduled server probe", "service", target.Name, "status", result.status, "healthy", healthy, "error", probeErrorText(result.err), "latency_ms", result.latency.Milliseconds(), "up_streak", state.UpStreak, "down_streak", state.DownStreak)

				next := state.Status
				if state.UpStreak >= monitorConfirm {
					next = monitorUp
				} else if state.DownStreak >= monitorConfirm {
					next = monitorDown
				}
				if next == previous {
					continue
				}
				state.Status = next
				state.UpdatedAt = time.Now().UTC()
				if err := saveMonitorStates(statePath, states); err != nil {
					slog.Error("could not persist monitor state", "service", target.Name, "error", err)
				}
				if next == monitorDown {
					bot.notifyAdmins(ctx, fmt.Sprintf("🔴 VPN-сервер «%s» недоступен из сети мониторинга.\nПодтверждено %d проверками подряд. Последний результат: %s (%d ms).", target.Name, monitorConfirm, probeDescription(result), result.latency.Milliseconds()))
				} else if next == monitorUp && previous == monitorDown {
					bot.notifyAdmins(ctx, fmt.Sprintf("🟢 VPN-сервер «%s» снова доступен из сети мониторинга.\nПодтверждено %d успешными проверками подряд: HTTP 200 (%d ms).", target.Name, monitorConfirm, result.latency.Milliseconds()))
				}
			}
		}
	}
}

func probeDescription(result probeResult) string {
	if result.err != nil {
		return shortError(result.err)
	}
	return fmt.Sprintf("HTTP %d", result.status)
}

func probeErrorText(err error) string {
	if err == nil {
		return ""
	}
	return shortError(err)
}

func loadMonitorStates(path string, servers []server) (map[string]*monitorState, error) {
	states := make(map[string]*monitorState)
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return states, nil
	}
	if err != nil {
		return nil, err
	}
	var saved map[string]monitorState
	if err := json.Unmarshal(data, &saved); err != nil {
		return nil, err
	}
	for _, target := range servers {
		state, ok := saved[target.Name]
		if !ok || state.ConfigFingerprint != serverFingerprint(target) || (state.Status != monitorUp && state.Status != monitorDown) {
			continue
		}
		copy := state
		states[target.Name] = &copy
	}
	return states, nil
}

func serverFingerprint(target server) string {
	sum := sha256.Sum256([]byte(target.Name + "\x00" + target.URL))
	return hex.EncodeToString(sum[:])
}

func saveMonitorStates(path string, states map[string]*monitorState) error {
	persisted := make(map[string]monitorState, len(states))
	for name, state := range states {
		persisted[name] = *state
	}
	data, err := json.MarshalIndent(persisted, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	tempPath := path + ".tmp"
	if err := os.WriteFile(tempPath, data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tempPath, path); err != nil {
		_ = os.Remove(tempPath)
		return err
	}
	return nil
}

type telegramBot struct {
	token       string
	client      *http.Client
	probeClient *http.Client
	servers     []server
	admins      map[int64]struct{}
}

type telegramUpdate struct {
	UpdateID int64 `json:"update_id"`
	Message  *struct {
		Text string `json:"text"`
		From struct {
			ID int64 `json:"id"`
		} `json:"from"`
		Chat struct {
			ID int64 `json:"id"`
		} `json:"chat"`
	} `json:"message"`
}

type updatesResponse struct {
	OK     bool             `json:"ok"`
	Result []telegramUpdate `json:"result"`
}

func (b *telegramBot) run(ctx context.Context) error {
	var offset int64
	for {
		updates, err := b.getUpdates(ctx, offset)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			// Never log the Telegram API error: its URL contains the bot token.
			slog.Warn("telegram polling failed; retrying", "error_type", fmt.Sprintf("%T", err))
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(3 * time.Second):
				continue
			}
		}
		for _, update := range updates {
			if update.UpdateID >= offset {
				offset = update.UpdateID + 1
			}
			if update.Message == nil {
				continue
			}
			if _, allowed := b.admins[update.Message.From.ID]; !allowed {
				slog.Warn("unauthorized telegram command", "user_id", update.Message.From.ID)
				continue
			}
			b.handleMessage(ctx, update.Message.Chat.ID, update.Message.Text)
		}
	}
}

func (b *telegramBot) getUpdates(ctx context.Context, offset int64) ([]telegramUpdate, error) {
	endpoint := fmt.Sprintf("https://api.telegram.org/bot%s/getUpdates?timeout=30&offset=%d", url.PathEscape(b.token), offset)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	resp, err := b.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("telegram API returned HTTP %d", resp.StatusCode)
	}
	var payload updatesResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&payload); err != nil {
		return nil, err
	}
	if !payload.OK {
		return nil, errors.New("telegram API reported failure")
	}
	return payload.Result, nil
}

func (b *telegramBot) handleMessage(ctx context.Context, chatID int64, text string) {
	command := strings.Fields(text)
	if len(command) == 0 {
		return
	}
	name := strings.SplitN(command[0], "@", 2)[0]
	switch name {
	case "/start", "/help":
		b.sendMessage(ctx, chatID, "👋 Привет! Я проверяю доступность VPN-панелей.\n\n/status или /check — запустить проверку сейчас.\n/help — показать эту справку.\n\nФоновый мониторинг запускается с интервалом CHECK_INTERVAL. Я напишу только при подтверждённом изменении состояния: после 3 проверок подряд без HTTP 200 или после 3 успешных ответов HTTP 200.\n\nЧтобы получать уведомления в личный чат, сначала отправьте мне /start. Если вы не администратор, попросите добавить ваш Telegram ID в ADMIN_IDS.")
	case "/status", "/check":
		b.sendMessage(ctx, chatID, "Проверяю панели…")
		results := checkAll(ctx, b.probeClient, b.servers)
		b.sendMessage(ctx, chatID, formatReport(results))
	default:
		b.sendMessage(ctx, chatID, "Неизвестная команда. Используйте /status для проверки.")
	}
}

func formatReport(results []probeResult) string {
	var report strings.Builder
	for _, result := range results {
		if result.err != nil {
			fmt.Fprintf(&report, "❌ %s — недоступен (%s, %d ms)\n", result.server.Name, shortError(result.err), result.latency.Milliseconds())
		} else {
			fmt.Fprintf(&report, "✅ %s — HTTP %d (%d ms)\n", result.server.Name, result.status, result.latency.Milliseconds())
		}
	}
	return strings.TrimSpace(report.String())
}

func (b *telegramBot) notifyAdmins(ctx context.Context, message string) {
	ids := make([]int64, 0, len(b.admins))
	for id := range b.admins {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	for _, id := range ids {
		b.sendMessage(ctx, id, message)
	}
}

func shortError(err error) string {
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "тайм-аут"
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		if strings.Contains(strings.ToLower(urlErr.Err.Error()), "certificate") || strings.Contains(strings.ToLower(urlErr.Err.Error()), "x509") {
			return "ошибка TLS-сертификата"
		}
		return "ошибка соединения"
	}
	return err.Error()
}

func (b *telegramBot) sendMessage(ctx context.Context, chatID int64, message string) {
	endpoint := fmt.Sprintf("https://api.telegram.org/bot%s/sendMessage", url.PathEscape(b.token))
	body, err := json.Marshal(map[string]any{"chat_id": chatID, "text": message})
	if err != nil {
		slog.Error("could not encode telegram message")
		return
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(string(body)))
	if err != nil {
		slog.Error("could not create telegram request")
		return
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := b.client.Do(req)
	if err != nil {
		// The request error contains the token-bearing API URL.
		slog.Warn("telegram message send failed", "error_type", fmt.Sprintf("%T", err))
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		slog.Warn("telegram message send failed", "http_status", resp.StatusCode)
	}
}
