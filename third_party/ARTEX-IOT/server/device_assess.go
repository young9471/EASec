package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	pgdb "github.com/Autumn-27/artex/db"
)

func easecBaseURL() string {
	base := strings.TrimRight(strings.TrimSpace(os.Getenv("EASEC_BASE_URL")), "/")
	if base == "" {
		base = "http://127.0.0.1:8099"
	}
	return base
}

func easecGetJSON(ctx context.Context, path string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, easecBaseURL()+path, nil)
	if err != nil {
		return err
	}
	if token := strings.TrimSpace(os.Getenv("EASEC_API_TOKEN")); token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("EASec %s: %s", resp.Status, strings.TrimSpace(string(body)))
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

func easecGetBytes(ctx context.Context, path string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, easecBaseURL()+path, nil)
	if err != nil {
		return nil, err
	}
	if token := strings.TrimSpace(os.Getenv("EASEC_API_TOKEN")); token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return nil, fmt.Errorf("EASec %s: %s", resp.Status, strings.TrimSpace(string(raw)))
	}
	return io.ReadAll(io.LimitReader(resp.Body, 8*1024*1024))
}

func easecPostJSON(ctx context.Context, path string, payload any, out any) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, easecBaseURL()+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if token := strings.TrimSpace(os.Getenv("EASEC_API_TOKEN")); token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("EASec %s: %s", resp.Status, strings.TrimSpace(string(raw)))
	}
	if out == nil {
		return nil
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

// deviceAssessmentProxy forwards /api/device-assessment/* to the EASec
// assessment service. EASec remains a separate process (APK analysis, protocol
// adapters, PoC oracle, reports); ARTEX keeps JWT auth and injects the EASec
// service token server-side so the browser never sees it.
//
// Environment:
//
//	EASEC_BASE_URL   default http://127.0.0.1:8099
//	EASEC_API_TOKEN  optional bearer token for EASec
//
// Path mapping:
//
//	/api/device-assessment/health     -> /api/health
//	/api/device-assessment/campaigns  -> /api/campaigns
//	/api/device-assessment/app/upload -> /api/app/upload
func (s *Server) deviceAssessmentProxy(w http.ResponseWriter, r *http.Request) {
	base := easecBaseURL()
	target, err := url.Parse(base)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{
			"error": "invalid EASEC_BASE_URL: " + err.Error(),
		})
		return
	}

	suffix := strings.TrimPrefix(r.URL.Path, "/api/device-assessment")
	if suffix == "" {
		suffix = "/overview"
	}
	if !strings.HasPrefix(suffix, "/") {
		suffix = "/" + suffix
	}
	targetPath := "/api" + suffix

	proxy := httputil.NewSingleHostReverseProxy(target)
	originalDirector := proxy.Director
	proxy.Director = func(req *http.Request) {
		originalDirector(req)
		req.URL.Path = targetPath
		req.URL.RawPath = ""
		req.Host = target.Host
		if token := strings.TrimSpace(os.Getenv("EASEC_API_TOKEN")); token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		} else {
			req.Header.Del("Authorization")
		}
	}
	proxy.ErrorHandler = func(rw http.ResponseWriter, req *http.Request, proxyErr error) {
		writeJSON(rw, http.StatusBadGateway, map[string]any{
			"error": "EASec unavailable: " + proxyErr.Error(),
			"hint":  "start EASec with: python -m easec serve --host 127.0.0.1 --port 8099",
		})
	}
	proxy.FlushInterval = -1
	proxy.ServeHTTP(w, r)
}

// deviceAssessmentHealth is a local health probe that does not require EASec to
// be up; useful for the UI to distinguish "proxy configured" from "service down".
func (s *Server) deviceAssessmentHealth(w http.ResponseWriter, r *http.Request) {
	base := easecBaseURL()
	resp, err := http.Get(base + "/api/health")
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"configured": true,
			"reachable":  false,
			"base_url":   base,
			"error":      err.Error(),
		})
		return
	}
	defer resp.Body.Close()
	var payload map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&payload)
	writeJSON(w, http.StatusOK, map[string]any{
		"configured": true,
		"reachable":  resp.StatusCode == http.StatusOK,
		"base_url":   base,
		"upstream":   payload,
	})
}

type easecCapture struct {
	PacketCount   int      `json:"packet_count"`
	TCPPackets    int      `json:"tcp_packets"`
	UDPPackets    int      `json:"udp_packets"`
	HTTPRequests  int      `json:"http_requests"`
	HTTPResponses int      `json:"http_responses"`
	Bytes         int      `json:"bytes"`
	PCAP          string   `json:"pcap"`
	JSONL         string   `json:"jsonl"`
	Endpoints     []string `json:"endpoints"`
}

type easecVerification struct {
	Verdict    string         `json:"verdict"`
	Oracle     map[string]any `json:"oracle"`
	ExitCode   int            `json:"exit_code"`
	Stdout     string         `json:"stdout"`
	Stderr     string         `json:"stderr"`
	DurationMS int            `json:"duration_ms"`
	Capture    *easecCapture  `json:"capture"`
	VerifiedAt string         `json:"verified_at"`
}

type easecFinding struct {
	ID           string             `json:"id"`
	CheckID      string             `json:"check_id"`
	Title        string             `json:"title"`
	Severity     string             `json:"severity"`
	Status       string             `json:"status"`
	Component    string             `json:"component"`
	Target       string             `json:"target"`
	Summary      string             `json:"summary"`
	CVSS         string             `json:"cvss"`
	CVSSScore    float64            `json:"cvss_score"`
	Confidence   string             `json:"confidence"`
	Safety       string             `json:"safety"`
	PocTemplate  string             `json:"poc_template"`
	PocFiles     []string           `json:"poc_files"`
	Details      map[string]any     `json:"details"`
	Verification *easecVerification `json:"verification"`
	EvidenceIDs  []string           `json:"evidence_ids"`
	Remediation  string             `json:"remediation"`
	References   []string           `json:"references"`
	Techniques   []string           `json:"techniques"`
}

func easecSeverity(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "critical":
		return pgdb.SeverityCritical
	case "high":
		return pgdb.SeverityHigh
	case "low", "info":
		return pgdb.SeverityLow
	default:
		return pgdb.SeverityMedium
	}
}

func easecStatus(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "verified":
		return pgdb.FindingConfirmed
	default:
		return pgdb.FindingPending
	}
}

func stableHash(parts ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(parts, "|")))
	return fmt.Sprintf("%x", sum[:8])
}

func stableCampaignFindingKey(taskID int64, campaignID, checkID, profileID, target, firmware string) (string, string, []string) {
	device := strings.TrimSpace(profileID) + "@" + strings.TrimSpace(target)
	if device == "@" {
		device = campaignID
	}
	if strings.TrimSpace(firmware) == "" {
		firmware = "unknown"
	}
	base := fmt.Sprintf("easec:v2:%d:%s:%s", taskID, stableHash(device, firmware), checkID)
	legacy := "easec:" + campaignID + ":" + checkID
	return base + "|c=" + campaignID, base + "|", []string{legacy}
}

func truncateText(value string, max int) string {
	if len(value) <= max {
		return value
	}
	return value[:max] + "\n…（已截断）"
}

func easecFindingEvidence(campaignID string, f easecFinding) string {
	var b strings.Builder
	b.WriteString("### EASec 设备评估\n\n")
	if f.CheckID != "" {
		fmt.Fprintf(&b, "- 检测项: `%s`\n", f.CheckID)
	}
	fmt.Fprintf(&b, "- Campaign: `%s`\n", campaignID)
	if f.Target != "" {
		fmt.Fprintf(&b, "- 目标: `%s`\n", f.Target)
	}
	if f.Component != "" {
		fmt.Fprintf(&b, "- 组件: `%s`\n", f.Component)
	}
	if f.Status != "" {
		fmt.Fprintf(&b, "- EASec 状态: `%s`\n", f.Status)
	}
	if f.Confidence != "" {
		fmt.Fprintf(&b, "- 置信度: `%s`\n", f.Confidence)
	}
	if f.Safety != "" {
		fmt.Fprintf(&b, "- 安全等级: `%s`\n", f.Safety)
	}
	if f.CVSS != "" || f.CVSSScore > 0 {
		fmt.Fprintf(&b, "- CVSS: `%s` (%.1f)\n", f.CVSS, f.CVSSScore)
	}
	if f.PocTemplate != "" {
		fmt.Fprintf(&b, "- PoC 模板: `%s`\n", f.PocTemplate)
	}
	if f.Verification != nil && f.Verification.Verdict != "" {
		fmt.Fprintf(&b, "- PoC 验证: `%s`", f.Verification.Verdict)
		if f.Verification.ExitCode != 0 || f.Verification.DurationMS != 0 {
			fmt.Fprintf(&b, "（exit %d / %d ms）", f.Verification.ExitCode, f.Verification.DurationMS)
		}
		b.WriteString("\n")
		if len(f.Verification.Oracle) > 0 {
			if raw, err := json.Marshal(f.Verification.Oracle); err == nil {
				fmt.Fprintf(&b, "- Oracle: `%s`\n", truncateText(string(raw), 1200))
			}
		}
	}
	if f.Verification != nil && f.Verification.Capture != nil && f.Verification.Capture.PacketCount > 0 {
		fmt.Fprintf(&b, "- 流量证据: `%s`（%d packets, tcp=%d, udp=%d, http_req=%d）\n",
			f.Verification.Capture.PCAP, f.Verification.Capture.PacketCount,
			f.Verification.Capture.TCPPackets, f.Verification.Capture.UDPPackets, f.Verification.Capture.HTTPRequests,
		)
		fmt.Fprintf(&b, "- 任务流量文件: `%s` / `%s`\n",
			safePocName(campaignID+"_"+f.ID)+".pcap", safePocName(campaignID+"_"+f.ID)+".jsonl")
	}
	if len(f.EvidenceIDs) > 0 {
		fmt.Fprintf(&b, "- 证据 ID: `%s`\n", strings.Join(f.EvidenceIDs, "`, `"))
	}
	if len(f.Techniques) > 0 {
		fmt.Fprintf(&b, "- 技术: `%s`\n", strings.Join(f.Techniques, "`, `"))
	}
	b.WriteString("\n")
	if f.Summary != "" {
		b.WriteString(f.Summary)
		b.WriteString("\n")
	}
	if f.Verification != nil && strings.TrimSpace(f.Verification.Stdout) != "" {
		fmt.Fprintf(&b, "\n**PoC 输出**:\n```\n%s\n```\n", truncateText(f.Verification.Stdout, 4000))
	}
	if len(f.Details) > 0 {
		if raw, err := json.MarshalIndent(f.Details, "", "  "); err == nil {
			fmt.Fprintf(&b, "\n**请求/证据详情**:\n```json\n%s\n```\n", truncateText(string(raw), 12000))
		}
	}
	if f.Remediation != "" {
		fmt.Fprintf(&b, "\n**修复建议**: %s\n", f.Remediation)
	}
	if len(f.References) > 0 {
		fmt.Fprintf(&b, "\n**参考**: %s\n", strings.Join(f.References, " · "))
	}
	return b.String()
}

// deviceAssessmentImportFindings imports EASec findings into ARTEX's native
// findings table. Re-imports upsert by the stable worker marker
// easec:<campaign>:<finding>, preserving human triage status unless the caller
// explicitly asks to overwrite it.
//
// POST /api/device-assessment/campaigns/{id}/import-findings
// body: {"task_id": 123, "update_status": false}
func (s *Server) deviceAssessmentImportFindings(w http.ResponseWriter, r *http.Request) {
	campaignID := strings.TrimSpace(r.PathValue("id"))
	if campaignID == "" {
		writeErr(w, http.StatusBadRequest, "campaign id required")
		return
	}
	var req struct {
		TaskID       int64 `json:"task_id"`
		UpdateStatus bool  `json:"update_status"`
	}
	if r.Body != nil {
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
			return
		}
	}
	if req.TaskID < 0 {
		writeErr(w, http.StatusBadRequest, "task_id invalid")
		return
	}
	pg := s.m.PG()
	if req.TaskID > 0 {
		var exists bool
		if err := pg.QueryRowContext(r.Context(),
			`SELECT EXISTS(SELECT 1 FROM tasks WHERE id=$1 AND deleted_at IS NULL)`, req.TaskID,
		).Scan(&exists); err != nil {
			writeErr(w, http.StatusInternalServerError, "查询任务失败: "+err.Error())
			return
		}
		if !exists {
			writeErr(w, http.StatusBadRequest, "任务不存在或已删除")
			return
		}
	}

	result, err := s.importEasecFindings(r.Context(), campaignID, req.TaskID, req.UpdateStatus, "")
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, result)
}

type easecExternalObservation struct {
	CheckID     string         `json:"check_id"`
	Title       string         `json:"title"`
	Severity    string         `json:"severity"`
	Confidence  string         `json:"confidence"`
	Summary     string         `json:"summary"`
	Component   string         `json:"component"`
	Target      string         `json:"target"`
	Details     map[string]any `json:"details"`
	Remediation string         `json:"remediation"`
	References  []string       `json:"references"`
	Tags        []string       `json:"tags"`
}

// importFirmwareFindings persists the firmware scanner observations as native
// findings. Worker markers use the pipeline id so re-running the same pipeline
// updates instead of duplicating.
func (s *Server) importExternalFindings(ctx context.Context, pipelineID, prefix, heading, sourceLabel, stableBase string, taskID int64, observations []easecExternalObservation) (map[string]any, error) {
	pg := s.m.PG()
	created, updated, skipped := 0, 0, 0
	items := make([]map[string]any, 0, len(observations))
	var failures []string
	for _, o := range observations {
		if strings.TrimSpace(o.CheckID) == "" {
			skipped++
			continue
		}
		title := strings.TrimSpace(o.Title)
		if title == "" {
			title = o.CheckID
		}
		summary := strings.TrimSpace(o.Summary)
		if summary == "" {
			summary = title
		}
		if sourceLabel != "" {
			summary = "[" + sourceLabel + "] " + summary
		}
		var b strings.Builder
		b.WriteString("### " + heading + "\n\n")
		fmt.Fprintf(&b, "- 检测项: `%s`\n", o.CheckID)
		if o.Component != "" {
			fmt.Fprintf(&b, "- 组件: `%s`\n", o.Component)
		}
		if o.Target != "" {
			fmt.Fprintf(&b, "- 来源路径: `%s`\n", o.Target)
		}
		if o.Confidence != "" {
			fmt.Fprintf(&b, "- 置信度: `%s`\n", o.Confidence)
		}
		if len(o.Tags) > 0 {
			fmt.Fprintf(&b, "- 标签: `%s`\n", strings.Join(o.Tags, "`, `"))
		}
		b.WriteString("\n")
		b.WriteString(summary)
		b.WriteString("\n")
		if o.Remediation != "" {
			fmt.Fprintf(&b, "\n**修复建议**: %s\n", o.Remediation)
		}
		if len(o.References) > 0 {
			fmt.Fprintf(&b, "\n**参考**: %s\n", strings.Join(o.References, " · "))
		}
		if len(o.Details) > 0 {
			raw, _ := json.MarshalIndent(o.Details, "", "  ")
			fmt.Fprintf(&b, "\n```json\n%s\n```\n", string(raw))
		}
		legacyWorker := prefix + ":" + pipelineID + ":" + o.CheckID
		worker := legacyWorker
		aliases := []string(nil)
		dedupePrefix := ""
		if taskID > 0 && stableBase != "" {
			worker = stableBase + ":" + o.CheckID
			aliases = []string{legacyWorker}
			dedupePrefix = worker
		}
		var nativeID, nodeID int64
		var isNew bool
		var err error
		if taskID > 0 {
			nativeID, nodeID, isNew, err = pg.UpsertImportedTaskFinding(
				ctx, taskID, worker, aliases, dedupePrefix, o.CheckID, title,
				easecSeverity(o.Severity), summary, b.String(), pgdb.FindingPending, false,
			)
		} else {
			nativeID, isNew, err = pg.UpsertImportedFinding(
				0, worker, o.CheckID, title, easecSeverity(o.Severity), summary,
				b.String(), pgdb.FindingPending, false,
			)
		}
		if err != nil {
			skipped++
			if len(failures) < 5 {
				failures = append(failures, o.CheckID+": "+err.Error())
			}
			continue
		}
		action := "updated"
		if isNew {
			action = "created"
			created++
		} else {
			updated++
		}
		items = append(items, map[string]any{
			"finding_id": o.CheckID, "native_id": nativeID, "node_id": nodeID, "action": action,
		})
	}
	return map[string]any{
		"total": len(observations), "created": created, "updated": updated,
		"skipped": skipped, "items": items, "errors": failures,
	}, nil
}

func safePocName(value string) string {
	var b strings.Builder
	for _, r := range value {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteRune('_')
		}
	}
	name := strings.Trim(b.String(), "._-")
	if name == "" {
		return "easec_poc"
	}
	return name
}

// attachEasecPoc copies one EASec PoC script into the ARTEX task's poc/ dir and
// binds it to the imported native finding, so the task PoC tab can display it.
func (s *Server) attachEasecPoc(ctx context.Context, campaignID string, f easecFinding, nativeID, taskID int64) error {
	if taskID <= 0 || len(f.PocFiles) == 0 || nativeID <= 0 {
		return nil
	}
	var poc struct {
		Script   string `json:"script"`
		Template string `json:"template"`
	}
	if err := easecGetJSON(ctx,
		"/api/campaigns/"+url.PathEscape(campaignID)+"/poc/"+url.PathEscape(f.ID), &poc); err != nil {
		return err
	}
	if strings.TrimSpace(poc.Script) == "" {
		return nil
	}
	name := safePocName(campaignID+"_"+f.ID) + ".py"
	dir := filepath.Join(s.m.dir, "tasks", strconv.FormatInt(taskID, 10), "poc")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, name), []byte(poc.Script), 0o644); err != nil {
		return err
	}
	names := []string{name}
	if f.Verification != nil && f.Verification.Capture != nil && f.Verification.Capture.PacketCount > 0 {
		base := strings.TrimSuffix(name, filepath.Ext(name))
		for remote, local := range map[string]string{
			"traffic.pcap":  base + ".pcap",
			"traffic.jsonl": base + ".jsonl",
		} {
			data, err := easecGetBytes(ctx,
				"/api/campaigns/"+url.PathEscape(campaignID)+"/poc/"+url.PathEscape(f.ID)+"/capture/"+remote)
			if err != nil {
				continue
			}
			if err := os.WriteFile(filepath.Join(dir, local), data, 0o644); err != nil {
				continue
			}
			names = append(names, local)
		}
	}
	return s.m.PG().SetFindingPocFiles(nativeID, names)
}

// importEasecFindings fetches one EASec campaign's findings and upserts them into
// the native EASec findings table, optionally attaching them to an ARTEX task.
func (s *Server) importEasecFindings(ctx context.Context, campaignID string, taskID int64, updateStatus bool, firmwareHint string) (map[string]any, error) {
	var findings []easecFinding
	if err := easecGetJSON(ctx,
		"/api/campaigns/"+url.PathEscape(campaignID)+"/findings", &findings); err != nil {
		return nil, fmt.Errorf("读取 EASec findings 失败: %w", err)
	}
	pg := s.m.PG()
	provenance := ""
	var campaignMeta struct {
		Campaign *struct {
			Mode           string `json:"mode"`
			Target         string `json:"target"`
			ProfileID      string `json:"profile_id"`
			Firmware       string `json:"firmware"`
			FirmwareSHA256 string `json:"firmware_sha256"`
		} `json:"campaign"`
	}
	if err := easecGetJSON(ctx, "/api/campaigns/"+url.PathEscape(campaignID), &campaignMeta); err == nil && campaignMeta.Campaign != nil {
		mode := campaignMeta.Campaign.Mode
		switch mode {
		case "mock":
			mode = "离线 Mock"
		case "live":
			mode = "在线实机"
		}
		if mode != "" || campaignMeta.Campaign.Target != "" {
			provenance = fmt.Sprintf("来源: %s / %s", mode, campaignMeta.Campaign.Target)
		}
	}
	type importedRow struct {
		FindingID string `json:"finding_id"`
		NativeID  int64  `json:"native_id"`
		NodeID    int64  `json:"node_id,omitempty"`
		Action    string `json:"action"`
	}
	rows := make([]importedRow, 0, len(findings))
	created, updated, skipped := 0, 0, 0
	var failures []string
	for _, f := range findings {
		if strings.TrimSpace(f.ID) == "" {
			skipped++
			continue
		}
		title := strings.TrimSpace(f.Title)
		if title == "" {
			title = f.ID
		}
		summary := strings.TrimSpace(f.Summary)
		if summary == "" {
			summary = title
		}
		if provenance != "" {
			summary = "[" + provenance + "] " + summary
		}
		vulnclass := strings.TrimSpace(f.CheckID)
		if vulnclass == "" {
			vulnclass = f.ID
		}
		worker := "easec:" + campaignID + ":" + f.ID
		aliases := []string(nil)
		dedupePrefix := ""
		profileID, firmware, campaignTarget := "", "", ""
		if campaignMeta.Campaign != nil {
			profileID = campaignMeta.Campaign.ProfileID
			firmware = campaignMeta.Campaign.Firmware
			campaignTarget = campaignMeta.Campaign.Target
		}
		if strings.TrimSpace(firmware) == "" && campaignMeta.Campaign != nil {
			firmware = campaignMeta.Campaign.FirmwareSHA256
		}
		if strings.TrimSpace(firmware) == "" && firmwareHint != "" {
			firmware = firmwareHint
		}
		var nativeID, nodeID int64
		var isNew bool
		var err error
		if taskID > 0 {
			worker, dedupePrefix, aliases = stableCampaignFindingKey(
				taskID, campaignID, f.ID, profileID, campaignTarget, firmware,
			)
			nativeID, nodeID, isNew, err = pg.UpsertImportedTaskFinding(
				ctx, taskID, worker, aliases, dedupePrefix, vulnclass, title,
				easecSeverity(f.Severity), summary, easecFindingEvidence(campaignID, f),
				easecStatus(f.Status), updateStatus,
			)
		} else {
			nativeID, isNew, err = pg.UpsertImportedFinding(
				taskID, worker, vulnclass, title, easecSeverity(f.Severity), summary,
				easecFindingEvidence(campaignID, f), easecStatus(f.Status), updateStatus,
			)
		}
		if err != nil {
			skipped++
			if len(failures) < 5 {
				failures = append(failures, f.ID+": "+err.Error())
			}
			continue
		}
		action := "updated"
		if isNew {
			action = "created"
			created++
		} else {
			updated++
		}
		if taskID > 0 {
			if err := s.attachEasecPoc(ctx, campaignID, f, nativeID, taskID); err != nil && len(failures) < 5 {
				failures = append(failures, f.ID+" poc: "+err.Error())
			}
		}
		rows = append(rows, importedRow{FindingID: f.ID, NativeID: nativeID, NodeID: nodeID, Action: action})
	}
	return map[string]any{
		"campaign_id": campaignID,
		"task_id":     taskID,
		"total":       len(findings),
		"created":     created,
		"updated":     updated,
		"skipped":     skipped,
		"items":       rows,
		"errors":      failures,
	}, nil
}

// deviceAssessmentTaskCampaigns returns the EASec campaigns associated with an
// ARTEX task by previously imported findings.
//
// GET /api/device-assessment/tasks/{id}/campaigns
func (s *Server) deviceAssessmentTaskCampaigns(w http.ResponseWriter, r *http.Request) {
	taskID, err := strconv.ParseInt(strings.TrimSpace(r.PathValue("id")), 10, 64)
	if err != nil || taskID <= 0 {
		writeErr(w, http.StatusBadRequest, "task id invalid")
		return
	}
	workers, err := s.m.PG().ImportedFindingWorkersForTask(r.Context(), taskID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "查询任务发现失败: "+err.Error())
		return
	}
	seen := map[string]bool{}
	campaignIDs := make([]string, 0, len(workers))
	for _, worker := range workers {
		var campaignID string
		if idx := strings.LastIndex(worker, "|c="); idx >= 0 {
			campaignID = strings.TrimSpace(worker[idx+3:])
		} else {
			rest := strings.TrimPrefix(worker, "easec:")
			parts := strings.SplitN(rest, ":", 2)
			if len(parts) == 2 {
				campaignID = parts[0]
			}
		}
		if campaignID == "" || seen[campaignID] {
			continue
		}
		seen[campaignID] = true
		campaignIDs = append(campaignIDs, campaignID)
		if len(campaignIDs) >= 50 {
			break
		}
	}

	campaigns := make([]any, 0, len(campaignIDs))
	for _, campaignID := range campaignIDs {
		var payload map[string]any
		if err := easecGetJSON(r.Context(),
			"/api/campaigns/"+url.PathEscape(campaignID), &payload); err != nil {
			campaigns = append(campaigns, map[string]any{"id": campaignID, "error": err.Error()})
			continue
		}
		if campaign, ok := payload["campaign"].(map[string]any); ok {
			campaigns = append(campaigns, campaign)
		} else {
			campaigns = append(campaigns, payload)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"task_id":   taskID,
		"campaigns": campaigns,
	})
}

// devicePipeline runs the full APP-reverse -> profile-calibration -> live
// assessment -> PoC verification -> native findings import chain in one
// background job. It is intentionally in-memory: the durable artifacts remain
// the EASec campaign directory and the native findings rows.
type devicePipelineRequest struct {
	AnalysisID      string   `json:"analysis_id"`
	Mode            string   `json:"mode"`
	Target          string   `json:"target"`
	BaseProfilePath string   `json:"base_profile_path"`
	FirmwarePath    string   `json:"firmware_path"`
	TaskID          int64    `json:"task_id"`
	Safety          string   `json:"safety"`
	VerifyPOCs      bool     `json:"verify_pocs"`
	AllowIntrusive  bool     `json:"allow_intrusive"`
	Packs           []string `json:"packs"`
}

type devicePipelineStep struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
	At     string `json:"at"`
}

type devicePipeline struct {
	ID              string               `json:"id"`
	Status          string               `json:"status"`
	Stage           string               `json:"stage"`
	AnalysisID      string               `json:"analysis_id"`
	BaseProfilePath string               `json:"base_profile_path,omitempty"`
	ProfilePath     string               `json:"profile_path,omitempty"`
	CampaignID      string               `json:"campaign_id,omitempty"`
	TaskID          int64                `json:"task_id,omitempty"`
	Mode            string               `json:"mode"`
	Target          string               `json:"target"`
	FirmwarePath    string               `json:"firmware_path,omitempty"`
	Safety          string               `json:"safety"`
	Warning         string               `json:"warning,omitempty"`
	Error           string               `json:"error,omitempty"`
	Result          map[string]any       `json:"result,omitempty"`
	Steps           []devicePipelineStep `json:"steps"`
	CreatedAt       string               `json:"created_at"`
	UpdatedAt       string               `json:"updated_at"`
}

var (
	devicePipelineMu sync.Mutex
	devicePipelines  = map[string]*devicePipeline{}
)

func pipelineNow() string { return time.Now().UTC().Format(time.RFC3339) }

func updateDevicePipeline(id string, fn func(*devicePipeline)) {
	devicePipelineMu.Lock()
	defer devicePipelineMu.Unlock()
	if p, ok := devicePipelines[id]; ok {
		fn(p)
		p.UpdatedAt = pipelineNow()
	}
}

func getDevicePipeline(id string) (*devicePipeline, bool) {
	devicePipelineMu.Lock()
	defer devicePipelineMu.Unlock()
	p, ok := devicePipelines[id]
	if !ok {
		return nil, false
	}
	cp := *p
	cp.Steps = append([]devicePipelineStep(nil), p.Steps...)
	return &cp, true
}

func (s *Server) pipelineStage(id, stage, label, status, detail string) {
	updateDevicePipeline(id, func(p *devicePipeline) {
		p.Stage = stage
		p.Status = status
		p.Steps = append(p.Steps, devicePipelineStep{
			Name: label, Status: status, Detail: detail, At: pipelineNow(),
		})
	})
}

// deviceAssessmentCreatePipeline starts the one-click chain.
//
// POST /api/device-assessment/pipelines
func (s *Server) deviceAssessmentCreatePipeline(w http.ResponseWriter, r *http.Request) {
	var req devicePipelineRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
		return
	}
	req.AnalysisID = strings.TrimSpace(req.AnalysisID)
	req.Target = strings.TrimSpace(req.Target)
	req.BaseProfilePath = strings.TrimSpace(req.BaseProfilePath)
	req.FirmwarePath = strings.TrimSpace(req.FirmwarePath)
	if req.Mode == "" {
		req.Mode = "online"
	}
	if req.Mode != "offline" && req.Mode != "online" {
		writeErr(w, http.StatusBadRequest, "mode must be offline or online")
		return
	}
	if req.AnalysisID == "" {
		writeErr(w, http.StatusBadRequest, "analysis_id is required")
		return
	}
	if req.Mode == "online" && req.Target == "" {
		writeErr(w, http.StatusBadRequest, "online pipeline requires target")
		return
	}
	if req.Mode == "offline" {
		req.Target = "127.0.0.1"
	}
	if req.Safety == "" {
		req.Safety = "read_only"
	}
	switch req.Safety {
	case "read_only", "reversible", "intrusive":
	default:
		writeErr(w, http.StatusBadRequest, "safety must be read_only/reversible/intrusive")
		return
	}
	if req.Safety == "intrusive" && !req.AllowIntrusive {
		writeErr(w, http.StatusBadRequest, "intrusive pipeline requires allow_intrusive")
		return
	}
	if req.TaskID > 0 {
		var exists bool
		if err := s.m.PG().QueryRowContext(r.Context(),
			`SELECT EXISTS(SELECT 1 FROM tasks WHERE id=$1 AND deleted_at IS NULL)`, req.TaskID,
		).Scan(&exists); err != nil {
			writeErr(w, http.StatusInternalServerError, "查询任务失败: "+err.Error())
			return
		}
		if !exists {
			writeErr(w, http.StatusBadRequest, "任务不存在或已删除")
			return
		}
	}
	id := fmt.Sprintf("pipe-%d", time.Now().UnixNano())
	now := pipelineNow()
	record := &devicePipeline{
		ID:              id,
		Status:          "queued",
		Stage:           "queued",
		AnalysisID:      req.AnalysisID,
		BaseProfilePath: req.BaseProfilePath,
		TaskID:          req.TaskID,
		Mode:            req.Mode,
		Target:          req.Target,
		FirmwarePath:    req.FirmwarePath,
		Safety:          req.Safety,
		Steps:           []devicePipelineStep{},
		CreatedAt:       now,
		UpdatedAt:       now,
	}
	devicePipelineMu.Lock()
	devicePipelines[id] = record
	devicePipelineMu.Unlock()
	go s.runDevicePipeline(id, req)
	writeJSON(w, http.StatusAccepted, record)
}

func (s *Server) deviceAssessmentGetPipeline(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	record, ok := getDevicePipeline(id)
	if !ok {
		writeErr(w, http.StatusNotFound, "pipeline not found")
		return
	}
	writeJSON(w, http.StatusOK, record)
}

func (s *Server) deviceAssessmentListPipelines(w http.ResponseWriter, r *http.Request) {
	devicePipelineMu.Lock()
	items := make([]*devicePipeline, 0, len(devicePipelines))
	for _, p := range devicePipelines {
		cp := *p
		cp.Steps = append([]devicePipelineStep(nil), p.Steps...)
		items = append(items, &cp)
	}
	devicePipelineMu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"pipelines": items})
}

func (s *Server) failPipeline(id, stage, label string, err error) {
	updateDevicePipeline(id, func(p *devicePipeline) {
		p.Status = "failed"
		p.Stage = stage
		p.Error = err.Error()
		p.Steps = append(p.Steps, devicePipelineStep{
			Name: label, Status: "failed", Detail: err.Error(), At: pipelineNow(),
		})
	})
}

func pipelineProbePorts(profile *struct {
	Endpoints []struct {
		Protocol string `json:"protocol"`
		Port     int    `json:"port"`
	} `json:"endpoints"`
}) []int {
	seen := map[int]bool{}
	var ports []int
	if profile != nil {
		for _, endpoint := range profile.Endpoints {
			if endpoint.Port > 0 && endpoint.Port <= 65535 && !seen[endpoint.Port] {
				seen[endpoint.Port] = true
				ports = append(ports, endpoint.Port)
			}
		}
	}
	if len(ports) == 0 {
		ports = []int{22, 80, 443, 502, 1883, 1984, 50051, 22000}
	}
	if len(ports) > 12 {
		ports = ports[:12]
	}
	return ports
}

func pipelineProbeTarget(ctx context.Context, target string, ports []int) (int, error) {
	var tried []string
	for _, port := range ports {
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		default:
		}
		address := net.JoinHostPort(target, strconv.Itoa(port))
		conn, err := net.DialTimeout("tcp", address, 1500*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return port, nil
		}
		tried = append(tried, strconv.Itoa(port))
	}
	return 0, fmt.Errorf("目标不可达：%s 的 TCP 端口 %s 均连接失败", target, strings.Join(tried, "/"))
}

func pipelineTargetIP(target string) net.IP {
	if ip := net.ParseIP(target); ip != nil {
		return ip
	}
	ips, err := net.LookupIP(target)
	if err != nil {
		return nil
	}
	for _, ip := range ips {
		if ip.To4() != nil {
			return ip
		}
	}
	return nil
}

func pipelineInterfaceFor(target string) *net.Interface {
	conn, err := net.DialTimeout("udp4", net.JoinHostPort(target, "9"), 800*time.Millisecond)
	if err != nil {
		return nil
	}
	local, ok := conn.LocalAddr().(*net.UDPAddr)
	_ = conn.Close()
	if !ok || local.IP == nil || local.IP.IsLoopback() {
		return nil
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	for i := range ifaces {
		addrs, err := ifaces[i].Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			ipNet, ok := addr.(*net.IPNet)
			if ok && ipNet.IP.Equal(local.IP) {
				return &ifaces[i]
			}
		}
	}
	return nil
}

func pipelineProbeMAVLink(ctx context.Context, targetIP net.IP) (int, string, bool) {
	if err := ctx.Err(); err != nil {
		return 0, "", false
	}
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 14550})
	if err != nil {
		return 0, "", false
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 4096)
	for {
		n, addr, err := conn.ReadFromUDP(buf)
		if err != nil {
			return 0, "", false
		}
		if n == 0 || (buf[0] != 0xFD && buf[0] != 0xFE) {
			continue
		}
		if targetIP != nil && !addr.IP.Equal(targetIP) {
			continue
		}
		return 14550, "MAVLink/14550", true
	}
}

func pipelineProbeDDS(ctx context.Context, targetIP net.IP) (int, string, bool) {
	if err := ctx.Err(); err != nil {
		return 0, "", false
	}
	group := net.ParseIP("239.255.0.1")
	if group == nil {
		return 0, "", false
	}
	iface := pipelineInterfaceFor(targetIP.String())
	conn, err := net.ListenMulticastUDP("udp4", iface, &net.UDPAddr{IP: group, Port: 7400})
	if err != nil {
		return 0, "", false
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 65535)
	for {
		n, addr, err := conn.ReadFromUDP(buf)
		if err != nil {
			return 0, "", false
		}
		if n < 4 || string(buf[:4]) != "RTPS" {
			continue
		}
		if targetIP != nil && !addr.IP.Equal(targetIP) {
			continue
		}
		return 7400, "DDS/RTPS 7400", true
	}
}

func pipelineProbeUDP(ctx context.Context, target string) (int, string, bool) {
	targetIP := pipelineTargetIP(target)
	if targetIP == nil {
		return 0, "", false
	}
	if port, label, ok := pipelineProbeMAVLink(ctx, targetIP); ok {
		return port, label, true
	}
	if port, label, ok := pipelineProbeDDS(ctx, targetIP); ok {
		return port, label, true
	}
	return 0, "", false
}

func (s *Server) runDevicePipeline(id string, req devicePipelineRequest) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()

	s.pipelineStage(id, "calibrating", "校准 APK Profile", "running", req.AnalysisID)
	var calibration struct {
		ProfilePath string `json:"profile_path"`
		Profile     *struct {
			Endpoints []struct {
				Protocol string `json:"protocol"`
				Port     int    `json:"port"`
			} `json:"endpoints"`
		} `json:"profile"`
	}
	if err := easecPostJSON(ctx,
		"/api/app/analyses/"+url.PathEscape(req.AnalysisID)+"/calibrate",
		map[string]any{
			"base_profile_path": req.BaseProfilePath,
			"target":            req.Target,
			"firmware_path":     req.FirmwarePath,
		},
		&calibration,
	); err != nil {
		s.failPipeline(id, "calibrating", "校准 APK Profile", err)
		return
	}
	if calibration.ProfilePath == "" {
		s.failPipeline(id, "calibrating", "校准 APK Profile", errors.New("EASec 未返回校准后的 profile_path"))
		return
	}
	updateDevicePipeline(id, func(p *devicePipeline) {
		p.ProfilePath = calibration.ProfilePath
		p.Steps[len(p.Steps)-1].Status = "done"
	})
	var appResult map[string]any
	firmwareFingerprint := ""
	s.pipelineStage(id, "app", "导入 APP 逆向发现", "running", req.AnalysisID)
	var analysis struct {
		Observations []easecExternalObservation `json:"observations"`
	}
	if err := easecGetJSON(ctx, "/api/app/analyses/"+url.PathEscape(req.AnalysisID), &analysis); err != nil {
		s.failPipeline(id, "app", "导入 APP 逆向发现", err)
		return
	}
	appStableBase := ""
	if req.TaskID > 0 {
		appStableBase = fmt.Sprintf("easec-app:v2:%d:%s", req.TaskID, stableHash(req.AnalysisID))
	}
	appResult, err := s.importExternalFindings(ctx, id, "easec-app", "EASec APP 逆向", "APP 静态逆向", appStableBase, req.TaskID, analysis.Observations)
	if err != nil {
		s.failPipeline(id, "app", "导入 APP 逆向发现", err)
		return
	}
	updateDevicePipeline(id, func(p *devicePipeline) {
		p.Steps[len(p.Steps)-1].Status = "done"
		p.Steps[len(p.Steps)-1].Detail = fmt.Sprintf("%d 条 APP 发现", len(analysis.Observations))
	})
	var firmwareResult map[string]any
	if req.FirmwarePath != "" {
		s.pipelineStage(id, "firmware", "固件静态检查", "running", req.FirmwarePath)
		var firmware struct {
			Observations []easecExternalObservation `json:"observations"`
			Summary      struct {
				SHA256 string `json:"sha256"`
			} `json:"summary"`
		}
		if err := easecPostJSON(ctx, "/api/firmware/analyze",
			map[string]any{"firmware_path": req.FirmwarePath}, &firmware); err != nil {
			s.failPipeline(id, "firmware", "固件静态检查", err)
			return
		}
		fwStableBase := ""
		if req.TaskID > 0 {
			fwStableBase = fmt.Sprintf("easec-fw:v2:%d:%s", req.TaskID, stableHash(req.FirmwarePath))
		}
		result, importErr := s.importExternalFindings(ctx, id, "easec-fw", "EASec 固件静态检查", "固件静态检查", fwStableBase, req.TaskID, firmware.Observations)
		if importErr != nil {
			s.failPipeline(id, "firmware", "固件静态检查", importErr)
			return
		}
		firmwareResult = result
		firmwareFingerprint = firmware.Summary.SHA256
		updateDevicePipeline(id, func(p *devicePipeline) {
			p.Steps[len(p.Steps)-1].Status = "done"
			p.Steps[len(p.Steps)-1].Detail = fmt.Sprintf("%d 条固件发现", len(firmware.Observations))
		})
	}
	if req.Mode == "online" {
		ports := pipelineProbePorts(calibration.Profile)
		s.pipelineStage(id, "preflight", "目标连通性预检", "running", req.Target)
		openPort, probeErr := pipelineProbeTarget(ctx, req.Target, ports)
		if probeErr != nil {
			if udpPort, udpLabel, udpOK := pipelineProbeUDP(ctx, req.Target); udpOK {
				updateDevicePipeline(id, func(p *devicePipeline) {
					p.Steps[len(p.Steps)-1].Status = "done"
					p.Steps[len(p.Steps)-1].Detail = fmt.Sprintf("TCP 无响应，但观察到 %s（UDP %d）", udpLabel, udpPort)
				})
			} else {
				s.failPipeline(id, "preflight", "目标连通性预检",
					fmt.Errorf("%w；UDP 14550/7400 也未观察到 MAVLink/DDS 流量", probeErr))
				return
			}
		} else {
			updateDevicePipeline(id, func(p *devicePipeline) {
				p.Steps[len(p.Steps)-1].Status = "done"
				p.Steps[len(p.Steps)-1].Detail = fmt.Sprintf("端口 %d 可达", openPort)
			})
		}
	}
	targetLabel := req.Target
	startLabel := "启动实机评估"
	if req.Mode == "offline" {
		targetLabel = "离线 Mock"
		startLabel = "启动离线 Mock 评估"
	}
	s.pipelineStage(id, "starting", startLabel, "running", targetLabel)

	startPayload := map[string]any{
		"profile_path":    calibration.ProfilePath,
		"firmware_sha256": firmwareFingerprint,
		"mock":            req.Mode == "offline",
		"safety":          req.Safety,
		"verify_pocs":     req.VerifyPOCs,
		"allow_intrusive": req.AllowIntrusive,
	}
	if req.Mode == "online" {
		startPayload["target"] = req.Target
	}
	if len(req.Packs) > 0 {
		startPayload["packs"] = req.Packs
	}
	var started struct {
		JobID  string `json:"job_id"`
		RunDir string `json:"run_dir"`
	}
	if err := easecPostJSON(ctx, "/api/campaigns", startPayload, &started); err != nil {
		s.failPipeline(id, "starting", "启动实机评估", err)
		return
	}
	if started.JobID == "" {
		s.failPipeline(id, "starting", "启动实机评估", errors.New("EASec 未返回 campaign job_id"))
		return
	}
	updateDevicePipeline(id, func(p *devicePipeline) {
		p.CampaignID = started.JobID
		p.Steps[len(p.Steps)-1].Status = "done"
	})
	s.pipelineStage(id, "running", "实机检测与 PoC 验证", "running", started.JobID)

	deadline := time.Now().Add(12 * time.Minute)
	for {
		select {
		case <-ctx.Done():
			s.failPipeline(id, "running", "实机检测与 PoC 验证", ctx.Err())
			return
		case <-time.After(2 * time.Second):
		}
		var payload struct {
			Campaign *struct {
				Status   string `json:"status"`
				Findings int    `json:"findings"`
				Verified int    `json:"verified"`
				Error    string `json:"error"`
			} `json:"campaign"`
		}
		err := easecGetJSON(ctx, "/api/campaigns/"+url.PathEscape(started.JobID), &payload)
		if err == nil && payload.Campaign != nil {
			switch payload.Campaign.Status {
			case "completed":
				updateDevicePipeline(id, func(p *devicePipeline) {
					p.Steps[len(p.Steps)-1].Status = "done"
					p.Steps[len(p.Steps)-1].Detail = fmt.Sprintf("%d findings / %d verified",
						payload.Campaign.Findings, payload.Campaign.Verified)
				})
				s.pipelineStage(id, "importing", "导入原生发现", "running", started.JobID)
				result, importErr := s.importEasecFindings(ctx, started.JobID, req.TaskID, false, firmwareFingerprint)
				if importErr != nil {
					s.failPipeline(id, "importing", "导入原生发现", importErr)
					return
				}
				if appResult != nil {
					result["app"] = appResult
				}
				if firmwareResult != nil {
					result["firmware"] = firmwareResult
				}
				warning := ""
				if req.Mode == "online" && payload.Campaign.Findings == 0 {
					warning = "在线目标返回 0 findings，目标可能不可达或端口被过滤"
				}
				updateDevicePipeline(id, func(p *devicePipeline) {
					p.Status = "completed"
					p.Stage = "completed"
					p.Warning = warning
					p.Result = result
					p.Steps[len(p.Steps)-1].Status = "done"
					created, _ := result["created"].(int)
					updated, _ := result["updated"].(int)
					p.Steps[len(p.Steps)-1].Detail = fmt.Sprintf("新增 %d / 更新 %d", created, updated)
				})
				return
			case "failed":
				message := payload.Campaign.Error
				if message == "" {
					message = "EASec campaign failed"
				}
				s.failPipeline(id, "running", "实机检测与 PoC 验证", errors.New(message))
				return
			}
		}
		if time.Now().After(deadline) {
			s.failPipeline(id, "running", "实机检测与 PoC 验证", errors.New("pipeline timeout"))
			return
		}
	}
}
