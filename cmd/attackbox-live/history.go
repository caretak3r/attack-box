package main

import (
	"bufio"
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	historyCaptureDirectory = "var/lib/attackbox-public-capture/requests"
	historyPageSize         = 100
	historyMaxDates         = 10000
	historyMaxRecords       = 1000000
	historyMaxSnapshotBytes = 512 << 20
	historyMaxRecordBytes   = 512 << 10
	historyMaxFilterBytes   = 512
)

var (
	//go:embed web/history.html
	historyHTML string

	historyTemplate = template.Must(template.New("history").Parse(historyHTML))
	historyDateRE   = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)

	historyBenignWording = map[string]bool{
		"hi": true, "Hi": true, "hello": true, "Hello": true, "hello world": true,
		"test": true, "ping": true, "Ping": true,
	}
)

type historyServer struct {
	root         string
	store        *store
	allowedHosts map[string]bool
}

type historyFilters struct {
	Who    string
	Peer   string
	Route  string
	Agent  string
	Prompt string
	Page   int
	Record int
}

type historyDate struct {
	Value    string
	Selected bool
}

type historyRecord struct {
	Line      int
	Time      time.Time
	TimeText  string
	Peer      string
	Port      int
	Method    string
	Route     string
	Status    int
	Agent     string
	Origin    string
	HasPrompt bool
	Selected  bool
	URL       string
	PeerURL   string
}

type historyDetail struct {
	Line           int
	Time           string
	Peer           string
	Port           int
	Method         string
	Route          string
	Status         int
	Agent          string
	Origin         string
	File           string
	ObservedBytes  int64
	RetainedBytes  int
	BodyTruncated  bool
	BodyState      string
	QueryPresent   bool
	Probe          string
	PromptChars    int
	PrevURL        string
	NextURL        string
	PromptState    string
	Wording        string
	WordingState   string
	ModelState     string
	StreamState    string
	ToolsState     string
	SystemMsgState string
}

type historyView struct {
	Dates     []historyDate
	Day       string
	Who       string
	Peer      string
	Route     string
	Agent     string
	Prompt    string
	Records   []historyRecord
	Detail    *historyDetail
	Error     string
	Notice    string
	Ready     bool
	Partial   bool
	Skipped   int
	Total     int
	Page      int
	Pages     int
	PrevURL   string
	NextURL   string
	OlderURL  string
	NewerURL  string
	OlderDay  string
	NewerDay  string
	NoMatches bool
	File      string
}

type historyScan struct {
	records  []historyRecord
	detail   *historyDetail
	partial  bool
	skipped  int
	notice   string
	fileName string
}

func isLoopbackHostPort(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func setHistoryHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
}

func (h *historyServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	setHistoryHeaders(w)
	if !h.allowedHosts[r.Host] || r.Method != http.MethodGet || !isLoopbackHostPort(r.RemoteAddr) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	view := historyView{Who: "outside", Prompt: "any", Page: 1, Pages: 1}
	if h.root == "" {
		view.Error = "Archive history is available only when attackbox-live starts with -dir."
		h.render(w, view, http.StatusServiceUnavailable)
		return
	}

	filters, day, err := parseHistoryQuery(r.URL.Query())
	if err != nil {
		view.Error = err.Error()
		h.render(w, view, http.StatusBadRequest)
		return
	}
	view.Who, view.Peer, view.Route, view.Agent, view.Prompt, view.Page =
		filters.Who, filters.Peer, filters.Route, filters.Agent, filters.Prompt, filters.Page

	root, err := os.OpenRoot(h.root)
	if err != nil {
		view.Error = "The local archive root is unavailable."
		h.render(w, view, http.StatusServiceUnavailable)
		return
	}
	defer root.Close()

	dates, err := listHistoryDates(root)
	if err != nil {
		view.Error = "The capture archive could not be listed safely."
		h.render(w, view, http.StatusServiceUnavailable)
		return
	}
	if len(dates) == 0 {
		view.Error = "No regular capture date files are available in this local archive."
		h.render(w, view, http.StatusNotFound)
		return
	}
	if day == "" {
		day = dates[0]
	}
	dateIndex := -1
	for i, candidate := range dates {
		view.Dates = append(view.Dates, historyDate{Value: candidate, Selected: candidate == day})
		if candidate == day {
			dateIndex = i
		}
	}
	view.Day = day
	if dateIndex < 0 {
		view.Error = "The selected date is not available in this local archive."
		h.render(w, view, http.StatusNotFound)
		return
	}

	scan, err := h.scanDay(root, day, filters)
	if err != nil {
		view.Error = err.Error()
		h.render(w, view, http.StatusServiceUnavailable)
		return
	}
	view.Ready = true
	view.Partial, view.Skipped, view.Notice, view.File = scan.partial, scan.skipped, scan.notice, scan.fileName
	view.Detail = scan.detail
	view.Total = len(scan.records)
	view.Pages = max(1, (view.Total+historyPageSize-1)/historyPageSize)
	if view.Detail != nil {
		for i, row := range scan.records {
			if row.Line != filters.Record {
				continue
			}
			next := func(index int) string {
				return historyURL(day, filters, index/historyPageSize+1, scan.records[index].Line)
			}
			if i > 0 {
				view.Detail.PrevURL = next(i - 1)
			}
			if i+1 < view.Total {
				view.Detail.NextURL = next(i + 1)
			}
			view.Page = i/historyPageSize + 1
			break
		}
	}
	if view.Page > view.Pages {
		view.Page = view.Pages
	}
	start := (view.Page - 1) * historyPageSize
	end := min(start+historyPageSize, view.Total)
	if start < end {
		view.Records = scan.records[start:end]
	}
	view.NoMatches = view.Total == 0
	for i := range view.Records {
		row := &view.Records[i]
		row.Selected = row.Line == filters.Record
		row.URL = historyURL(day, filters, view.Page, row.Line)
		if net.ParseIP(row.Peer) != nil {
			peerFilter := historyFilters{Who: filters.Who, Peer: row.Peer, Prompt: "any"}
			row.PeerURL = historyURL(day, peerFilter, 1, 0)
		}
	}
	if view.Page > 1 {
		view.PrevURL = historyURL(day, filters, view.Page-1, 0)
	}
	if view.Page < view.Pages {
		view.NextURL = historyURL(day, filters, view.Page+1, 0)
	}
	if dateIndex+1 < len(dates) {
		view.OlderDay = dates[dateIndex+1]
		view.OlderURL = historyURL(view.OlderDay, filters, 1, 0)
	}
	if dateIndex > 0 {
		view.NewerDay = dates[dateIndex-1]
		view.NewerURL = historyURL(view.NewerDay, filters, 1, 0)
	}

	status := http.StatusOK
	if filters.Record > 0 && scan.detail == nil {
		view.Error = fmt.Sprintf("Record %d was not found among the complete readable lines for this date.", filters.Record)
		status = http.StatusNotFound
	}
	h.render(w, view, status)
}

func (h *historyServer) render(w http.ResponseWriter, view historyView, status int) {
	var output bytes.Buffer
	if err := historyTemplate.Execute(&output, view); err != nil {
		http.Error(w, "history page unavailable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(output.Bytes())
}

func parseHistoryQuery(values url.Values) (historyFilters, string, error) {
	filters := historyFilters{
		Who: values.Get("who"), Peer: values.Get("peer"), Route: values.Get("route"),
		Agent: values.Get("agent"), Prompt: values.Get("prompt"), Page: 1,
	}
	if filters.Who == "" {
		filters.Who = "outside"
	}
	if filters.Prompt == "" {
		filters.Prompt = "any"
	}
	if filters.Who != "outside" && filters.Who != "own" && filters.Who != "all" {
		return historyFilters{}, "", errors.New("Invalid traffic selection.")
	}
	if filters.Prompt != "any" && filters.Prompt != "yes" && filters.Prompt != "no" {
		return historyFilters{}, "", errors.New("Invalid prompt selection.")
	}
	for _, value := range []string{filters.Peer, filters.Route, filters.Agent} {
		if len(value) > historyMaxFilterBytes {
			return historyFilters{}, "", errors.New("A history filter is too long.")
		}
	}
	if raw := values.Get("page"); raw != "" {
		page, err := strconv.Atoi(raw)
		if err != nil || page < 1 {
			return historyFilters{}, "", errors.New("Invalid page number.")
		}
		filters.Page = page
	}
	if raw := values.Get("record"); raw != "" {
		record, err := strconv.Atoi(raw)
		if err != nil || record < 1 || record > historyMaxRecords {
			return historyFilters{}, "", errors.New("Invalid record number.")
		}
		filters.Record = record
	}
	day := values.Get("day")
	if day != "" && !validHistoryDate(day) {
		return historyFilters{}, "", errors.New("Invalid date; use YYYY-MM-DD.")
	}
	return filters, day, nil
}

func validHistoryDate(day string) bool {
	if !historyDateRE.MatchString(day) {
		return false
	}
	parsed, err := time.Parse("2006-01-02", day)
	return err == nil && parsed.Format("2006-01-02") == day
}

func listHistoryDates(root *os.Root) ([]string, error) {
	dir, err := root.Open(historyCaptureDirectory)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	entries, err := dir.ReadDir(historyMaxDates + 1)
	if err != nil && err != io.EOF {
		return nil, err
	}
	if len(entries) > historyMaxDates {
		return nil, errors.New("too many capture dates")
	}
	var dates []string
	for _, entry := range entries {
		name := entry.Name()
		if len(name) != len("capture-20060102.jsonl") || !strings.HasPrefix(name, "capture-") || !strings.HasSuffix(name, ".jsonl") {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() {
			continue
		}
		compact := strings.TrimSuffix(strings.TrimPrefix(name, "capture-"), ".jsonl")
		parsed, err := time.Parse("20060102", compact)
		if err != nil || parsed.Format("20060102") != compact {
			continue
		}
		dates = append(dates, parsed.Format("2006-01-02"))
	}
	sort.Sort(sort.Reverse(sort.StringSlice(dates)))
	return dates, nil
}

func (h *historyServer) scanDay(root *os.Root, day string, filters historyFilters) (historyScan, error) {
	compact := strings.ReplaceAll(day, "-", "")
	name := "capture-" + compact + ".jsonl"
	path := historyCaptureDirectory + "/" + name
	info, err := root.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return historyScan{}, errors.New("The selected capture path is not a regular file.")
	}
	file, err := root.Open(path)
	if err != nil {
		return historyScan{}, errors.New("The selected capture file could not be opened safely.")
	}
	defer file.Close()
	info, err = file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return historyScan{}, errors.New("The selected capture path is not a regular file.")
	}
	if info.Size() < 0 || info.Size() > historyMaxSnapshotBytes {
		return historyScan{}, errors.New("The selected capture snapshot exceeds the local history read limit.")
	}

	scan := historyScan{fileName: name}
	completeEnd := true
	if info.Size() > 0 {
		var last [1]byte
		if _, err := file.ReadAt(last[:], info.Size()-1); err != nil {
			return historyScan{}, errors.New("The selected capture snapshot could not be read.")
		}
		completeEnd = last[0] == '\n'
		if _, err := file.Seek(0, io.SeekStart); err != nil {
			return historyScan{}, errors.New("The selected capture snapshot could not be read.")
		}
	}

	scanner := bufio.NewScanner(io.LimitReader(file, info.Size()))
	scanner.Buffer(make([]byte, 64<<10), historyMaxRecordBytes+1)
	scanner.Split(scanCompleteHistoryLines)
	lineNumber := 0
	for scanner.Scan() {
		lineNumber++
		if lineNumber > historyMaxRecords {
			scan.partial = true
			scan.notice = "The record-count limit was reached; later archive lines were not scanned."
			break
		}
		line := scanner.Bytes()
		if len(line) > historyMaxRecordBytes {
			scan.skipped++
			continue
		}
		e, ok := parseCapture(line, 443)
		if !ok {
			scan.skipped++
			continue
		}
		e.Time = e.Time.UTC()
		e.Route = safeHistoryRoute(e.Route)
		e.Method = safeHistoryMethod(e.Method)
		origin := h.store.classifyOrigin(e)
		if lineNumber == filters.Record {
			scan.detail = makeHistoryDetail(e, origin, name, lineNumber)
		}
		if !matchesHistory(e, origin, filters) {
			continue
		}
		scan.records = append(scan.records, historyRecord{
			Line: lineNumber, Time: e.Time, TimeText: e.Time.Format(time.RFC3339Nano),
			Peer: e.IP, Port: e.Port, Method: e.Method, Route: e.Route, Status: e.Status,
			Agent: e.UserAgent, Origin: origin, HasPrompt: e.HasPrompt,
		})
	}
	if err := scanner.Err(); err != nil {
		scan.partial = true
		scan.skipped++
		scan.notice = "A capture record exceeded the read limit; that record and later lines were not scanned."
	}
	if !completeEnd {
		scan.partial = true
		scan.skipped++
		if scan.notice == "" {
			scan.notice = "The snapshot ended with an incomplete line; that line was not rendered."
		}
	}
	if scan.skipped > 0 {
		scan.partial = true
		if scan.notice == "" {
			scan.notice = "Malformed capture lines were skipped; physical line numbers were preserved."
		}
	}
	sort.SliceStable(scan.records, func(i, j int) bool {
		if scan.records[i].Time.Equal(scan.records[j].Time) {
			return scan.records[i].Line < scan.records[j].Line
		}
		return scan.records[i].Time.Before(scan.records[j].Time)
	})
	return scan, nil
}

func scanCompleteHistoryLines(data []byte, atEOF bool) (advance int, token []byte, err error) {
	if i := bytes.IndexByte(data, '\n'); i >= 0 {
		return i + 1, data[:i], nil
	}
	if atEOF {
		return len(data), nil, nil
	}
	return 0, nil, nil
}

func matchesHistory(e event, origin string, filters historyFilters) bool {
	switch filters.Who {
	case "outside":
		if origin != "internet" {
			return false
		}
	case "own":
		if origin == "internet" {
			return false
		}
	}
	if filters.Peer != "" && e.IP != filters.Peer {
		return false
	}
	if filters.Route != "" && e.Route != filters.Route {
		return false
	}
	if filters.Agent != "" && e.UserAgent != filters.Agent {
		return false
	}
	return filters.Prompt == "any" || filters.Prompt == "yes" && e.HasPrompt || filters.Prompt == "no" && !e.HasPrompt
}

func safeHistoryRoute(route string) string {
	if route == "" {
		return "Not recorded"
	}
	if len(route) > 512 || !strings.HasPrefix(route, "/") || strings.ContainsAny(route, "?#\r\n") {
		return "Other"
	}
	return route
}

func safeHistoryMethod(method string) string {
	switch method {
	case "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "CONNECT", "TRACE":
		return method
	default:
		return "Other"
	}
}

func makeHistoryDetail(e event, origin, fileName string, line int) *historyDetail {
	detail := &historyDetail{
		Line: line, Time: e.Time.Format(time.RFC3339Nano), Peer: e.IP, Port: e.Port,
		Method: e.Method, Route: e.Route, Status: e.Status, Agent: e.UserAgent, Origin: origin,
		File: fileName, ObservedBytes: e.BodyBytes, RetainedBytes: len(e.Body), BodyTruncated: e.BodyTruncated,
		QueryPresent: strings.Contains(e.Target, "?"), Probe: safeHistoryProbe(e.Probe),
		ModelState: "not recorded", StreamState: "not requested or not recorded",
		ToolsState: "not declared", SystemMsgState: "not present",
	}
	if e.Model != "" {
		detail.ModelState = "present (value withheld)"
	}
	if e.Stream {
		detail.StreamState = "requested"
	}
	if e.Tools != "" {
		detail.ToolsState = "declared (names withheld)"
	}
	if e.SystemMsg {
		detail.SystemMsgState = "present"
	}
	switch {
	case e.Body == "" && (e.BodyBytes > 0 || e.BodyTruncated || e.Status == http.StatusRequestEntityTooLarge):
		detail.BodyState = "Not retained. The body contents are unknown."
	case e.Body == "":
		detail.BodyState = "No request body was recorded."
	default:
		detail.BodyState = "Retained in the local archive; raw body text is not rendered here."
	}
	detail.PromptState = "No recognized prompt marker."
	detail.WordingState = "No approved prompt wording is available."
	if e.HasPrompt {
		detail.PromptState = "Recognized prompt marker present."
		detail.WordingState = "Withheld: wording is not an exact fixed benign phrase."
		var body map[string]any
		if json.Unmarshal([]byte(e.Body), &body) == nil {
			text, _ := extractPreview(body, e.Target, e.Body)
			detail.PromptChars = utf8.RuneCountInString(text)
			if !e.BodyTruncated && historyBenignWording[text] {
				detail.Wording = text
				detail.WordingState = "Exact fixed benign wording."
			}
		}
	}
	return detail
}

func safeHistoryProbe(probe string) string {
	switch probe {
	case "proxy", "root", "env_file", "vcs", "wordpress", "actuator", "cgi", "admin", "php", "discovery", "config_file", "llm_api", "other":
		return probe
	default:
		return "Not recorded"
	}
}

func historyURL(day string, filters historyFilters, page, record int) string {
	values := make(url.Values)
	values.Set("day", day)
	values.Set("who", filters.Who)
	values.Set("prompt", filters.Prompt)
	if filters.Peer != "" {
		values.Set("peer", filters.Peer)
	}
	if filters.Route != "" {
		values.Set("route", filters.Route)
	}
	if filters.Agent != "" {
		values.Set("agent", filters.Agent)
	}
	if page > 1 {
		values.Set("page", strconv.Itoa(page))
	}
	if record > 0 {
		values.Set("record", strconv.Itoa(record))
		return "/history?" + values.Encode() + "#record"
	}
	return "/history?" + values.Encode()
}
