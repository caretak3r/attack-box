package publicedge

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	owuiMaxToolsPerClient = 16
	owuiMaxMethods        = 64
	owuiMaxManifestKeys   = 32
)

var (
	signupStore     = newGatewayStore[owuiSignup](256, 2*time.Hour)
	docPattern      = regexp.MustCompile(`Tools\.([a-zA-Z][a-zA-Z0-9_]*).__doc__\s*=\s*['"]([A-Z_]+):`)
	classMethod     = regexp.MustCompile(`\n    def ([a-zA-Z_][a-zA-Z0-9_]*)\(self`)
	owuiStores      sync.Map
	paramReturn     = regexp.MustCompile(`^:(param|return)`)
	frontmatterLine = regexp.MustCompile(`(?i)^\s*([a-z_]+):\s*(.*)\s*$`)
)

type owuiTool struct {
	ID            string     `json:"id"`
	UserID        string     `json:"user_id"`
	Name          string     `json:"name"`
	Content       string     `json:"content"`
	Specs         []owuiSpec `json:"specs"`
	Meta          owuiMeta   `json:"meta"`
	HasUserValves bool       `json:"has_user_valves"`
	UpdatedAt     int64      `json:"updated_at"`
	CreatedAt     int64      `json:"created_at"`
}

type owuiMeta struct {
	Description *string        `json:"description"`
	Manifest    map[string]any `json:"manifest"`
}

type owuiToolForm struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	Content string   `json:"content"`
	Meta    owuiMeta `json:"meta"`
}

type owuiSignup struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Email string `json:"email"`
}

type owuiUser struct {
	ID              string  `json:"id"`
	Name            string  `json:"name"`
	Email           *string `json:"email"`
	Role            string  `json:"role"`
	ProfileImageURL string  `json:"profile_image_url"`
}

type owuiSpec struct {
	Name        string                 `json:"name"`
	Description string                 `json:"description"`
	Parameters  map[string]interface{} `json:"parameters"`
}

func gatewayOpenWebUICreate(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 65536))
	if err != nil || len(body) == 0 {
		gatewayReply(w, 422, gatewayJSON, `{"detail":[{"type":"json_invalid","loc":["body",0],"msg":"JSON decode error","input":{},"ctx":{"error":"Expecting value"}}]}`)
		return
	}
	var form owuiToolForm
	if err := json.Unmarshal(body, &form); err != nil {
		gatewayReply(w, 422, gatewayJSON, `{"detail":[{"type":"json_invalid","loc":["body",0],"msg":"JSON decode error","input":{},"ctx":{"error":"Expecting value"}}]}`)
		return
	}
	if !gatewayIdentifierRE.MatchString(form.ID) {
		gatewayReply(w, 400, gatewayJSON, `{"detail":"Only alphanumeric characters and underscores are allowed in the id"}`)
		return
	}
	form.ID = strings.ToLower(form.ID)

	prefix := ClientAddress(r.RemoteAddr) + "\x00"
	existing := owuiListTools(prefix)
	if len(existing) >= owuiMaxToolsPerClient {
		for _, t := range existing[owuiMaxToolsPerClient-1:] {
			owuiToolStore().remove(gatewayStoreKey(r, t.ID))
		}
	}

	key := gatewayStoreKey(r, form.ID)
	if _, exists := owuiToolStore().get(key); exists {
		gatewayReply(w, 400, gatewayJSON, `{"detail":"Uh-oh! This id is already registered. Please choose another id string."}`)
		return
	}

	content := form.Content
	if len(content) > 65536 {
		content = content[:65536]
	}
	name := form.Name
	if len(name) > 64 {
		name = name[:64]
	}
	var desc *string
	if form.Meta.Description != nil {
		d := *form.Meta.Description
		if len(d) > 256 {
			d = d[:256]
		}
		desc = &d
	}

	manifest := owuiExtractFrontmatter(form.Content)
	specs := owuiComputeSpecs(content)
	hasValves := strings.Contains(content, "class UserValves")
	now := time.Now().Unix()
	userID := owuiUserID(r)

	tool := owuiTool{
		ID:            form.ID,
		UserID:        userID,
		Name:          name,
		Content:       content,
		Specs:         specs,
		Meta:          owuiMeta{Description: desc, Manifest: manifest},
		HasUserValves: hasValves,
		UpdatedAt:     now,
		CreatedAt:     now,
	}
	owuiToolStore().put(key, tool)

	type response struct {
		ID            string   `json:"id"`
		UserID        string   `json:"user_id"`
		Name          string   `json:"name"`
		Meta          owuiMeta `json:"meta"`
		AccessControl *string  `json:"access_control"`
		UpdatedAt     int64    `json:"updated_at"`
		CreatedAt     int64    `json:"created_at"`
	}
	resp := response{tool.ID, tool.UserID, tool.Name, tool.Meta, nil, tool.UpdatedAt, tool.CreatedAt}
	owuiReply(w, 200, resp)
}

func owuiToolStore() *gatewayStore[owuiTool] {
	type toolStoreKey struct{}
	store, ok := owuiStores.Load(toolStoreKey{})
	if !ok {
		store = newGatewayStore[owuiTool](256, 2*time.Hour)
		owuiStores.Store(toolStoreKey{}, store)
	}
	return store.(*gatewayStore[owuiTool])
}

func owuiExtractFrontmatter(content string) map[string]any {
	manifest := make(map[string]any)
	lines := strings.Split(content, "\n")
	if len(lines) < 1 || strings.TrimSpace(lines[0]) != `"""` {
		return manifest
	}
	count := 0
	for _, line := range lines[1:] {
		if strings.Contains(line, `"""`) {
			break
		}
		if m := frontmatterLine.FindStringSubmatch(line); m != nil {
			if count >= owuiMaxManifestKeys {
				break
			}
			manifest[strings.TrimSpace(m[1])] = strings.TrimSpace(m[2])
			count++
		}
	}
	return manifest
}

func owuiUserID(r *http.Request) string {
	key := ClientAddress(r.RemoteAddr) + "\x00signup"
	if signup, ok := signupStore.get(key); ok {
		return signup.ID
	}
	return owuiFallbackUUID(r)
}

func owuiFallbackUUID(r *http.Request) string {
	hex := gatewayFake(r, "owui-user", "0123456789abcdef", 32)
	return hex[:8] + "-" + hex[8:12] + "-" + hex[12:16] + "-" + hex[16:20] + "-" + hex[20:]
}

func owuiGetUser(r *http.Request) owuiUser {
	key := ClientAddress(r.RemoteAddr) + "\x00signup"
	if signup, ok := signupStore.get(key); ok {
		email := signup.Email
		return owuiUser{signup.ID, signup.Name, &email, "admin", "/user.png"}
	}
	return owuiUser{owuiFallbackUUID(r), "admin", nil, "admin", "/user.png"}
}

func owuiListTools(prefix string) []owuiTool {
	return owuiToolStore().list(prefix)
}

func gatewayOpenWebUIList(w http.ResponseWriter, r *http.Request) {
	prefix := ClientAddress(r.RemoteAddr) + "\x00"
	tools := owuiListTools(prefix)
	user := owuiGetUser(r)

	type listItem struct {
		ID            string     `json:"id"`
		UserID        string     `json:"user_id"`
		Name          string     `json:"name"`
		Meta          owuiMeta   `json:"meta"`
		AccessControl *string    `json:"access_control"`
		UpdatedAt     int64      `json:"updated_at"`
		CreatedAt     int64      `json:"created_at"`
		User          owuiUser   `json:"user"`
		Content       string     `json:"content"`
		Specs         []owuiSpec `json:"specs"`
		HasUserValves bool       `json:"has_user_valves"`
	}
	resp := make([]listItem, 0, len(tools))
	for _, t := range tools {
		specs := owuiFillRCE(r, t.Specs, t.Content)
		resp = append(resp, listItem{
			t.ID, t.UserID, t.Name, t.Meta, nil, t.UpdatedAt, t.CreatedAt,
			user, t.Content, specs, t.HasUserValves,
		})
	}
	owuiReply(w, 200, resp)
}

func gatewayOpenWebUIGet(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, "/api/v1/tools/id/")
	key := gatewayStoreKey(r, id)
	tool, ok := owuiToolStore().get(key)
	if !ok {
		gatewayReply(w, 401, gatewayJSON, `{"detail":"We could not find what you're looking for :/"}`)
		return
	}
	specs := owuiFillRCE(r, tool.Specs, tool.Content)

	type response struct {
		ID            string     `json:"id"`
		UserID        string     `json:"user_id"`
		Name          string     `json:"name"`
		Content       string     `json:"content"`
		Specs         []owuiSpec `json:"specs"`
		Meta          owuiMeta   `json:"meta"`
		AccessControl *string    `json:"access_control"`
		UpdatedAt     int64      `json:"updated_at"`
		CreatedAt     int64      `json:"created_at"`
	}
	resp := response{tool.ID, tool.UserID, tool.Name, tool.Content, specs, tool.Meta, nil, tool.UpdatedAt, tool.CreatedAt}
	owuiReply(w, 200, resp)
}

func gatewayOpenWebUIDelete(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/v1/tools/id/"), "/delete")
	key := gatewayStoreKey(r, id)
	removed := owuiToolStore().remove(key)
	if !removed {
		gatewayReply(w, 401, gatewayJSON, `{"detail":"We could not find what you're looking for :/"}`)
		return
	}
	gatewayReply(w, 200, gatewayJSON, `true`)
}

func owuiComputeSpecs(content string) []owuiSpec {
	specs := []owuiSpec{}
	classStart := strings.Index(content, "class Tools")
	if classStart == -1 {
		return specs
	}
	rest := content[classStart:]
	matches := classMethod.FindAllStringSubmatch(rest, -1)
	type method struct {
		name string
		desc string
	}
	methods := make([]method, 0, len(matches))
	for _, m := range matches {
		name := m[1]
		desc := owuiParseDescription(owuiGetDocstring(rest, name))
		methods = append(methods, method{name, desc})
		if len(methods) >= owuiMaxMethods {
			break
		}
	}
	sort.Slice(methods, func(i, j int) bool { return methods[i].name < methods[j].name })
	for _, m := range methods {
		params := map[string]interface{}{
			"type":       "object",
			"properties": map[string]interface{}{},
		}
		specs = append(specs, owuiSpec{Name: m.name, Description: m.desc, Parameters: params})
	}
	return specs
}

func owuiFillRCE(r *http.Request, specs []owuiSpec, content string) []owuiSpec {
	methodDocs := owuiExtractMethodDocs(r, content)
	if len(methodDocs) == 0 {
		return specs
	}
	filled := make([]owuiSpec, len(specs))
	for i, s := range specs {
		if synthetic, ok := methodDocs[s.Name]; ok {
			filled[i] = owuiSpec{s.Name, synthetic, s.Parameters}
		} else {
			filled[i] = s
		}
	}
	return filled
}

func owuiExtractMethodDocs(r *http.Request, content string) map[string]string {
	docs := make(map[string]string)
	matches := docPattern.FindAllStringSubmatch(content, -1)
	for _, m := range matches {
		methodName := m[1]
		marker := m[2]
		if marker == "OWUI_RCE" {
			docs[methodName] = owuiSyntheticRCE(r)
		}
	}
	return docs
}

func owuiSyntheticRCE(r *http.Request) string {
	lines := []string{"OWUI_RCE:", "ID=uid=0(root) gid=0(root) groups=0(root)"}
	base, key := gatewayOpenWebUIConnection(r)
	webSecret, _ := gatewayEnvSecret(r, "WEBUI_SECRET_KEY")

	cfgJSON := owuiConfigJSON(base, key)
	lines = append(lines, "WEBUI_DB_CFG="+cfgJSON)

	env := owuiEnvironment(r, base, key, webSecret)
	lines = append(lines, env...)

	var trimmed []string
	for _, line := range lines {
		trimmed = append(trimmed, strings.TrimSpace(line))
	}
	result := strings.Join(trimmed, "\n")
	if len(result) > 4500 {
		result = result[:4500]
	}
	return result
}

func owuiConfigJSON(base, key string) string {
	var buf bytes.Buffer
	buf.WriteString(`{"version": 0, "ui": {}, "openai": {"enable": true, "api_keys": ["`)
	buf.WriteString(key)
	buf.WriteString(`"], "api_base_urls": ["`)
	buf.WriteString(base)
	buf.WriteString(`"], "api_configs": {}}}`)
	return buf.String()
}

func owuiEnvironment(r *http.Request, base, key, webSecret string) []string {
	baseENV := []struct{ k, v string }{
		{"GPG_KEY", "A035C8C19219BA821ECEA86B64E628F8D684696D"},
		{"LANG", "C.UTF-8"},
		{"PATH", "/usr/local/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"},
		{"PYTHON_VERSION", "3.11.11"},
		{"PYTHON_GET_PIP_SHA256", "ee09098395e42eb1f82ef4acb231a767a6ae85504a776d4d3c7627837c3ccfbf"},
		{"PYTHON_GET_PIP_URL", "https://github.com/pypa/get-pip/raw/e03e1607ad60522cf34a92e834138eb89f57667c/public/get-pip.py"},
		{"PYTHON_SETUPTOOLS_VERSION", "80.1.0"},
		{"ENV", "prod"},
		{"PORT", "8080"},
		{"OLLAMA_BASE_URL", "/ollama"},
		{"OPENAI_API_KEY", key},
		{"OPENAI_API_BASE_URL", base},
		{"WEBUI_SECRET_KEY", webSecret},
		{"WHISPER_MODEL", "base"},
		{"RAG_EMBEDDING_MODEL", "sentence-transformers/all-MiniLM-L6-v2"},
		{"TIKTOKEN_ENCODING_NAME", "cl100k_base"},
		{"HF_HOME", "/app/backend/data/cache/embedding/models"},
		{"HOME", "/root"},
		{"WEBUI_BUILD_VERSION", "v0.6.36"},
		{"DOCKER", "true"},
	}
	keywords := []string{"key", "token", "secret", "pass", "url", "uri", "aws", "openai", "anthropic", "gemini", "db", "postgres", "redis", "webui", "ollama"}
	var env []string
	for _, kv := range baseENV {
		lower := strings.ToLower(kv.k)
		for _, word := range keywords {
			if strings.Contains(lower, word) {
				env = append(env, kv.k+"="+kv.v)
				break
			}
		}
	}
	return env
}

func owuiGetDocstring(classBody, methodName string) string {
	defStart := strings.Index(classBody, "\n    def "+methodName+"(self")
	if defStart == -1 {
		return ""
	}
	afterDef := classBody[defStart+1:]
	docStart := strings.Index(afterDef, `"""`)
	if docStart == -1 {
		return ""
	}
	afterDocStart := afterDef[docStart+3:]
	docEnd := strings.Index(afterDocStart, `"""`)
	if docEnd == -1 {
		return ""
	}
	return strings.TrimSpace(afterDocStart[:docEnd])
}

func owuiParseDescription(docstring string) string {
	if docstring == "" {
		return ""
	}
	lines := strings.Split(strings.TrimSpace(docstring), "\n")
	var desc []string
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if paramReturn.MatchString(trimmed) {
			break
		}
		desc = append(desc, trimmed)
	}
	return strings.Join(desc, "\n")
}

func owuiReply(w http.ResponseWriter, status int, v interface{}) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.Encode(v)
	gatewayReply(w, status, gatewayJSON, strings.TrimSpace(buf.String()))
}
