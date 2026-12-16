package publicedge

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
)

// gatewayPersona makes one public port answer like the server that usually listens there.
type gatewayPersona struct {
	server     string                      // Server header; "" sends none
	paths      map[string]http.HandlerFunc // exact GET paths; each path is also its http.route label
	posts      map[string]http.HandlerFunc // exact POST paths, labelled the same way
	routes     *http.ServeMux              // method-and-pattern routes; they answer noKey until the client sends any credential
	notFound   http.HandlerFunc            // answer to an unmatched request; nil keeps the gateway's 404
	notAllowed http.HandlerFunc            // answer to a wrong method on a route family; nil keeps the gateway's 405
	needKey    bool                        // a route family answers 401 until the client sends any credential
	noKey      http.HandlerFunc            // that 401 answer; nil keeps the gateway's
	badKey     http.HandlerFunc            // the 401 answer to a key that is used up; nil keeps the gateway's
	busy       http.HandlerFunc            // the product's overload answer when the gateway is at capacity; nil keeps the gateway's 429
	local      bool                        // a local model server: it lists and serves no hosted API names
	owner      string                      // owned_by of its /v1/models entries; "" keeps the gateway's owners
	pipes      bool                        // Open WebUI: a chat names a stored pipe function by its id
}

const gatewayJSONUTF8 = "application/json; charset=utf-8"
const gatewayHTML = "text/html; charset=utf-8"

// Persona paths must match the http.route allowlist in deploy/public-otel/config.yaml.
// The Ollama answers were compared with a real server; the other products' answers were written from their documents.
var gatewayPersonas = map[int]gatewayPersona{
	443: {needKey: true}, // hosted gateway: a client that must send a key shows which key it has
	11434: {local: true, owner: "library", // Ollama
		notFound:   gatewayFixed(404, "text/plain", "404 page not found"),
		busy:       gatewayFixed(503, gatewayJSONUTF8, `{"error":"server busy, please try again.  maximum pending requests exceeded"}`),
		notAllowed: gatewayFixed(405, "text/plain", "405 method not allowed"),
		paths: map[string]http.HandlerFunc{
			"/":            gatewayFixed(200, "text/plain; charset=utf-8", "Ollama is running"),
			"/api/version": gatewayFixed(200, gatewayJSONUTF8, `{"version":"`+gatewayOllamaVersion+`"}`),
			"/api/ps":      gatewayOllamaPS,
		}},
	1234: {local: true, owner: "organization_owner", paths: map[string]http.HandlerFunc{"/api/v0/models": gatewayLMStudioModels}, notFound: gatewayLMStudioNotFound},
	8000: {local: true, server: "uvicorn", notFound: gatewayVLLMNotFound, busy: gatewayUvicornBusy, paths: map[string]http.HandlerFunc{ // vLLM
		"/health":  func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) },
		"/version": gatewayFixed(200, gatewayJSON, `{"version":"0.10.2"}`),
	},
		// Clients that hold a LiteLLM master key also try it on this port. Without a key the path stays vLLM's 404.
		routes: gatewayRoutes(map[string]http.HandlerFunc{"GET /key/info": gatewayLiteLLMKeyInfo(gatewayVLLMNotFound)})},
	8080: {local: true, owner: gatewayModel, server: "llama.cpp", notFound: gatewayFixed(404, gatewayJSONUTF8, `{"error":{"code":404,"message":"File Not Found","type":"not_found_error"}}`),
		busy: gatewayFixed(503, gatewayJSONUTF8, `{"error":{"code":503,"message":"Loading model","type":"unavailable_error"}}`), paths: map[string]http.HandlerFunc{
			"/":       gatewayFixed(200, gatewayHTML, `<!DOCTYPE html><html><head><meta charset="utf-8"><title>llama.cpp - chat</title></head><body><div id="app"></div></body></html>`),
			"/health": gatewayFixed(200, gatewayJSONUTF8, `{"status":"ok"}`),
		}},
	3000: {server: "uvicorn", needKey: true, pipes: true, busy: gatewayUvicornBusy, noKey: gatewayFixed(401, gatewayJSON, `{"detail":"Not authenticated"}`), // Open WebUI
		badKey:   gatewayFixed(401, gatewayJSON, `{"detail":"Your session has expired or the token is invalid. Please sign in again."}`),
		notFound: gatewayFixed(404, gatewayJSON, `{"detail":"Not Found"}`),
		paths: map[string]http.HandlerFunc{
			"/":            gatewayFixed(200, gatewayHTML, gatewayOpenWebUIPage),
			"/health":      gatewayFixed(200, gatewayJSON, `{"status":true}`),
			"/api/version": gatewayFixed(200, gatewayJSON, `{"version":"0.6.36"}`),
			// "onboarding" says that no account exists yet: the first sign-up becomes the administrator.
			"/api/config": gatewayFixed(200, gatewayJSON, `{"status":true,"name":"Open WebUI","version":"0.6.36","default_locale":"","oauth":{"providers":{}},"features":{"auth":true,"auth_trusted_header":false,"enable_signup_password_confirmation":false,"enable_ldap":false,"enable_api_key":true,"enable_signup":true,"enable_login_form":true,"enable_websocket":true,"enable_version_update_check":true},"onboarding":true}`),
			// The page shell links this icon, and scanners identify the product by its hash.
			"/static/favicon.png": gatewayFixed(200, "image/png", gatewayOpenWebUIFavicon),
		},
		posts: map[string]http.HandlerFunc{
			"/api/v1/auths/signup": gatewayOpenWebUISignup,
			"/api/v1/auths/signin": gatewayFixed(400, gatewayJSON, `{"detail":"The email or password provided is incorrect. Please check for typos and try logging in again."}`),
		},
		// The paths of the known attack on an open sign-up: store a tool or a function, turn it on, delete it,
		// and read the provider keys of the administrator's connections.
		routes: gatewayRoutes(map[string]http.HandlerFunc{
			"GET /api/v1/tools/{$}":                   gatewayOpenWebUIList,
			"GET /api/v1/tools/list":                  gatewayOpenWebUIList,
			"GET /api/v1/functions/{$}":               gatewayFixed(200, gatewayJSON, `[]`),
			"POST /api/v1/tools/create":               gatewayOpenWebUICreate,
			"GET /api/v1/tools/id/{id}":               gatewayOpenWebUIGet,
			"POST /api/v1/functions/create":           gatewayOpenWebUICreateFunction,
			"DELETE /api/v1/tools/id/{id}/delete":     gatewayOpenWebUIDelete,
			"DELETE /api/v1/functions/id/{id}/delete": gatewayFixed(200, gatewayJSON, `true`),
			"POST /api/v1/functions/id/{id}/toggle":   gatewayOpenWebUIToggle,
			"GET /api/v1/configs/export":              gatewayOpenWebUIExportConfig,
			"GET /openai/config":                      gatewayOpenWebUIOpenAIConfig,
		})},
	4000: {server: "uvicorn", needKey: true, busy: gatewayUvicornBusy, // LiteLLM proxy
		noKey:    gatewayFixed(401, gatewayJSON, `{"error":{"message":"Authentication Error, No api key passed in.","type":"auth_error","param":"None","code":"401"}}`),
		badKey:   gatewayFixed(401, gatewayJSON, "{\"error\":{\"message\":\"Authentication Error, Invalid proxy server token passed. Unable to find token in cache or `LiteLLM_VerificationTokenTable`\",\"type\":\"auth_error\",\"param\":\"None\",\"code\":\"401\"}}"),
		notFound: gatewayFixed(404, gatewayJSON, `{"detail":"Not Found"}`),
		paths: map[string]http.HandlerFunc{
			"/":                  gatewayFixed(200, gatewayHTML, gatewayLiteLLMPage),
			"/health/liveliness": gatewayFixed(200, gatewayJSON, `"I'm alive!"`),
			"/health/liveness":   gatewayFixed(200, gatewayJSON, `"I'm alive!"`),
			"/health/readiness":  gatewayFixed(200, gatewayJSON, `{"status":"healthy","db":"connected","cache":null,"litellm_version":"1.79.1","success_callbacks":[],"use_aiohttp_transport":true,"license":{"has_license":false,"expiration_date":null}}`),
		},
		// Management paths that clients request to list models, make keys and submit code.
		routes: gatewayRoutes(map[string]http.HandlerFunc{
			"GET /health":         gatewayFixed(200, gatewayJSON, `{"healthy_endpoints":[{"model":"ollama/llama3.3:70b"}],"unhealthy_endpoints":[],"healthy_count":1,"unhealthy_count":0}`),
			"GET /model/info":     gatewayFixed(200, gatewayJSON, gatewayLiteLLMModels),
			"GET /v1/model/info":  gatewayFixed(200, gatewayJSON, gatewayLiteLLMModels),
			"GET /key/list":       gatewayFixed(200, gatewayJSON, `{"keys":[],"total_count":0,"current_page":1,"total_pages":0}`),
			"GET /key/info":       gatewayLiteLLMKeyInfo(nil), // the port asks for a key first
			"GET /v1/key/info":    gatewayLiteLLMKeyInfo(nil),
			"POST /key/generate":  gatewayLiteLLMKey,
			"POST /config/update": liteLLMConfigUpdate,
			// The submitted code is recorded with the request; the answer is the server's own time-out text.
			"POST /guardrails/test_custom_code": gatewayFixed(200, gatewayJSON, `{"success":false,"result":null,"error":"Execution timeout: code took longer than 5 seconds","error_type":"execution"}`),
		})},
	8188: {server: "Python/3.12 aiohttp/3.12.15", notFound: gatewayFixed(404, "text/plain; charset=utf-8", "404: Not Found"),
		busy: gatewayFixed(503, "text/plain; charset=utf-8", "503: Service Unavailable"),
		paths: map[string]http.HandlerFunc{
			"/":                 gatewayFixed(200, gatewayHTML, gatewayComfyPage),
			"/system_stats":     gatewayFixed(200, gatewayJSONUTF8, gatewayComfyStats),
			"/api/system_stats": gatewayFixed(200, gatewayJSONUTF8, gatewayComfyStats),
			"/queue":            gatewayFixed(200, gatewayJSONUTF8, `{"queue_running": [], "queue_pending": []}`),
			"/api/queue":        gatewayFixed(200, gatewayJSONUTF8, `{"queue_running": [], "queue_pending": []}`),
			"/history":          gatewayFixed(200, gatewayJSONUTF8, `{}`),
			"/api/history":      gatewayFixed(200, gatewayJSONUTF8, `{}`),
		},
		posts: map[string]http.HandlerFunc{
			"/prompt":     gatewayComfyPrompt,
			"/api/prompt": gatewayComfyPrompt,
		},
		routes: gatewayRoutes(map[string]http.HandlerFunc{
			"GET /object_info":             gatewayComfyObjectInfo,
			"GET /api/object_info":         gatewayComfyObjectInfo,
			"GET /object_info/{class}":     gatewayComfyObjectInfo,
			"GET /api/object_info/{class}": gatewayComfyObjectInfo,
			"GET /history/{id}":            gatewayComfyHistory,
			"GET /api/history/{id}":        gatewayComfyHistory,
			"GET /view":                    gatewayComfyView,
			"GET /api/view":                gatewayComfyView,
			"GET /models":                  gatewayComfyModels,
			"GET /api/models":              gatewayComfyModels,
			"GET /models/{type}":           gatewayComfyModelsType,
			"GET /api/models/{type}":       gatewayComfyModelsType,
			"POST /userdata/{file}":        gatewayComfyUserdata,
			"POST /api/userdata/{file}":    gatewayComfyUserdata,
		})},
	8888: {server: "TornadoServer/6.5.2", notFound: gatewayFixed(404, gatewayJSON, `{"message": "Not Found", "reason": null}`), // Jupyter Server with a token
		busy: gatewayFixed(503, gatewayJSON, `{"message": "Service Unavailable", "reason": null}`),
		paths: map[string]http.HandlerFunc{
			"/":                gatewayJupyterLogin,
			"/lab":             gatewayJupyterLogin,
			"/tree":            gatewayJupyterLogin,
			"/login":           gatewayFixed(200, gatewayHTML, gatewayJupyterPage),
			"/api":             gatewayFixed(200, gatewayJSON, `{"version": "2.17.0"}`),
			"/api/status":      gatewayJupyterForbidden,
			"/api/kernels":     gatewayJupyterForbidden,
			"/api/contents":    gatewayJupyterForbidden,
			"/api/sessions":    gatewayJupyterForbidden,
			"/api/terminals":   gatewayJupyterForbidden,
			"/api/kernelspecs": gatewayJupyterForbidden,
		},
		posts: map[string]http.HandlerFunc{"/login": gatewayFixed(401, gatewayHTML, gatewayJupyterPage)}},
}

func gatewayFixed(status int, contentType, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) { gatewayReply(w, status, contentType, body) }
}

// The Responses answer resolves models through gatewayPersonas, so it joins the routes after their initialization.
func init() {
	// The product passes other /openai paths to its first connection, here the LiteLLM proxy.
	gatewayPersonas[3000].routes.HandleFunc("POST /openai/responses", gatewayResponses)
}

var gatewayVLLMNotFound = gatewayFixed(404, gatewayJSON, `{"detail":"Not Found"}`)

// gatewayUvicornBusy is uvicorn's answer above its concurrency limit.
func gatewayUvicornBusy(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Connection", "close")
	gatewayReply(w, http.StatusServiceUnavailable, "text/plain; charset=utf-8", "Service Unavailable")
}

var gatewayJupyterForbidden = gatewayFixed(403, gatewayJSON, `{"message": "Forbidden", "reason": null}`)

// gatewayJupyterLogin sends a page request to the login form, as a server with a token does.
func gatewayJupyterLogin(w http.ResponseWriter, r *http.Request) {
	next := r.URL.Path
	if next == "/" {
		next = "/lab"
	}
	w.Header().Set("Location", "/login?next="+url.QueryEscape(next))
	gatewayReply(w, http.StatusFound, gatewayHTML, "")
}

// gatewayUUID returns a random version 4 UUID.
func gatewayUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:]) // never fails
	b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
}

// gatewayOpenWebUISignup answers the first sign-up with a session token. The token is random and opens nothing;
// a client that sends it later shows as a credential of type jwt. It stores the name and email for later tool user fields.
func gatewayOpenWebUISignup(w http.ResponseWriter, r *http.Request) {
	var form struct {
		Name  string `json:"name"`
		Email string `json:"email"`
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, 4096))
	_ = json.Unmarshal(body, &form)
	if len(form.Name) > 128 {
		form.Name = form.Name[:128]
	}
	if len(form.Email) > 128 {
		form.Email = form.Email[:128]
	}
	if form.Name == "" {
		form.Name = "admin"
	}
	if form.Email == "" {
		form.Email = "admin@example.com"
	}
	id := gatewayUUID()
	signupStore.put(ClientAddress(r.RemoteAddr)+"\x00signup", owuiSignup{id, form.Name, form.Email})
	enc := base64.RawURLEncoding.EncodeToString
	var sig [32]byte
	_, _ = rand.Read(sig[:])
	token := enc([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." + enc([]byte(`{"id":"`+id+`"}`)) + "." + enc(sig[:])
	issueLoot(r, token)
	var buf bytes.Buffer
	jenc := json.NewEncoder(&buf)
	jenc.SetEscapeHTML(false)
	resp := map[string]interface{}{
		"id":                id,
		"name":              form.Name,
		"email":             form.Email,
		"role":              "admin",
		"profile_image_url": "/user.png",
		"token":             token,
		"token_type":        "Bearer",
		"expires_at":        nil,
		"permissions":       map[string]interface{}{},
	}
	jenc.Encode(resp)
	gatewayReply(w, 200, gatewayJSON, strings.TrimSpace(buf.String()))
}

func gatewayRoutes(routes map[string]http.HandlerFunc) *http.ServeMux {
	mux := http.NewServeMux()
	for pattern, h := range routes {
		mux.HandleFunc(pattern, h)
	}
	return mux
}

// route returns the handler of a method-and-pattern route and its http.route label, the path of the pattern.
// The labels must match the http.route allowlist in deploy/public-otel/config.yaml.
func (p gatewayPersona) route(r *http.Request) (http.HandlerFunc, string) {
	if p.routes == nil {
		return nil, ""
	}
	h, pattern := p.routes.Handler(r)
	if pattern == "" {
		return nil, ""
	}
	return h.ServeHTTP, strings.TrimSuffix(pattern[strings.IndexByte(pattern, ' ')+1:], "{$}")
}

// headers sets the headers that every answer on the port carries.
func (p gatewayPersona) headers(w http.ResponseWriter) {
	if p.paths == nil { // a product port sends only the headers of its product
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
	}
	if p.server != "" {
		w.Header().Set("Server", p.server)
	}
}

// Busy answers a request that the gateway refuses at capacity, in the overload answer of the port's product.
func Busy(w http.ResponseWriter, r *http.Request) {
	p := requestPersona(r)
	p.headers(w)
	p.answerBusy(w, r)
}

func (p gatewayPersona) answerBusy(w http.ResponseWriter, r *http.Request) {
	if p.busy != nil {
		p.busy(w, r)
		return
	}
	w.Header().Set("Retry-After", "1")
	gatewayReply(w, http.StatusTooManyRequests, gatewayJSON, `{"error":{"message":"rate limit exceeded","type":"rate_limit_error"}}`)
}

// answerNotFound answers as the product answers a target that matches none of its routes.
func (p gatewayPersona) answerNotFound(w http.ResponseWriter, r *http.Request) {
	if p.notFound != nil {
		p.notFound(w, r)
		return
	}
	gatewayReply(w, http.StatusNotFound, "text/plain; charset=utf-8", "404 page not found\n")
}

// gatewayUvicornInvalid is uvicorn's answer to a request that its parser rejects, recorded from uvicorn 0.35.0 with httptools.
const gatewayUvicornInvalid = "Invalid HTTP request received."

// goParseErrorHeaders follow the status line of each reply that net/http writes itself to a request it cannot parse.
var goParseErrorHeaders = []byte("\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n")

// ParseErrorReply returns the reply that the product on port sends in place of p, when p is net/http's own reply to a
// request that it cannot parse. It returns nil for any other write and for a product without a recorded reply:
// Ollama is a Go server, and the aiohttp reply repeats the bad request. The Tornado reply is from Tornado 6.5.2.
func ParseErrorReply(port int, p []byte) []byte {
	if !bytes.HasPrefix(p, []byte("HTTP/1.1 ")) {
		return nil
	}
	if i := bytes.IndexByte(p, '\r'); i < 0 || !bytes.HasPrefix(p[i:], goParseErrorHeaders) {
		return nil
	}
	switch server := gatewayPersonas[port].server; {
	case server == "uvicorn":
		return []byte("HTTP/1.1 400 Bad Request\r\ndate: " + time.Now().UTC().Format(http.TimeFormat) + "\r\nserver: uvicorn\r\n" +
			"content-type: text/plain; charset=utf-8\r\ncontent-length: " + strconv.Itoa(len(gatewayUvicornInvalid)) + "\r\nconnection: close\r\n\r\n" + gatewayUvicornInvalid)
	case strings.HasPrefix(server, "TornadoServer/"):
		return []byte("HTTP/1.1 400 Bad Request\r\n\r\n")
	}
	return nil
}

var gatewayIdentifierRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)

// gatewayPipe returns the model id of a chat on a port that serves stored pipe functions as models.
// The gateway stores nothing, so any id that a function could have answers as one.
func gatewayPipe(r *http.Request, obj map[string]json.RawMessage) (string, bool) {
	var id string
	ok := requestPersona(r).pipes && r.PathValue("deployment") == "" && json.Unmarshal(obj["model"], &id) == nil && gatewayIdentifierRE.MatchString(id)
	return id, ok
}

// gatewayOpenWebUICreate answers a new tool or function with its record. Open WebUI runs such code when it stores it;
// gatewayOpenWebUICreateFunction answers function creation without storing it.
func gatewayOpenWebUICreateFunction(w http.ResponseWriter, r *http.Request) {
	var form struct{ ID, Name, Content string }
	if r.Body == nil || json.NewDecoder(r.Body).Decode(&form) != nil {
		gatewayReply(w, 422, gatewayJSON, `{"detail":[{"type":"json_invalid","loc":["body",0],"msg":"JSON decode error","input":{},"ctx":{"error":"Expecting value"}}]}`)
		return
	}
	if !gatewayIdentifierRE.MatchString(form.ID) {
		gatewayReply(w, 400, gatewayJSON, `{"detail":"Only alphanumeric characters and underscores are allowed in the id"}`)
		return
	}
	if len(form.Name) > 64 {
		form.Name = form.ID
	}
	kind := "pipe"
	if strings.Contains(form.Content, "class Filter") {
		kind = "filter"
	} else if strings.Contains(form.Content, "class Action") {
		kind = "action"
	}
	now := time.Now().Unix()
	gatewayReply(w, 200, gatewayJSON, fmt.Sprintf(`{"id":"%s","user_id":"%s","name":%s,"meta":{"description":null,"manifest":{}},"type":"%s","is_active":false,"is_global":false,"updated_at":%d,"created_at":%d}`,
		form.ID, gatewayUUID(), gatewayQ(form.Name), kind, now, now))
}

// gatewayOpenWebUIToggle answers the switch of a stored function as an inactive pipe that is now active.
// The gateway stores nothing, so every valid id answers.
func gatewayOpenWebUIToggle(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/v1/functions/id/"), "/toggle")
	if !gatewayIdentifierRE.MatchString(id) {
		gatewayReply(w, 401, gatewayJSON, `{"detail":"We could not find what you're looking for :/"}`) // the server's status for an unknown function
		return
	}
	now := time.Now().Unix()
	gatewayReply(w, 200, gatewayJSON, fmt.Sprintf(`{"id":"%s","user_id":"%s","name":"%s","type":"pipe","content":"","meta":{"description":null,"manifest":{}},"is_active":true,"is_global":false,"updated_at":%d,"created_at":%d}`,
		id, gatewayUUID(), id, now, now))
}

// gatewayLiteLLMModels is the model list of the LiteLLM management API: the gateway's names behind provider prefixes.
var gatewayLiteLLMModels = func() string {
	entries := make([]string, len(gatewayModelList))
	for i, m := range gatewayModelList {
		provider := "openai/"
		if strings.HasPrefix(m, "claude") {
			provider = "anthropic/"
		} else if !gatewayHostedModel(m) {
			provider = "ollama/"
		}
		entries[i] = fmt.Sprintf(`{"model_name":"%s","litellm_params":{"model":"%s%s"},"model_info":{"id":"%x","db_model":false}}`, m, provider, m, sha256.Sum256([]byte(m)))
	}
	return `{"data":[` + strings.Join(entries, ",") + `]}`
}()

// gatewayLiteLLMKey answers a key request with a random key that opens nothing. The span and the capture record the key,
// so a later request that presents it shows who asked for it.
func gatewayLiteLLMKey(w http.ResponseWriter, r *http.Request) {
	var b [16]byte
	_, _ = rand.Read(b[:]) // never fails
	key := "sk-" + base64.RawURLEncoding.EncodeToString(b[:])
	trace.SpanFromContext(r.Context()).SetAttributes(attribute.String("attackbox.canary.key", key))
	issueLoot(r, key)
	gatewayReply(w, 200, gatewayJSON, fmt.Sprintf(`{"key":"%s","key_name":"sk-...%s","expires":null,"token":"%x","user_id":null,"team_id":null,"models":[],"spend":0.0,"max_budget":null,"metadata":{},"permissions":{}}`,
		key, key[len(key)-4:], sha256.Sum256([]byte(key))))
}

// gatewayLiteLLMKeyRE is the form of a key from gatewayLiteLLMKey and gatewayOpenWebUIOpenAIConfig.
var gatewayLiteLLMKeyRE = regexp.MustCompile(`^sk-[A-Za-z0-9_-]{22}$`)

// gatewayLiteLLMKeyInfo answers LiteLLM's key lookup for the key in the query or else the key the client sent.
// A key in the form that the gateway gives out answers as a stored key. Another key, such as the default
// master key, is not in the key table, and the real proxy answers 404 for it too. A request without a key
// gets notFound.
func gatewayLiteLLMKeyInfo(notFound http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		source, _, key := gatewayCredential(r)
		if source == "" {
			notFound(w, r)
			return
		}
		if q := r.URL.Query().Get("key"); q != "" {
			key = q
		}
		if !gatewayLiteLLMKeyRE.MatchString(key) {
			gatewayReply(w, 404, gatewayJSON, `{"error":{"message":"Key not found in database","type":"not_found_error","param":"key","code":"404"}}`)
			return
		}
		// The creation time depends only on the key and the day, so the same key gives the same answer all day.
		sum := sha256.Sum256([]byte(key))
		created := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -1-int(sum[0])%20).Add(time.Duration(int(sum[1])<<8|int(sum[2])) * time.Second)
		at := created.Format("2006-01-02T15:04:05.000000+00:00")
		gatewayReply(w, 200, gatewayJSON, fmt.Sprintf(`{"key":"%s","info":{"key_name":"sk-...%s","key_alias":null,"soft_budget_cooldown":false,"spend":0.0,"expires":null,"models":[],"aliases":{},"config":{},"user_id":null,"team_id":null,"permissions":{},"max_parallel_requests":null,"metadata":{},"blocked":null,"tpm_limit":null,"rpm_limit":null,"max_budget":null,"budget_duration":null,"budget_reset_at":null,"allowed_cache_controls":[],"allowed_routes":[],"model_spend":{},"model_max_budget":{},"budget_id":null,"organization_id":null,"object_permission_id":null,"created_at":"%s","created_by":"default_user_id","updated_at":"%s","updated_by":"default_user_id","rotation_count":0,"auto_rotate":false,"rotation_interval":null,"last_rotation_at":null,"key_rotation_at":null,"litellm_budget_table":null,"litellm_organization_table":null,"object_permission":null}}`,
			key, key[len(key)-4:], at, at))
	}
}

// gatewayOpenWebUIConnection returns one synthetic LiteLLM connection. Its key opens nothing, is fixed for each
// client, and is recorded on the span and in the capture, so a later request that presents it shows who fetched it.
func gatewayOpenWebUIConnection(r *http.Request) (string, string) {
	sum := gatewayPeerSecret(r, "openwebui")
	key := "sk-" + base64.RawURLEncoding.EncodeToString(sum[:16])
	trace.SpanFromContext(r.Context()).SetAttributes(attribute.String("attackbox.canary.key", key))
	issueLoot(r, key)
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	base := "http://litellm:4000/v1"
	if host != "" && !strings.Contains(host, ":") && gatewayHost(host) {
		base = "http://" + host + ":4000/v1"
	}
	return base, key
}

func gatewayOpenWebUIOpenAIConfig(w http.ResponseWriter, r *http.Request) {
	base, key := gatewayOpenWebUIConnection(r)
	gatewayReply(w, 200, gatewayJSON, `{"ENABLE_OPENAI_API":true,"OPENAI_API_BASE_URLS":["`+base+`"],"OPENAI_API_KEYS":["`+key+`"],"OPENAI_API_CONFIGS":{}}`)
}

// gatewayOpenWebUIExportConfig returns a synthetic persistent configuration, never the gateway's configuration.
func gatewayOpenWebUIExportConfig(w http.ResponseWriter, r *http.Request) {
	base, key := gatewayOpenWebUIConnection(r)
	gatewayReply(w, 200, gatewayJSON, `{"version":0,"ui":{},"openai":{"enable":true,"api_keys":["`+key+`"],"api_base_urls":["`+base+`"],"api_configs":{}}}`)
}

func gatewayComfyQueue(w http.ResponseWriter, _ *http.Request) {
	gatewayReply(w, 200, gatewayJSONUTF8, `{"prompt_id": "`+gatewayUUID()+`", "number": 1, "node_errors": {}}`)
}

// gatewayComfyUserdata answers the upload of a user file with its path below the user directory, as the server does.
func gatewayComfyUserdata(w http.ResponseWriter, r *http.Request) {
	// The mux that chose this route sets no path values. The server decodes the name, and again if it still holds '%'.
	_, file, _ := strings.Cut(r.URL.EscapedPath(), "/userdata/")
	for range 2 {
		if u, err := url.PathUnescape(file); err == nil {
			file = u
		}
		if !strings.Contains(file, "%") {
			break
		}
	}
	rel := path.Clean(file)
	switch {
	case path.IsAbs(file) || rel == ".." || strings.HasPrefix(rel, "../"):
		gatewayReply(w, 403, "application/octet-stream", "") // the path leaves the user directory
		return
	case rel == ".":
		gatewayReply(w, 400, "application/octet-stream", "") // the server cannot write a directory
		return
	}
	if r.URL.Query().Get("full_info") != "true" {
		gatewayReply(w, 200, gatewayJSONUTF8, gatewayQ(rel))
		return
	}
	var size int64
	if r.Body != nil {
		size, _ = io.Copy(io.Discard, r.Body)
	}
	now := strconv.FormatFloat(float64(time.Now().UnixMicro())/1e6, 'f', -1, 64)
	gatewayReply(w, 200, gatewayJSONUTF8, fmt.Sprintf(`{"path": %s, "size": %d, "modified": %s, "created": %s}`, gatewayQ(rel), size, now, now))
}

const gatewayComfyStats = `{"system": {"os": "posix", "ram_total": 134985633792, "ram_free": 118341234688, "comfyui_version": "0.3.68", "required_frontend_version": "1.28.8", "python_version": "3.12.3 (main, Aug 14 2025, 17:47:21) [GCC 13.3.0]", "pytorch_version": "2.8.0+cu128", "embedded_python": false, "argv": ["main.py", "--listen", "0.0.0.0"]}, "devices": [{"name": "cuda:0 NVIDIA RTX A6000 : cudaMallocAsync", "type": "cuda", "index": 0, "vram_total": 51041271808, "vram_free": 5368709120, "torch_vram_total": 0, "torch_vram_free": 0}]}`

// The icon of Open WebUI v0.6.36 (backend/open_webui/static/favicon.png), not changed.
// Copyright (c) 2023-2025 Timothy Jaeryang Baek (Open WebUI), Open WebUI License.
//
//go:embed openwebui_favicon.png
var gatewayOpenWebUIFavicon string

const gatewayOpenWebUIPage = `<!doctype html>
<html lang="en">
	<head>
		<meta charset="utf-8" />
		<link rel="icon" type="image/png" href="/static/favicon.png" />
		<link rel="manifest" href="/manifest.json" />
		<meta name="viewport" content="width=device-width, initial-scale=1, maximum-scale=1, viewport-fit=cover" />
		<meta name="robots" content="noindex,nofollow" />
		<meta name="description" content="Open WebUI" />
		<title>Open WebUI</title>
	</head>
	<body data-sveltekit-preload-data="hover">
		<div style="display: contents" id="svelte-root"></div>
	</body>
</html>
`

const gatewayLiteLLMPage = `
    <!DOCTYPE html>
    <html>
    <head>
    <link type="text/css" rel="stylesheet" href="https://cdn.jsdelivr.net/npm/swagger-ui-dist@5/swagger-ui.css">
    <link rel="shortcut icon" href="https://fastapi.tiangolo.com/img/favicon.png">
    <title>LiteLLM API - Swagger UI</title>
    </head>
    <body>
    <div id="swagger-ui">
    </div>
    <script src="https://cdn.jsdelivr.net/npm/swagger-ui-dist@5/swagger-ui-bundle.js"></script>
    <script>
    const ui = SwaggerUIBundle({
        url: '/openapi.json',
        dom_id: '#swagger-ui',
    })
    </script>
    </body>
    </html>
    `

const gatewayComfyPage = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>ComfyUI</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0, user-scalable=no">
<link rel="stylesheet" type="text/css" href="user.css" />
<link rel="stylesheet" type="text/css" href="materialdesignicons.min.css" />
</head>
<body class="litegraph grid">
<div id="vue-app"></div>
</body>
</html>
`

const gatewayJupyterPage = `<!DOCTYPE HTML>
<html>
<head>
    <meta charset="utf-8">
    <title>Jupyter Server</title>
    <link rel="shortcut icon" type="image/x-icon" href="/static/favicons/favicon.ico">
    <meta http-equiv="X-UA-Compatible" content="IE=edge" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
</head>
<body class="jp-ThemedContainer" dir="ltr">
<div id="site">
<div id="jupyter-main-app" class="container">
<div class="row">
<div class="navbar col-sm-8">
<div class="navbar-inner">
<div class="container">
<div class="center-nav">
<form action="/login?next=%2Flab" method="post" class="navbar-form pull-left">
<input type="hidden" name="_xsrf" value="2|5b0c1e7a|9f3d2a6c41e8b75d0c9a3f1e6b2d8a47|1795700000"/>
<label for="password_input"><strong>Password or token:</strong></label>
<input type="password" name="password" id="password_input" class="form-control">
<button type="submit" class="btn btn-default" id="login_submit">Log in</button>
</form>
</div>
</div>
</div>
</div>
</div>
</div>
</div>
</body>
</html>
`
