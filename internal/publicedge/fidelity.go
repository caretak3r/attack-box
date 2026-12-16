package publicedge

import (
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// gatewayVLLMModels lists the one model that vLLM serves, in the v0.10.2 format: the time and the permission ID change on each request.
func gatewayVLLMModels(w http.ResponseWriter, _ *http.Request) {
	var id [16]byte
	_, _ = rand.Read(id[:])
	now := strconv.FormatInt(time.Now().Unix(), 10)
	gatewayReply(w, 200, gatewayJSON, `{"object":"list","data":[{"id":"`+gatewayModel+`","object":"model","created":`+now+`,"owned_by":"vllm","root":"`+gatewayModel+
		`","parent":null,"max_model_len":8192,"permission":[{"id":"modelperm-`+hex.EncodeToString(id[:])+`","object":"model_permission","created":`+now+
		`,"allow_create_engine":false,"allow_sampling":true,"allow_logprobs":true,"allow_search_indices":false,"allow_view":true,"allow_fine_tuning":false,"organization":"*","group":null,"is_blocking":false}]}]}`)
}

// gatewayLlamaCppProps answers with the persona's model and plausible configuration.
func gatewayLlamaCppProps(w http.ResponseWriter, r *http.Request) {
	model := requestPersona(r).owner
	if model == "" {
		model = gatewayModel
	}
	gatewayReply(w, 200, gatewayJSONUTF8, `{"build_info":"b12855-9a278b02b","model_path":"/models/`+model+`/model.gguf","total_slots":1,"chat_template":"{{- bos_token }}\n{{- 'You are a helpful assistant' }}\n\n{{- messages[0].content }}\n{{- eos_token }}","default_generation_settings":{"params":{"seed":4294967295,"temperature":0.8,"dynatemp_range":0.0,"dynatemp_exponent":1.0,"top_k":40,"top_p":0.95,"min_p":0.05,"n_predict":-1,"n_keep":0,"stream":false},"n_ctx":2048},"bos_token":"<s>","eos_token":"</s>","model_alias":"`+model+`","is_sleeping":false,"endpoint_metrics":false,"endpoint_props":true,"endpoint_slots":true}`)
}

// gatewayLlamaCppModels answers with the persona's model in both OpenAI and Ollama formats.
func gatewayLlamaCppModels(w http.ResponseWriter, r *http.Request) {
	model := requestPersona(r).owner
	if model == "" {
		model = gatewayModel
	}
	gatewayReply(w, 200, gatewayJSONUTF8, `{"object":"list","data":[{"id":"`+model+`","aliases":["`+model+`"],"tags":[],"object":"model","architecture":{"input_modalities":["text"],"output_modalities":["text"]},"created":1796010286,"owned_by":"llamacpp","meta":{"vocab_type":1,"n_vocab":8192,"n_ctx":2048,"n_ctx_train":2048,"n_embd":512,"n_params":1500000,"size":6000000,"ftype":"Q4_K_M"}}],"models":[{"name":"`+model+`","model":"`+model+`","modified_at":"","size":"","digest":"","type":"model","description":"","tags":[""],"capabilities":["completion"],"parameters":"","details":{"parent_model":"","format":"gguf","family":"","families":[""],"parameter_size":"","quantization_level":""}}]}`)
}

// gatewayLlamaCppOptions answers the CORS preflight with llama.cpp headers.
func gatewayLlamaCppOptions(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Access-Control-Allow-Credentials", "true")
	w.Header().Set("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "*")
	w.WriteHeader(200)
}

// gatewayVLLMMetrics answers with static Prometheus metrics matching vLLM v0.10.2.
func gatewayVLLMMetrics(w http.ResponseWriter, _ *http.Request) {
	model := gatewayModel
	metrics := `# HELP vllm:request_success_total Count of successfully processed requests.
# TYPE vllm:request_success_total counter
vllm:request_success_total{engine="0",finished_reason="stop",model_name="` + model + `"} 42
# HELP vllm:time_to_first_token_seconds Histogram of time to first token in seconds.
# TYPE vllm:time_to_first_token_seconds histogram
vllm:time_to_first_token_seconds_bucket{engine="0",model_name="` + model + `",le="0.001"} 1
vllm:time_to_first_token_seconds_bucket{engine="0",model_name="` + model + `",le="0.005"} 2
vllm:time_to_first_token_seconds_bucket{engine="0",model_name="` + model + `",le="0.01"} 5
vllm:time_to_first_token_seconds_bucket{engine="0",model_name="` + model + `",le="0.02"} 8
vllm:time_to_first_token_seconds_bucket{engine="0",model_name="` + model + `",le="0.04"} 15
vllm:time_to_first_token_seconds_bucket{engine="0",model_name="` + model + `",le="0.06"} 22
vllm:time_to_first_token_seconds_bucket{engine="0",model_name="` + model + `",le="0.08"} 28
vllm:time_to_first_token_seconds_bucket{engine="0",model_name="` + model + `",le="0.1"} 32
vllm:time_to_first_token_seconds_bucket{engine="0",model_name="` + model + `",le="0.25"} 38
vllm:time_to_first_token_seconds_bucket{engine="0",model_name="` + model + `",le="0.5"} 40
vllm:time_to_first_token_seconds_bucket{engine="0",model_name="` + model + `",le="0.75"} 41
vllm:time_to_first_token_seconds_bucket{engine="0",model_name="` + model + `",le="1.0"} 41
vllm:time_to_first_token_seconds_bucket{engine="0",model_name="` + model + `",le="2.5"} 42
vllm:time_to_first_token_seconds_bucket{engine="0",model_name="` + model + `",le="5.0"} 42
vllm:time_to_first_token_seconds_bucket{engine="0",model_name="` + model + `",le="7.5"} 42
vllm:time_to_first_token_seconds_bucket{engine="0",model_name="` + model + `",le="10.0"} 42
vllm:time_to_first_token_seconds_bucket{engine="0",model_name="` + model + `",le="+Inf"} 42
vllm:time_to_first_token_seconds_sum{engine="0",model_name="` + model + `"} 1.247
vllm:time_to_first_token_seconds_count{engine="0",model_name="` + model + `"} 42
# HELP vllm:time_per_output_token_seconds Histogram of time per output token in seconds.
# TYPE vllm:time_per_output_token_seconds histogram
vllm:time_per_output_token_seconds_bucket{engine="0",model_name="` + model + `",le="0.01"} 180
vllm:time_per_output_token_seconds_bucket{engine="0",model_name="` + model + `",le="0.025"} 410
vllm:time_per_output_token_seconds_bucket{engine="0",model_name="` + model + `",le="0.05"} 520
vllm:time_per_output_token_seconds_bucket{engine="0",model_name="` + model + `",le="0.075"} 528
vllm:time_per_output_token_seconds_bucket{engine="0",model_name="` + model + `",le="0.1"} 530
vllm:time_per_output_token_seconds_bucket{engine="0",model_name="` + model + `",le="0.15"} 531
vllm:time_per_output_token_seconds_bucket{engine="0",model_name="` + model + `",le="0.2"} 532
vllm:time_per_output_token_seconds_bucket{engine="0",model_name="` + model + `",le="0.3"} 532
vllm:time_per_output_token_seconds_bucket{engine="0",model_name="` + model + `",le="0.4"} 532
vllm:time_per_output_token_seconds_bucket{engine="0",model_name="` + model + `",le="0.5"} 532
vllm:time_per_output_token_seconds_bucket{engine="0",model_name="` + model + `",le="0.75"} 532
vllm:time_per_output_token_seconds_bucket{engine="0",model_name="` + model + `",le="1.0"} 532
vllm:time_per_output_token_seconds_bucket{engine="0",model_name="` + model + `",le="+Inf"} 532
vllm:time_per_output_token_seconds_sum{engine="0",model_name="` + model + `"} 7.983
vllm:time_per_output_token_seconds_count{engine="0",model_name="` + model + `"} 532
# HELP vllm:prompt_tokens_total Number of prefill tokens processed.
# TYPE vllm:prompt_tokens_total counter
vllm:prompt_tokens_total{engine="0",model_name="` + model + `"} 3247
# HELP vllm:generation_tokens_total Number of generation tokens processed.
# TYPE vllm:generation_tokens_total counter
vllm:generation_tokens_total{engine="0",model_name="` + model + `"} 5320
# HELP vllm:num_requests_running Number of requests currently being processed.
# TYPE vllm:num_requests_running gauge
vllm:num_requests_running{engine="0",model_name="` + model + `"} 0
# HELP vllm:num_requests_waiting Number of requests waiting to be processed.
# TYPE vllm:num_requests_waiting gauge
vllm:num_requests_waiting{engine="0",model_name="` + model + `"} 0
`
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.WriteHeader(200)
	w.Write([]byte(metrics))
}

// gatewayOpenWebUISPA answers like Open WebUI's SPAStaticFiles: unknown GET/HEAD (not .js) gets index.html.
func gatewayOpenWebUISPA(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/openai/") {
		if source, _, _ := gatewayCredential(r); source == "" {
			requestPersona(r).noKey(w, r)
		} else {
			gatewayReply(w, 404, gatewayJSON, `{"detail":"Not Found"}`)
		}
		return
	}
	if strings.HasPrefix(r.URL.Path, "/static/") {
		gatewayReply(w, 404, gatewayJSON, `{"detail":"Not Found"}`)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		gatewayReply(w, 405, gatewayJSON, `{"detail":"Method Not Allowed"}`)
		return
	}
	if strings.HasSuffix(r.URL.Path, ".js") {
		gatewayReply(w, 404, gatewayJSON, `{"detail":"Not Found"}`)
	} else {
		gatewayReply(w, 200, gatewayHTML, gatewayOpenWebUIPage)
	}
}

func init() {
	p := gatewayPersonas[8080]
	p.paths["/props"] = gatewayLlamaCppProps
	p.routes = gatewayRoutes(map[string]http.HandlerFunc{"OPTIONS /": gatewayLlamaCppOptions})
	p.notAllowed = gatewayLlamaCppOptions
	gatewayPersonas[8080] = p

	v := gatewayPersonas[8000]
	v.paths["/metrics"] = gatewayVLLMMetrics
	gatewayPersonas[8000] = v

	o := gatewayPersonas[3000]
	o.notFound = gatewayOpenWebUISPA
	gatewayPersonas[3000] = o
}
