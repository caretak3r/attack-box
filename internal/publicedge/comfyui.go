// ComfyUI v0.3.68 persona endpoints.
// The object catalog derives from GPL-3.0 ComfyUI.

package publicedge

import (
	"bytes"
	"compress/gzip"
	_ "embed"
	"encoding/json"
	"io"
	"net/http"
	"strings"
)

// Recorded ComfyUI v0.3.68 /object_info; the upstream description and tooltip text (GPL-3.0) is removed.
//
//go:embed comfy_object_info.json.gz
var comfyObjectInfoGZ []byte

var comfyObjectInfo string
var comfyNodeCatalog map[string]json.RawMessage

func init() {
	r, err := gzip.NewReader(bytes.NewReader(comfyObjectInfoGZ))
	if err != nil {
		panic(err)
	}
	data, err := io.ReadAll(r)
	r.Close()
	if err != nil {
		panic(err)
	}
	comfyObjectInfo = string(data)
	if err := json.Unmarshal(data, &comfyNodeCatalog); err != nil {
		panic(err)
	}
}

func gatewayComfyObjectInfo(w http.ResponseWriter, r *http.Request) {
	class := r.PathValue("class")
	if class == "" {
		gatewayReply(w, 200, gatewayJSONUTF8, comfyObjectInfo)
		return
	}
	raw, ok := comfyNodeCatalog[class]
	if !ok {
		gatewayReply(w, 200, gatewayJSONUTF8, "{}")
		return
	}
	body := "{" + gatewayQ(class) + ": " + string(raw) + "}"
	gatewayReply(w, 200, gatewayJSONUTF8, body)
}

func gatewayComfyPrompt(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 10<<20))
	var prompt map[string]any
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	if err := dec.Decode(&prompt); err != nil {
		w.WriteHeader(500)
		return
	}
	promptNodes, ok := prompt["prompt"]
	if !ok {
		err := `{"error": {"type": "no_prompt", "message": "prompt is required", "details": "", "extra_info": {}}, "node_errors": {}}`
		gatewayReply(w, 400, gatewayJSONUTF8, err)
		return
	}
	nodes, ok := promptNodes.(map[string]any)
	if !ok {
		w.WriteHeader(500)
		return
	}
	var hasOutput bool
	for nodeID, nodeVal := range nodes {
		node, ok := nodeVal.(map[string]any)
		if !ok {
			err := `{"error": {"type": "invalid_prompt", "message": "Cannot execute because a node is missing the class_type property.", "details": "Node ID '#` + nodeID + `'", "extra_info": {}}, "node_errors": {}}`
			gatewayReply(w, 400, gatewayJSONUTF8, err)
			return
		}
		classType, ok := node["class_type"]
		if !ok {
			err := `{"error": {"type": "invalid_prompt", "message": "Cannot execute because a node is missing the class_type property.", "details": "Node ID '#` + nodeID + `'", "extra_info": {}}, "node_errors": {}}`
			gatewayReply(w, 400, gatewayJSONUTF8, err)
			return
		}
		classStr, ok := classType.(string)
		if !ok {
			err := `{"error": {"type": "invalid_prompt", "message": "Cannot execute because node ` + nodeID + ` does not exist.", "details": "Node ID '#` + nodeID + `'", "extra_info": {}}, "node_errors": {}}`
			gatewayReply(w, 400, gatewayJSONUTF8, err)
			return
		}
		raw, exists := comfyNodeCatalog[classStr]
		if !exists {
			err := `{"error": {"type": "invalid_prompt", "message": "Cannot execute because node ` + classStr + ` does not exist.", "details": "Node ID '#` + nodeID + `'", "extra_info": {}}, "node_errors": {}}`
			gatewayReply(w, 400, gatewayJSONUTF8, err)
			return
		}
		var nodeInfo map[string]any
		if json.Unmarshal(raw, &nodeInfo) == nil {
			if isOutput, ok := nodeInfo["output_node"].(bool); ok && isOutput {
				hasOutput = true
			}
		}
	}
	if !hasOutput {
		err := `{"error": {"type": "prompt_no_outputs", "message": "Prompt has no outputs", "details": "", "extra_info": {}}, "node_errors": {}}`
		gatewayReply(w, 400, gatewayJSONUTF8, err)
		return
	}
	gatewayComfyQueue(w, r)
}

func gatewayComfyHistory(w http.ResponseWriter, _ *http.Request) {
	gatewayReply(w, 200, gatewayJSONUTF8, "{}")
}

func gatewayComfyView(w http.ResponseWriter, r *http.Request) {
	filename := r.URL.Query().Get("filename")
	subfolder := r.URL.Query().Get("subfolder")
	if filename == "" || filename[0] == '/' || strings.Contains(filename, "..") {
		gatewayReply(w, 400, "application/octet-stream", "")
		return
	}
	if strings.Contains(subfolder, "..") {
		gatewayReply(w, 403, "application/octet-stream", "")
		return
	}
	gatewayReply(w, 404, "application/octet-stream", "")
}

var comfyModelFolders = map[string]bool{
	"checkpoints": true, "configs": true, "loras": true, "vae": true,
	"text_encoders": true, "diffusion_models": true, "clip_vision": true,
	"style_models": true, "embeddings": true, "diffusers": true,
	"vae_approx": true, "controlnet": true, "gligen": true,
	"upscale_models": true, "custom_nodes": true, "hypernetworks": true,
	"photomaker": true, "classifiers": true, "model_patches": true,
	"audio_encoders": true,
}

func gatewayComfyModels(w http.ResponseWriter, _ *http.Request) {
	models := `["checkpoints", "configs", "loras", "vae", "text_encoders", "diffusion_models", "clip_vision", "style_models", "embeddings", "diffusers", "vae_approx", "controlnet", "gligen", "upscale_models", "custom_nodes", "hypernetworks", "photomaker", "classifiers", "model_patches", "audio_encoders"]`
	gatewayReply(w, 200, gatewayJSONUTF8, models)
}

func gatewayComfyModelsType(w http.ResponseWriter, r *http.Request) {
	modelType := r.PathValue("type")
	if !comfyModelFolders[modelType] {
		w.WriteHeader(404)
		return
	}
	gatewayReply(w, 200, gatewayJSONUTF8, "[]")
}
