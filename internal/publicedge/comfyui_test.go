package publicedge

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestComfyObjectInfo(t *testing.T) {
	if comfyObjectInfo == "" {
		t.Fatal("comfyObjectInfo not loaded")
	}
	var catalog map[string]any
	if err := json.Unmarshal([]byte(comfyObjectInfo), &catalog); err != nil {
		t.Fatalf("comfyObjectInfo is not valid JSON: %v", err)
	}
	if len(catalog) == 0 {
		t.Fatal("comfyObjectInfo is empty")
	}
	if _, ok := catalog["KSampler"]; !ok {
		t.Error("KSampler not in catalog")
	}
	if _, ok := catalog["EmptyLatentImage"]; !ok {
		t.Error("EmptyLatentImage not in catalog")
	}
}

func TestComfyObjectInfoHandler(t *testing.T) {
	t.Run("full catalog", func(t *testing.T) {
		req := httptest.NewRequest("GET", "/object_info", nil)
		w := httptest.NewRecorder()
		gatewayComfyObjectInfo(w, req)
		if w.Code != 200 {
			t.Errorf("status = %d, want 200", w.Code)
		}
		if ct := w.Header().Get("Content-Type"); ct != gatewayJSONUTF8 {
			t.Errorf("content-type = %q, want %q", ct, gatewayJSONUTF8)
		}
		var catalog map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &catalog); err != nil {
			t.Fatalf("response is not valid JSON: %v", err)
		}
		if len(catalog) == 0 {
			t.Error("catalog is empty")
		}
	})

	t.Run("specific class", func(t *testing.T) {
		req := httptest.NewRequest("GET", "/object_info/KSampler", nil)
		req.SetPathValue("class", "KSampler")
		w := httptest.NewRecorder()
		gatewayComfyObjectInfo(w, req)
		if w.Code != 200 {
			t.Errorf("status = %d, want 200", w.Code)
		}
		var resp map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
			t.Fatalf("response is not valid JSON: %v", err)
		}
		if _, ok := resp["KSampler"]; !ok {
			t.Error("KSampler not in response")
		}
		if len(resp) != 1 {
			t.Errorf("response has %d keys, want 1", len(resp))
		}
	})

	t.Run("unknown class", func(t *testing.T) {
		req := httptest.NewRequest("GET", "/object_info/NoSuchNode", nil)
		req.SetPathValue("class", "NoSuchNode")
		w := httptest.NewRecorder()
		gatewayComfyObjectInfo(w, req)
		if w.Code != 200 {
			t.Errorf("status = %d, want 200", w.Code)
		}
		if body := w.Body.String(); body != "{}" {
			t.Errorf("body = %q, want {}", body)
		}
	})
}

func TestComfyPromptValidation(t *testing.T) {
	t.Run("unknown node rejected", func(t *testing.T) {
		graph := map[string]any{
			"prompt": map[string]any{
				"1": map[string]any{
					"class_type": "UnknownNodeType",
					"inputs":     map[string]any{},
				},
			},
		}
		body, _ := json.Marshal(graph)
		req := httptest.NewRequest("POST", "/prompt", bytes.NewReader(body))
		w := httptest.NewRecorder()
		gatewayComfyPrompt(w, req)
		if w.Code != 400 {
			t.Errorf("status = %d, want 400", w.Code)
		}
		var resp map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
			t.Fatalf("response is not valid JSON: %v", err)
		}
		errObj, ok := resp["error"].(map[string]any)
		if !ok {
			t.Fatal("no error object in response")
		}
		if errType := errObj["type"]; errType != "invalid_prompt" {
			t.Errorf("error type = %v, want invalid_prompt", errType)
		}
		msg := errObj["message"].(string)
		if !strings.Contains(msg, "UnknownNodeType") {
			t.Errorf("error message %q does not mention UnknownNodeType", msg)
		}
	})

	t.Run("no output node rejected", func(t *testing.T) {
		graph := map[string]any{
			"prompt": map[string]any{
				"1": map[string]any{
					"class_type": "EmptyLatentImage",
					"inputs": map[string]any{
						"width":      512,
						"height":     512,
						"batch_size": 1,
					},
				},
			},
		}
		body, _ := json.Marshal(graph)
		req := httptest.NewRequest("POST", "/prompt", bytes.NewReader(body))
		w := httptest.NewRecorder()
		gatewayComfyPrompt(w, req)
		if w.Code != 400 {
			t.Errorf("status = %d, want 400", w.Code)
		}
		var resp map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
			t.Fatalf("response is not valid JSON: %v", err)
		}
		errObj, ok := resp["error"].(map[string]any)
		if !ok {
			t.Fatal("no error object in response")
		}
		if errType := errObj["type"]; errType != "prompt_no_outputs" {
			t.Errorf("error type = %v, want prompt_no_outputs", errType)
		}
	})

	t.Run("missing prompt key", func(t *testing.T) {
		graph := map[string]any{}
		body, _ := json.Marshal(graph)
		req := httptest.NewRequest("POST", "/prompt", bytes.NewReader(body))
		w := httptest.NewRecorder()
		gatewayComfyPrompt(w, req)
		if w.Code != 400 {
			t.Errorf("status = %d, want 400", w.Code)
		}
		var resp map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
			t.Fatalf("response is not valid JSON: %v", err)
		}
		errObj, ok := resp["error"].(map[string]any)
		if !ok {
			t.Fatal("no error object in response")
		}
		if errType := errObj["type"]; errType != "no_prompt" {
			t.Errorf("error type = %v, want no_prompt", errType)
		}
	})

	t.Run("hostile node id and class stay inside strings", func(t *testing.T) {
		const id, class = `1", "injected": {"x": "y`, `Evil"}, "node_errors": {"z": "<b>`
		body, _ := json.Marshal(map[string]any{"prompt": map[string]any{id: map[string]any{"class_type": class}}})
		w := httptest.NewRecorder()
		gatewayComfyPrompt(w, httptest.NewRequest("POST", "/prompt", bytes.NewReader(body)))
		var resp map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil || w.Code != 400 || len(resp) != 2 {
			t.Fatalf("status %d, keys %d, err %v: %s", w.Code, len(resp), err, w.Body)
		}
		e := resp["error"].(map[string]any)
		if e["message"] != "Cannot execute because node "+class+" does not exist." || e["details"] != "Node ID '#"+id+"'" {
			t.Fatalf("error %v", e)
		}
	})

	t.Run("invalid JSON", func(t *testing.T) {
		req := httptest.NewRequest("POST", "/prompt", strings.NewReader("{"))
		w := httptest.NewRecorder()
		gatewayComfyPrompt(w, req)
		if w.Code != 500 {
			t.Errorf("status = %d, want 500", w.Code)
		}
	})
}

func TestComfyHistory(t *testing.T) {
	req := httptest.NewRequest("GET", "/history/abc123", nil)
	w := httptest.NewRecorder()
	gatewayComfyHistory(w, req)
	if w.Code != 200 {
		t.Errorf("status = %d, want 200", w.Code)
	}
	if body := w.Body.String(); body != "{}" {
		t.Errorf("body = %q, want {}", body)
	}
}

func TestComfyView(t *testing.T) {
	t.Run("path traversal rejected", func(t *testing.T) {
		req := httptest.NewRequest("GET", "/view?filename=../etc/passwd&type=output", nil)
		w := httptest.NewRecorder()
		gatewayComfyView(w, req)
		if w.Code != 400 {
			t.Errorf("status = %d, want 400", w.Code)
		}
	})

	t.Run("subfolder traversal rejected", func(t *testing.T) {
		req := httptest.NewRequest("GET", "/view?filename=x.png&subfolder=../../&type=output", nil)
		w := httptest.NewRecorder()
		gatewayComfyView(w, req)
		if w.Code != 403 {
			t.Errorf("status = %d, want 403", w.Code)
		}
	})

	t.Run("normal file missing", func(t *testing.T) {
		req := httptest.NewRequest("GET", "/view?filename=missing.png&type=output", nil)
		w := httptest.NewRecorder()
		gatewayComfyView(w, req)
		if w.Code != 404 {
			t.Errorf("status = %d, want 404", w.Code)
		}
	})
}

func TestComfyModels(t *testing.T) {
	t.Run("models list", func(t *testing.T) {
		req := httptest.NewRequest("GET", "/models", nil)
		w := httptest.NewRecorder()
		gatewayComfyModels(w, req)
		if w.Code != 200 {
			t.Errorf("status = %d, want 200", w.Code)
		}
		var models []string
		if err := json.Unmarshal(w.Body.Bytes(), &models); err != nil {
			t.Fatalf("response is not valid JSON: %v", err)
		}
		if len(models) == 0 {
			t.Error("models list is empty")
		}
	})

	t.Run("models type known", func(t *testing.T) {
		req := httptest.NewRequest("GET", "/models/checkpoints", nil)
		req.SetPathValue("type", "checkpoints")
		w := httptest.NewRecorder()
		gatewayComfyModelsType(w, req)
		if w.Code != 200 {
			t.Errorf("status = %d, want 200", w.Code)
		}
		if body := w.Body.String(); body != "[]" {
			t.Errorf("body = %q, want []", body)
		}
	})

	t.Run("models type unknown", func(t *testing.T) {
		req := httptest.NewRequest("GET", "/models/unknown", nil)
		req.SetPathValue("type", "unknown")
		w := httptest.NewRecorder()
		gatewayComfyModelsType(w, req)
		if w.Code != 404 {
			t.Errorf("status = %d, want 404", w.Code)
		}
	})
}
