package main

import (
	"errors"
	"net/http"

	"attackcanvas/internal/ai"
	"attackcanvas/internal/insight"
)

// AIPreview is what the consent dialog shows before anything is sent.
type AIPreview struct {
	Provider    string `json:"provider"`
	Model       string `json:"model"`
	Destination string `json:"destination"`
	Brief       string `json:"brief"`
	Digest      string `json:"digest"`
}

func (a *App) aiBrief() (ai.Settings, ai.Brief, error) {
	cfg := a.GetConfig()
	s, err := ai.Settings{Provider: cfg.AIProvider, Key: cfg.AIKey, Model: cfg.AIModel, LocalURL: cfg.AILocalURL}.Validate()
	if err != nil {
		return s, ai.Brief{}, err
	}
	d, _ := a.currentAnnotated()
	b := ai.NewBrief(insight.Findings(d))
	if b.Empty() {
		return s, b, errors.New("открытых находок нет — обобщать нечего")
	}
	return s, b, nil
}

func (a *App) registerAIRoutes(mux *http.ServeMux) {
	// The preview sends nothing.
	mux.HandleFunc("GET /api/ai", func(w http.ResponseWriter, r *http.Request) {
		s, b, err := a.aiBrief()
		if err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, AIPreview{Provider: s.Provider, Model: s.Model, Destination: s.Destination(), Brief: b.Text, Digest: b.Digest()})
	})
	// digest and destination come from the dialog the user agreed to: if the
	// scan or the settings changed since, they have not agreed to this request.
	mux.HandleFunc("POST /api/ai", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Digest      string `json:"digest"`
			Destination string `json:"destination"`
			Model       string `json:"model"`
		}
		if !readJSON(w, r, &req) {
			return
		}
		s, b, err := a.aiBrief()
		if err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		if req.Digest != b.Digest() || req.Destination != s.Destination() || req.Model != s.Model {
			writeErr(w, http.StatusConflict, errors.New("данные изменились — просмотрите запрос ещё раз"))
			return
		}
		text, err := ai.Summarize(r.Context(), s, b, requestLang(r))
		if err != nil {
			writeErr(w, http.StatusBadGateway, err)
			return
		}
		writeJSON(w, map[string]string{"text": text})
	})
}
