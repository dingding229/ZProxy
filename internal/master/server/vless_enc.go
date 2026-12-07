package server

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"zproxy/internal/master/subscription"
)

// generateVLESSEncKeypair generates a server decryption string and its matching
// client encryption string in Xray's `xray vlessenc` format (pure Go, no external binary).
// Supported modes: "x25519" (default) and "mlkem768" (post-quantum).
func generateVLESSEncKeypair(mode string) (decryption, encryption string, err error) {
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode == "" {
		mode = "x25519"
	}
	switch mode {
	case "x25519":
		priv, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return "", "", fmt.Errorf("generate x25519 key: %w", err)
		}
		serverKey := base64.RawURLEncoding.EncodeToString(priv.Bytes())
		clientKey := base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes())
		return "mlkem768x25519plus.native.600s." + serverKey,
			"mlkem768x25519plus.native.0rtt." + clientKey, nil

	case "mlkem768":
		dk, err := mlkem.GenerateKey768()
		if err != nil {
			return "", "", fmt.Errorf("generate mlkem768 key: %w", err)
		}
		serverKey := base64.RawURLEncoding.EncodeToString(dk.Bytes())
		clientKey := base64.RawURLEncoding.EncodeToString(dk.EncapsulationKey().Bytes())
		return "mlkem768x25519plus.native.600s." + serverKey,
			"mlkem768x25519plus.native.0rtt." + clientKey, nil

	default:
		return "", "", fmt.Errorf("unsupported vless-enc mode %q: must be x25519 or mlkem768", mode)
	}
}

// DeriveVLESSEncryption validates an Xray VLESS Encryption server decryption string
// and derives the corresponding client encryption string for subscriptions.
func DeriveVLESSEncryption(decryption string) (string, error) {
	return subscription.DeriveVLESSEncryption(decryption)
}

func (s *Server) handleVLESSEncKeypair(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Mode string `json:"mode"`
	}
	if r.Body != nil {
		if err := decodeJSON(r, &req); err != nil && !errors.Is(err, io.EOF) {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
			return
		}
	}
	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode == "" {
		mode = "x25519"
	}
	dec, enc, err := generateVLESSEncKeypair(mode)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"mode":       mode,
		"decryption": dec,
		"encryption": enc,
	})
}
