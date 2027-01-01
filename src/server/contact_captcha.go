package server

import (
	"context"
	cryptorand "crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/apimgr/dict/src/common/i18n"
)

type simpleCaptchaDescriptor struct {
	ID        string
	Question  string
	ExpiresAt time.Time
}

func (s *Server) issueSimpleCaptcha(ctx context.Context, language string) (simpleCaptchaDescriptor, error) {
	if ctx == nil {
		return simpleCaptchaDescriptor{}, errors.New("captcha context is required")
	}
	s.rateLimiter.mu.Lock()
	store := s.rateLimiter.store
	s.rateLimiter.mu.Unlock()
	if store == nil {
		return simpleCaptchaDescriptor{}, errors.New("captcha storage is unavailable")
	}

	idBytes := make([]byte, 16)
	if _, err := cryptorand.Read(idBytes); err != nil {
		return simpleCaptchaDescriptor{}, fmt.Errorf("generate captcha challenge id: %w", err)
	}
	left, err := captchaOperand()
	if err != nil {
		return simpleCaptchaDescriptor{}, err
	}
	right, err := captchaOperand()
	if err != nil {
		return simpleCaptchaDescriptor{}, err
	}
	operatorIndex, err := cryptorand.Int(cryptorand.Reader, big.NewInt(2))
	if err != nil {
		return simpleCaptchaDescriptor{}, fmt.Errorf("select captcha operation: %w", err)
	}
	answer := left + right
	key := "captcha.simple.addition"
	if operatorIndex.Int64() == 1 {
		if left < right {
			left, right = right, left
		}
		answer = left - right
		key = "captcha.simple.subtraction"
	}
	question := i18n.Format(language, key, map[string]any{"left": left, "right": right})
	if strings.ContainsAny(question, "<>\x00\r\n") {
		return simpleCaptchaDescriptor{}, errors.New("captcha translation contains invalid characters")
	}
	expiresAt := time.Now().UTC().Add(10 * time.Minute)
	id := hex.EncodeToString(idBytes)
	if err := store.CreateCaptchaChallenge(ctx, id, fmt.Sprintf("%d", answer), expiresAt.Unix()); err != nil {
		return simpleCaptchaDescriptor{}, fmt.Errorf("store captcha challenge: %w", err)
	}
	return simpleCaptchaDescriptor{ID: id, Question: question, ExpiresAt: expiresAt}, nil
}

func captchaOperand() (int64, error) {
	value, err := cryptorand.Int(cryptorand.Reader, big.NewInt(20))
	if err != nil {
		return 0, fmt.Errorf("generate captcha operand: %w", err)
	}
	return value.Int64() + 1, nil
}

func (s *Server) contactCaptchaProvider(r *http.Request) (string, string) {
	settings := s.currentPageSettings()
	if s.isOverlayRequest(r) {
		return "simple", ""
	}
	if settings.ContactCaptcha != "recaptcha" && settings.ContactCaptcha != "hcaptcha" {
		return "simple", ""
	}
	return settings.ContactCaptcha, settings.ContactCaptchaSiteKey
}

func (s *Server) verifyContactCaptcha(r *http.Request, values map[string]string) (bool, error) {
	provider, _ := s.contactCaptchaProvider(r)
	proofNames := []string{"captcha_response", "g-recaptcha-response", "h-captcha-response"}
	proofCount := 0
	for _, name := range proofNames {
		if values[name] != "" {
			proofCount++
		}
	}
	if proofCount > 1 {
		return false, nil
	}
	providerResponse := ""
	switch provider {
	case "recaptcha":
		providerResponse = values["g-recaptcha-response"]
	case "hcaptcha":
		providerResponse = values["h-captcha-response"]
	}
	if provider != "simple" && proofCount == 1 {
		if providerResponse == "" {
			providerResponse = values["captcha_response"]
		}
		if len(providerResponse) > 8192 || providerResponse == "" {
			return false, nil
		}
		settings := s.currentPageSettings()
		endpoint := "https://www.google.com/recaptcha/api/siteverify"
		if provider == "hcaptcha" {
			endpoint = "https://api.hcaptcha.com/siteverify"
		}
		clientIP := requestClientIP(r, s.currentCORSSettings())
		valid, err := verifyCaptchaProvider(r.Context(), endpoint, settings.ContactCaptchaSecretKey, providerResponse, clientIP)
		return valid, err
	}
	if proofCount != 0 {
		return false, nil
	}
	s.rateLimiter.mu.Lock()
	store := s.rateLimiter.store
	s.rateLimiter.mu.Unlock()
	if store == nil {
		return false, errors.New("captcha storage is unavailable")
	}
	valid, err := store.ConsumeCaptchaChallenge(r.Context(), values["captcha_id"], values["captcha_answer"], time.Now().Unix())
	return valid, err
}

func verifyCaptchaProvider(ctx context.Context, endpoint, secret, token, clientIP string) (bool, error) {
	if len(token) == 0 || len(token) > 8192 || secret == "" {
		return false, nil
	}
	form := url.Values{"secret": {secret}, "response": {token}}
	if clientIP != "" && clientIP != "unknown" {
		form.Set("remoteip", clientIP)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return false, errors.New("captcha provider request failed")
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	client := &http.Client{
		Timeout: 5 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	response, err := client.Do(request)
	if err != nil {
		return false, errors.New("captcha provider is unavailable")
	}
	defer func() {
		_ = response.Body.Close()
	}()
	if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		return false, errors.New("captcha provider is unavailable")
	}
	var result struct {
		Success bool `json:"success"`
	}
	decoder := json.NewDecoder(io.LimitReader(response.Body, 64<<10))
	if err := decoder.Decode(&result); err != nil {
		return false, errors.New("captcha provider returned an invalid response")
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return false, errors.New("captcha provider returned an invalid response")
	}
	return result.Success, nil
}
