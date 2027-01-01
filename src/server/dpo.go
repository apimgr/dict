package server

import (
	"net/http"

	"github.com/apimgr/dict/src/common/i18n"
	"github.com/graphql-go/graphql"
)

type dpoResponse struct {
	Name       string  `json:"name"`
	Email      string  `json:"email"`
	PrivacyURL *string `json:"privacy_url"`
}

func (s *Server) dpoData(r *http.Request) dpoResponse {
	settings := s.currentPageSettings()
	email := settings.ContactDPOEmail
	if email == "" {
		email = settings.ContactEmail
	}
	privacyURL, resolved := s.BuildAbsoluteURL(r, "/server/privacy")
	data := dpoResponse{Name: settings.ContactDPOName, Email: email}
	if resolved {
		data.PrivacyURL = &privacyURL
	}
	return data
}

func (s *Server) dpoAPI(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": s.dpoData(r)})
}

func (s *Server) dpoPage(w http.ResponseWriter, r *http.Request) {
	locale := i18n.Resolve(r)
	data := s.dpoData(r)
	links := []pageLink{{Label: locale.Messages["privacy.title"], URL: "/server/privacy"}}
	if data.Email != "" {
		links = append(links, pageLink{Label: data.Email, URL: "mailto:" + data.Email})
	} else {
		links = append(links, pageLink{Label: locale.Messages["contact.security.link"], URL: "/server/security"})
	}
	content := pageContent{Page: "dpo", Title: locale.Messages["privacy.title"], Sections: []pageSection{{Paragraphs: nonEmptyParagraphs(data.Name), Links: links}}, Sources: []pageSource{}}
	s.render(w, r, pageData{Page: "dpo", Title: "privacy.title", PublicPage: content})
}

func nonEmptyParagraphs(value string) []string {
	if value == "" {
		return []string{}
	}
	return []string{value}
}

func (s *Server) resolveDPO(params graphql.ResolveParams) (interface{}, error) {
	request, ok := params.Context.Value(graphRequestKey{}).(*http.Request)
	if !ok {
		return nil, graphExecutionError{code: "SERVER_ERROR", status: http.StatusInternalServerError, message: "request context unavailable"}
	}
	data := s.dpoData(request)
	return map[string]any{"name": data.Name, "email": data.Email, "privacyUrl": data.PrivacyURL}, nil
}
