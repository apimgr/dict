package server

import (
	"encoding/json"
	"net/http"
	"strings"
)

func setCSPHeader(w http.ResponseWriter, r *http.Request, server *Server) {
	settings := server.currentCORSSettings()
	w.Header().Del("Content-Security-Policy")
	w.Header().Del("Content-Security-Policy-Report-Only")
	if !settings.CSPEnabled {
		return
	}
	name := "Content-Security-Policy"
	if strings.EqualFold(settings.CSPMode, "report-only") {
		name = "Content-Security-Policy-Report-Only"
	}
	w.Header().Set(name, server.contentSecurityPolicy(r))
}

func setReportingHeaders(w http.ResponseWriter, r *http.Request, server *Server) {
	if server.isOverlayRequest(r) {
		return
	}
	settings := server.currentCORSSettings()
	defaultURL, defaultOK := server.BuildAbsoluteURL(r, "/api/"+apiVersion+"/server/reports/default")
	nelURL, nelOK := server.BuildAbsoluteURL(r, "/api/"+apiVersion+"/server/reports/nel")
	if (!settings.ReportsEnabled || !defaultOK) && (!settings.NELEnabled || !nelOK) {
		return
	}
	endpoints := make([]string, 0, 2)
	reportTo := make([]map[string]any, 0, 2)
	if settings.ReportsEnabled && defaultOK {
		endpoints = append(endpoints, `default="`+defaultURL+`"`)
		reportTo = append(reportTo, map[string]any{"group": "default", "max_age": 10886400, "endpoints": []map[string]string{{"url": defaultURL}}})
	}
	if settings.NELEnabled && nelOK {
		endpoints = append(endpoints, `nel="`+nelURL+`"`)
		reportTo = append(reportTo, map[string]any{"group": "nel", "max_age": 10886400, "endpoints": []map[string]string{{"url": nelURL}}})
		nelHeader, err := json.Marshal(map[string]any{"report_to": "nel", "max_age": settings.NELMaxAge, "include_subdomains": settings.NELSubdomains, "failure_fraction": settings.NELSampleRate})
		if err == nil {
			w.Header().Set("NEL", string(nelHeader))
		}
	}
	if len(endpoints) > 0 {
		w.Header().Set("Reporting-Endpoints", strings.Join(endpoints, ", "))
	}
	if len(reportTo) > 0 {
		encoded := make([]string, 0, len(reportTo))
		for _, group := range reportTo {
			value, err := json.Marshal(group)
			if err == nil {
				encoded = append(encoded, string(value))
			}
		}
		if len(encoded) > 0 {
			w.Header().Set("Report-To", strings.Join(encoded, ", "))
		}
	}
}
