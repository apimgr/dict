package server

import (
	"net/http"
	"sort"
	"strings"

	"github.com/apimgr/dict/src/dictd"
	"github.com/go-chi/chi/v5"
)

func (s *Server) apiDictionaries(w http.ResponseWriter, r *http.Request) {
	page, limit, start, end, valid := parsePagination(r)
	if !valid {
		apiError(w, r, http.StatusBadRequest, "error.invalid_pagination")
		return
	}
	sortField, descending, valid := parseSort(r, "key", "name", "version", "license")
	if !valid {
		apiError(w, r, http.StatusBadRequest, "error.invalid_sort")
		return
	}
	language := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("language")))
	contentType := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("content_type")))
	items := make([]dictionaryResponse, 0)
	for _, source := range filterSources(s.Catalog.Sources(), language, contentType) {
		items = append(items, publicDictionary(source))
	}
	if sortField != "" {
		sort.SliceStable(items, func(i, j int) bool {
			left, right := dictionarySortValue(items[i], sortField), dictionarySortValue(items[j], sortField)
			if descending {
				return left > right
			}
			return left < right
		})
	}
	writeListResponse(w, r, pageItems(items, start, end), page, limit, len(items))
}

func (s *Server) apiDefinitions(w http.ResponseWriter, r *http.Request) {
	term := strings.TrimSpace(r.URL.Query().Get("term"))
	if term == "" {
		apiError(w, r, http.StatusBadRequest, "error.term_required")
		return
	}
	page, limit, start, end, valid := parsePagination(r)
	if !valid {
		apiError(w, r, http.StatusBadRequest, "error.invalid_pagination")
		return
	}
	sortField, descending, valid := parseSort(r, "database", "headword", "source", "license")
	if !valid {
		apiError(w, r, http.StatusBadRequest, "error.invalid_sort")
		return
	}
	entries, message := s.lookup(r, r.URL.Query().Get("database"), "exact", term)
	if message != "" {
		status := http.StatusBadRequest
		if message == "error.unknown_database" {
			status = http.StatusNotFound
		} else if message == "error.unavailable" {
			status = http.StatusInternalServerError
		} else if validationErrorKey(message) {
			status = http.StatusUnprocessableEntity
		}
		apiError(w, r, status, message)
		return
	}
	sortLookupEntries(entries, sortField, descending)
	writeListResponse(w, r, pageItems(entries, start, end), page, limit, len(entries))
}

func (s *Server) apiMatches(w http.ResponseWriter, r *http.Request) {
	term := strings.TrimSpace(r.URL.Query().Get("term"))
	if term == "" {
		apiError(w, r, http.StatusBadRequest, "error.term_required")
		return
	}
	page, limit, start, end, valid := parsePagination(r)
	if !valid {
		apiError(w, r, http.StatusBadRequest, "error.invalid_pagination")
		return
	}
	sortField, descending, valid := parseSort(r, "database")
	if !valid {
		apiError(w, r, http.StatusBadRequest, "error.invalid_sort")
		return
	}
	strategy := strings.TrimSpace(r.URL.Query().Get("strategy"))
	if strategy == "" {
		strategy = "exact"
	}
	strategy, valid = dictd.NormalizeMatchingStrategy(strategy)
	if !valid {
		apiError(w, r, http.StatusUnprocessableEntity, "error.invalid_matching")
		return
	}
	selected := s.selected(r.URL.Query().Get("database"))
	if len(selected) == 0 {
		apiError(w, r, http.StatusNotFound, "error.unknown_database")
		return
	}
	groups := make([]matchGroup, 0, len(selected))
	for _, database := range selected {
		matches, err := database.Match(r.Context(), strategy, term)
		if err != nil {
			apiError(w, r, http.StatusUnprocessableEntity, "error.invalid_matching")
			return
		}
		if len(matches) > 0 {
			groups = append(groups, matchGroup{Database: database.Name(), Matches: matches})
		}
	}
	if sortField == "database" {
		sort.SliceStable(groups, func(i, j int) bool {
			if descending {
				return strings.ToLower(groups[i].Database) > strings.ToLower(groups[j].Database)
			}
			return strings.ToLower(groups[i].Database) < strings.ToLower(groups[j].Database)
		})
	}
	writeListResponse(w, r, pageItems(groups, start, end), page, limit, len(groups))
}

func (s *Server) apiEntry(w http.ResponseWriter, r *http.Request) {
	databaseName := strings.TrimSpace(r.URL.Query().Get("database"))
	headword := strings.TrimSpace(r.URL.Query().Get("headword"))
	if databaseName == "" || headword == "" {
		apiError(w, r, http.StatusUnprocessableEntity, "error.entry_required")
		return
	}
	page, limit, start, end, valid := parsePagination(r)
	if !valid {
		apiError(w, r, http.StatusBadRequest, "error.invalid_pagination")
		return
	}
	sortField, descending, valid := parseSort(r, "database", "headword", "source", "license")
	if !valid {
		apiError(w, r, http.StatusBadRequest, "error.invalid_sort")
		return
	}
	entries, message := s.lookup(r, databaseName, "exact", headword)
	if message != "" {
		status := http.StatusBadRequest
		if message == "error.unknown_database" {
			status = http.StatusNotFound
		} else if message == "error.unavailable" {
			status = http.StatusInternalServerError
		} else if validationErrorKey(message) {
			status = http.StatusUnprocessableEntity
		}
		apiError(w, r, status, message)
		return
	}
	if len(entries) == 0 {
		apiError(w, r, http.StatusNotFound, "error.no_match")
		return
	}
	sortLookupEntries(entries, sortField, descending)
	writeListResponse(w, r, pageItems(entries, start, end), page, limit, len(entries))
}

func (s *Server) apiArchive(w http.ResponseWriter, r *http.Request) {
	filename, mediaType, contents, ok := s.Catalog.Archive(chi.URLParam(r, "source"))
	if !ok {
		apiError(w, r, http.StatusNotFound, "error.unknown_database")
		return
	}
	w.Header().Set("Content-Type", mediaType)
	w.Header().Set("Content-Disposition", `attachment; filename="`+strings.ReplaceAll(filename, `"`, "")+`"`)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(contents)
}
