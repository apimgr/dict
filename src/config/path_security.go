package config

import (
	"errors"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
)

var (
	ErrPathTraversal = errors.New("path traversal attempt detected")
	ErrInvalidPath   = errors.New("invalid path characters")
	ErrPathTooLong   = errors.New("path exceeds maximum length")

	validPathSegment = regexp.MustCompile(`^[a-z0-9_-]+$`)
	validFileSegment = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
)

// SafePath normalizes a lowercase identifier or URL prefix after validation.
func SafePath(input string) (string, error) {
	if len(input) > 2048 {
		return "", ErrPathTooLong
	}
	if strings.Contains(input, "..") {
		return "", ErrPathTraversal
	}
	segments := strings.Split(strings.Trim(input, "/"), "/")
	for _, segment := range segments {
		if segment == "" {
			continue
		}
		if len(segment) > 64 {
			return "", ErrPathTooLong
		}
		if segment == "." {
			return "", ErrPathTraversal
		}
		if !validPathSegment.MatchString(segment) {
			return "", ErrInvalidPath
		}
	}
	cleaned := strings.Trim(path.Clean(input), "/")
	if cleaned == "." {
		return "", nil
	}
	return cleaned, nil
}

// SafeResourcePath validates a relative file name while preserving case and dots.
func SafeResourcePath(input string) (string, error) {
	if len(input) > 2048 || strings.Contains(input, `\`) {
		return "", ErrPathTraversal
	}
	segments := make([]string, 0)
	for _, segment := range strings.Split(strings.Trim(input, "/"), "/") {
		if segment == "" {
			continue
		}
		if len(segment) > 255 || !validFileSegment.MatchString(segment) {
			return "", ErrInvalidPath
		}
		segments = append(segments, segment)
	}
	if len(segments) == 0 {
		return "", ErrInvalidPath
	}
	return strings.Join(segments, "/"), nil
}

// SafeFilePath resolves a validated resource path beneath its base directory.
func SafeFilePath(baseDir, userPath string) (string, error) {
	safe, err := SafeResourcePath(userPath)
	if err != nil {
		return "", err
	}
	base, err := filepath.Abs(baseDir)
	if err != nil {
		return "", err
	}
	fullPath := filepath.Join(base, filepath.FromSlash(safe))
	resolvedBase, err := resolveExistingPath(base)
	if err != nil {
		return "", err
	}
	resolvedPath, err := resolveExistingPath(fullPath)
	if err != nil {
		return "", err
	}
	relative, err := filepath.Rel(resolvedBase, resolvedPath)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return "", ErrPathTraversal
	}
	return fullPath, nil
}

func resolveExistingPath(value string) (string, error) {
	current := value
	var suffix []string
	for {
		info, lstatErr := os.Lstat(current)
		if lstatErr == nil && info.Mode()&os.ModeSymlink != 0 {
			resolved, resolveErr := filepath.EvalSymlinks(current)
			if resolveErr != nil {
				return "", ErrPathTraversal
			}
			for index := len(suffix) - 1; index >= 0; index-- {
				resolved = filepath.Join(resolved, suffix[index])
			}
			return filepath.Clean(resolved), nil
		}
		if lstatErr != nil && !errors.Is(lstatErr, os.ErrNotExist) {
			return "", lstatErr
		}
		resolved, err := filepath.EvalSymlinks(current)
		if err == nil {
			for index := len(suffix) - 1; index >= 0; index-- {
				resolved = filepath.Join(resolved, suffix[index])
			}
			return filepath.Clean(resolved), nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
		parent := filepath.Dir(current)
		if parent == current {
			return "", err
		}
		suffix = append(suffix, filepath.Base(current))
		current = parent
	}
}
