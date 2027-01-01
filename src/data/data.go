// Package data embeds the reviewed, unchanged lexical source files.
package data

import "embed"

// Files contains original dictionary payloads, catalogs, and source archives.
//
//go:embed freedict/** apertium/** oewn/**
var Files embed.FS
