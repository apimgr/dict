// Package data embeds the reviewed, unchanged FreeDict distribution files.
package data

import "embed"

// Files contains the original dictionary payloads and source archives.
//
//go:embed freedict/**
var Files embed.FS
