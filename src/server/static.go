package server

import (
	"embed"
	"io/fs"
)

//go:embed static/site.css static/app.js static/sw.js static/graphiql/* static/swagger-ui/*
var staticFiles embed.FS

var staticContent = subStatic()

func subStatic() fs.FS {
	content, err := fs.Sub(staticFiles, "static")
	if err != nil {
		panic(err)
	}
	return content
}
