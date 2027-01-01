package server

import (
	"embed"
	"io/fs"
)

//go:embed static/*.css static/app.js static/sw.js static/icons/* static/splash/* static/graphiql/* static/swagger-ui/* static/js/pages/*.js
var staticFiles embed.FS

var staticContent = subStatic()

func subStatic() fs.FS {
	content, err := fs.Sub(staticFiles, "static")
	if err != nil {
		panic(err)
	}
	return content
}
