package main

import (
	"net/http"
	"path/filepath"
)

func coverFile(w http.ResponseWriter, r *http.Request) {
	name := filepath.Base(r.URL.Query().Get("name"))
	http.ServeFile(w, r, filepath.Join(uploads, "covers", name))
}
