package main

import (
	"net/http"
	"path/filepath"
)

const uploads = "/srv/records/uploads"

func rawFile(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	http.ServeFile(w, r, filepath.Join(uploads, name))
}
