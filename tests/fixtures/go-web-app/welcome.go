package main

import (
	"html/template"
	"net/http"
)

var welcome = template.Must(template.New("welcome").Parse("<h1>Welcome {{.}}</h1>"))

func welcomePage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html")
	welcome.Execute(w, r.URL.Query().Get("name"))
}
