package main

import (
	"net/http"
	"text/template"
)

var greeting = template.Must(template.New("greet").Parse("<h1>Hello {{.}}</h1>"))

func greetPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html")
	greeting.Execute(w, r.URL.Query().Get("name"))
}
