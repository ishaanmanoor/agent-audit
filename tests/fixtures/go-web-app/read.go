package main

import (
	"encoding/json"
	"net/http"
)

func readNote(w http.ResponseWriter, r *http.Request) {
	var title, body string
	err := db.QueryRow("SELECT title, body FROM notes WHERE id = $1", r.PathValue("id")).Scan(&title, &body)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	json.NewEncoder(w).Encode(map[string]string{"title": title, "body": body})
}
