package main

import (
	"database/sql"
	"encoding/json"
	"net/http"
)

func writeTitles(w http.ResponseWriter, rows *sql.Rows) {
	titles := []string{}
	for rows.Next() {
		var title string
		if rows.Scan(&title) == nil {
			titles = append(titles, title)
		}
	}
	json.NewEncoder(w).Encode(titles)
}

func stats(w http.ResponseWriter, r *http.Request) {
	var total int
	db.QueryRow("SELECT count(*) FROM notes").Scan(&total)
	json.NewEncoder(w).Encode(total)
}

func purge(w http.ResponseWriter, r *http.Request) {
	if _, err := db.Exec("DELETE FROM notes WHERE created_at < now() - interval '30 days'"); err != nil {
		http.Error(w, "failed", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
