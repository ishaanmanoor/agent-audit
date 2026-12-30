package main

import (
	"fmt"
	"net/http"
)

func searchNotes(w http.ResponseWriter, r *http.Request) {
	term := r.URL.Query().Get("q")
	query := fmt.Sprintf("SELECT title FROM notes WHERE owner_id = $1 AND title LIKE '%%%s%%'", term)
	rows, err := db.Query(query, r.Context().Value(userKey))
	if err != nil {
		http.Error(w, "failed", http.StatusInternalServerError)
		return
	}
	defer rows.Close()
	writeTitles(w, rows)
}

var orders = map[string]string{"title": "title", "date": "created_at"}

func sortedNotes(w http.ResponseWriter, r *http.Request) {
	column, ok := orders[r.URL.Query().Get("by")]
	if !ok {
		column = "title"
	}
	rows, err := db.Query("SELECT title FROM notes WHERE owner_id = $1 ORDER BY "+column, r.Context().Value(userKey))
	if err != nil {
		http.Error(w, "failed", http.StatusInternalServerError)
		return
	}
	defer rows.Close()
	writeTitles(w, rows)
}

func deleteNote(w http.ResponseWriter, r *http.Request) {
	_, err := db.Exec("DELETE FROM notes WHERE id = $1 AND owner_id = $2", r.PathValue("id"), r.Context().Value(userKey))
	if err != nil {
		http.Error(w, "failed", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
