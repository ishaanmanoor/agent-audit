package main

import (
	"database/sql"
	"log"
	"net/http"
	"os"
)

var db *sql.DB

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /notes/search", requireUser(searchNotes))
	mux.HandleFunc("GET /notes/sorted", requireUser(sortedNotes))
	mux.HandleFunc("GET /notes/{id}", requireUser(readNote))
	mux.HandleFunc("DELETE /notes/{id}", requireUser(deleteNote))
	mux.HandleFunc("GET /files/raw", requireUser(rawFile))
	mux.HandleFunc("GET /files/cover", requireUser(coverFile))
	mux.HandleFunc("GET /greet", greetPage)
	mux.HandleFunc("GET /welcome", welcomePage)
	mux.HandleFunc("GET /admin/stats", requireAdmin(stats))
	mux.HandleFunc("POST /admin/purge", purge)
	log.Fatal(http.ListenAndServe(":"+os.Getenv("PORT"), mux))
}
