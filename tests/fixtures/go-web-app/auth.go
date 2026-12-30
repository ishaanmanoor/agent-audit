package main

import (
	"context"
	"net/http"
	"os"
	"strings"

	"github.com/golang-jwt/jwt/v5"
)

type key int

const userKey key = 0

func secret() []byte {
	value := os.Getenv("JWT_SECRET")
	if value == "" {
		panic("JWT_SECRET is required")
	}
	return []byte(value)
}

func session(r *http.Request) (*jwt.Token, error) {
	raw := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	return jwt.Parse(raw, func(t *jwt.Token) (interface{}, error) {
		return secret(), nil
	})
}

func requireUser(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token, err := session(r)
		if err != nil {
			http.Error(w, "sign in", http.StatusUnauthorized)
			return
		}
		subject, err := token.Claims.GetSubject()
		if err != nil {
			http.Error(w, "sign in", http.StatusUnauthorized)
			return
		}
		next(w, r.WithContext(context.WithValue(r.Context(), userKey, subject)))
	}
}

func requireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return requireUser(func(w http.ResponseWriter, r *http.Request) {
		var admin bool
		err := db.QueryRow("SELECT admin FROM users WHERE id = $1", r.Context().Value(userKey)).Scan(&admin)
		if err != nil || !admin {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		next(w, r)
	})
}
