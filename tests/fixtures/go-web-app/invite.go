package main

import (
	"errors"

	"github.com/golang-jwt/jwt/v5"
)

func inviteToken(raw string) (*jwt.Token, error) {
	return jwt.Parse(raw, func(t *jwt.Token) (interface{}, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, errors.New("unexpected method")
		}
		return secret(), nil
	})
}
