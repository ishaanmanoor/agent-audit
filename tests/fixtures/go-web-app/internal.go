package main

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
)

func internalClient(roots *x509.CertPool) *http.Client {
	return &http.Client{Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
	}}
}
