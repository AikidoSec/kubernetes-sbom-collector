package models

import "regexp"

type RegistryMirror struct {
	Source       *regexp.Regexp `json:"source"`
	EndpointHost string         `json:"endpointHost"`
	Insecure     bool           `json:"insecure"`
}
