package models

import (
	"regexp"

	"github.com/google/go-containerregistry/pkg/name"
)

type RegistryMirror struct {
	Source       *regexp.Regexp `json:"source"`
	EndpointHost name.Registry `json:"endpointHost"`
	Insecure     bool          `json:"insecure"`
}
