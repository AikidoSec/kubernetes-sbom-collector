package config

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"

	"aikidoSec.kubernetes-sbom-collector/pkg/models"
	"github.com/google/go-containerregistry/pkg/name"
)

type EnvironmentConfig struct {
	ExcludedImageNames []string
	RegistryMirrors    []models.RegistryMirror
}

type registryMirrorInput struct {
	Source       string `json:"source"`
	EndpointHost string `json:"endpointHost"`
	Insecure     bool   `json:"insecure"`
}

func ParseEnvironmentConfig() (EnvironmentConfig, error) {
	excludedImageNames, err := parseExcludedImageNamesFromEnv()
	if err != nil {
		return EnvironmentConfig{}, fmt.Errorf("error parsing excluded images env: %w", err)
	}

	registryMirrors, err := parseRegistryMirrorsFromEnv()
	if err != nil {
		return EnvironmentConfig{}, fmt.Errorf("error parsing registry mirrors: %w", err)
	}

	return EnvironmentConfig{
		ExcludedImageNames: excludedImageNames,
		RegistryMirrors:    registryMirrors,
	}, nil
}

func parseExcludedImageNamesFromEnv() ([]string, error) {
	excludedImageNamesStr, exists := os.LookupEnv("EXCLUDED_IMAGE_NAMES")
	if !exists || excludedImageNamesStr == "" {
		return nil, nil
	}

	var excludedImageNames []string
	if err := json.Unmarshal([]byte(excludedImageNamesStr), &excludedImageNames); err != nil {
		return nil, fmt.Errorf("EXCLUDED_IMAGE_NAMES must be a JSON array of strings: %w", err)
	}

	return excludedImageNames, nil
}

func parseRegistryMirrorsFromEnv() ([]models.RegistryMirror, error) {
	registryMirrorsStr, exists := os.LookupEnv("REGISTRY_MIRRORS")
	if !exists || registryMirrorsStr == "" {
		return nil, nil
	}

	var inputs []registryMirrorInput
	if err := json.Unmarshal([]byte(registryMirrorsStr), &inputs); err != nil {
		return nil, fmt.Errorf("REGISTRY_MIRRORS must be a JSON array of objects: %w", err)
	}

	registryMirrors := make([]models.RegistryMirror, len(inputs))
	for i, mirror := range inputs {
		source, err := parseMirrorSource(mirror.Source)
		if err != nil {
			return nil, fmt.Errorf("error parsing mirror source: %w", err)
		}

		if mirror.EndpointHost == "" {
			return nil, fmt.Errorf("mirror endpoint is empty")
		}

		registryMirrors[i] = models.RegistryMirror{
			Source:       source,
			EndpointHost: mirror.EndpointHost,
			Insecure:     mirror.Insecure,
		}
	}

	return registryMirrors, nil
}

func parseMirrorSource(source string) (*regexp.Regexp, error) {
	if source == "" {
		return nil, fmt.Errorf("source is empty")
	}

	// go-containerregistry which is used to parse the workloads images replaces "docker.io" with "index.docker.io" so we normalize this in the pattern.
	pattern := source
	if suffix, ok := strings.CutPrefix(source, `^docker\.io/`); ok {
		pattern = "^" + regexp.QuoteMeta(name.DefaultRegistry) + "/" + suffix
	}

	sourceExpr, err := regexp.Compile(pattern)
	if err != nil {
		return nil, fmt.Errorf("error compiling source `%s`: %w", source, err)
	}

	return sourceExpr, nil
}
