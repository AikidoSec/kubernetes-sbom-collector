package config

import (
	"reflect"
	"strings"
	"testing"
)

func TestParseEnvironmentConfig(t *testing.T) {
	t.Setenv("EXCLUDED_IMAGE_NAMES", `["registry.k8s.io/*","*/pause"]`)
	t.Setenv("REGISTRY_MIRRORS", "")

	got, err := ParseEnvironmentConfig()
	if err != nil {
		t.Fatalf("ParseEnvironmentConfig() error = %v", err)
	}

	want := EnvironmentConfig{
		ExcludedImageNames: []string{"registry.k8s.io/*", "*/pause"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("ParseEnvironmentConfig() = %v, want %v", got, want)
	}
}

func TestParseEnvironmentConfigReturnsEmptyConfigWhenEnvIsEmpty(t *testing.T) {
	t.Setenv("EXCLUDED_IMAGE_NAMES", "")
	t.Setenv("REGISTRY_MIRRORS", "")

	got, err := ParseEnvironmentConfig()
	if err != nil {
		t.Fatalf("ParseEnvironmentConfig() error = %v", err)
	}

	if !reflect.DeepEqual(got, EnvironmentConfig{}) {
		t.Errorf("ParseEnvironmentConfig() = %v, want empty config", got)
	}
}

func TestParseEnvironmentConfigReturnsErrorForInvalidJSON(t *testing.T) {
	t.Setenv("EXCLUDED_IMAGE_NAMES", "registry.k8s.io/*")

	if _, err := ParseEnvironmentConfig(); err == nil {
		t.Fatal("ParseEnvironmentConfig() error = nil, want error")
	}
}

func TestParseEnvironmentConfigParsesRegistryMirrors(t *testing.T) {
	t.Setenv("EXCLUDED_IMAGE_NAMES", "")
	t.Setenv("REGISTRY_MIRRORS", `[
		{"source":"^docker\\.io/team-a/", "endpointHost":"mirror-a.svc:5000", "insecure":true},
		{"source":"^quay\\.io/team-b/app$", "endpointHost":"mirror-b.svc"}
	]`)

	got, err := ParseEnvironmentConfig()
	if err != nil {
		t.Fatalf("ParseEnvironmentConfig() error = %v", err)
	}

	want := []struct {
		image        string
		nonMatch     string
		endpointHost string
		insecure     bool
	}{
		{"index.docker.io/team-a/app", "index.dockerXio/team-a/app", "mirror-a.svc:5000", true},
		{"quay.io/team-b/app", "quay.io/team-b/app-other", "mirror-b.svc", false},
	}

	if len(got.RegistryMirrors) != len(want) {
		t.Fatalf("RegistryMirrors = %v, want %d mirrors", got.RegistryMirrors, len(want))
	}

	for i, mirror := range got.RegistryMirrors {
		if mirror.Source == nil || !mirror.Source.MatchString(want[i].image) {
			t.Fatalf("RegistryMirrors[%d].Source = %v, want match for %q", i, mirror.Source, want[i].image)
		}
		if mirror.Source.MatchString(want[i].nonMatch) {
			t.Errorf("RegistryMirrors[%d].Source unexpectedly matched %q", i, want[i].nonMatch)
		}
		if got := mirror.EndpointHost.RegistryStr(); got != want[i].endpointHost {
			t.Errorf("RegistryMirrors[%d].EndpointHost = %q, want %q", i, got, want[i].endpointHost)
		}
		if mirror.Insecure != want[i].insecure {
			t.Errorf("RegistryMirrors[%d].Insecure = %t, want %t", i, mirror.Insecure, want[i].insecure)
		}
	}
}

func TestParseEnvironmentConfigRejectsInvalidRegistryMirrors(t *testing.T) {
	t.Setenv("EXCLUDED_IMAGE_NAMES", "")

	tests := []struct {
		name    string
		value   string
		wantErr string
	}{
		{"invalid JSON", `docker.io=mirror.svc`, "REGISTRY_MIRRORS must be a JSON array"},
		{"missing source", `[{"endpointHost":"mirror.svc:5000"}]`, "source is empty"},
		{"empty source", `[{"source":"","endpointHost":"mirror.svc:5000"}]`, "source is empty"},
		{"invalid source regex", `[{"source":"[","endpointHost":"mirror.svc:5000"}]`, "error compiling source"},
		{"missing endpoint host", `[{"source":"^docker\\.io/"}]`, "error parsing registry mirror endpointHost"},
		{"empty endpoint host", `[{"source":"^docker\\.io/","endpointHost":""}]`, "error parsing registry mirror endpointHost"},
		{"endpoint with scheme", `[{"source":"^docker\\.io/","endpointHost":"http://mirror.svc:5000"}]`, "error parsing registry mirror endpointHost"},
		{"endpoint with path", `[{"source":"^docker\\.io/","endpointHost":"mirror.svc/team"}]`, "error parsing registry mirror endpointHost"},
		{"single-label endpoint", `[{"source":"^docker\\.io/","endpointHost":"mirror"}]`, "error parsing registry mirror endpointHost"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("REGISTRY_MIRRORS", tt.value)

			if _, err := ParseEnvironmentConfig(); err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("ParseEnvironmentConfig() error = %v, want error containing %q", err, tt.wantErr)
			}
		})
	}
}
