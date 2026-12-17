package sbom

import (
	"reflect"
	"regexp"
	"testing"

	"aikidoSec.kubernetes-sbom-collector/pkg/image"
	"aikidoSec.kubernetes-sbom-collector/pkg/models"
	stereoscopeImage "github.com/anchore/stereoscope/pkg/image"
	"github.com/anchore/syft/syft"
	"github.com/google/go-containerregistry/pkg/name"
)

func TestMirrorReference(t *testing.T) {
	const digest = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
	resolver := NewMirrorResolver([]models.RegistryMirror{
		{Source: regexp.MustCompile(`^registry\.example\.com/main/app$`), EndpointHost: mustRegistry(t, "mirror.svc:5000")},
		{Source: regexp.MustCompile(`^registry\.example\.com/`), EndpointHost: mustRegistry(t, "other-mirror.svc")},
		{Source: regexp.MustCompile(`^index\.docker\.io/`), EndpointHost: mustRegistry(t, "hub-mirror.svc")},
	})

	tests := []struct {
		name    string
		image   string
		wantRef string
		wantOK  bool
	}{
		{
			name:    "digest reference",
			image:   "registry.example.com/main/app@" + digest,
			wantRef: "mirror.svc:5000/main/app@" + digest,
			wantOK:  true,
		},
		{
			name:    "tag reference",
			image:   "registry.example.com/main/app:1.2.3",
			wantRef: "mirror.svc:5000/main/app:1.2.3",
			wantOK:  true,
		},
		{
			name:    "docker hub short name",
			image:   "nginx@" + digest,
			wantRef: "hub-mirror.svc/library/nginx@" + digest,
			wantOK:  true,
		},
		{
			name:   "registry without mirror",
			image:  "quay.io/org/app@" + digest,
			wantOK: false,
		},
		{
			name:  "invalid lookup reference",
			image: "invalid reference",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotRef, _, gotOK := resolver.mirrorReference(tt.image)
			if gotOK != tt.wantOK || gotRef != tt.wantRef {
				t.Errorf("mirrorReference(%q) = %q, %v; want %q, %v", tt.image, gotRef, gotOK, tt.wantRef, tt.wantOK)
			}
		})
	}
}

func TestMirrorResolverSourceConfigs(t *testing.T) {
	const digest = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
	imageRef := "registry.example.com/main/app@" + digest
	resolver := NewMirrorResolver([]models.RegistryMirror{
		{Source: regexp.MustCompile(`^registry\.example\.com/main/`), EndpointHost: mustRegistry(t, "mirror.svc:5000")},
		{Source: regexp.MustCompile(`^runtime\.example\.com/local/`), EndpointHost: mustRegistry(t, "runtime-mirror.svc:5000"), Insecure: true},
	})

	type attempt struct {
		userInput string
		sources   []string
		allowHTTP bool
	}

	tests := []struct {
		name           string
		resolver       *MirrorResolver
		localReference string
		sources        []string
		want           []attempt
	}{
		{
			name:     "registry only",
			resolver: resolver,
			sources:  []string{registrySource},
			want: []attempt{
				{"mirror.svc:5000/main/app@" + digest, []string{registrySource}, false},
				{imageRef, []string{registrySource}, false},
			},
		},
		{
			name:           "use containerd tag for all sources",
			resolver:       resolver,
			localReference: "runtime.example.com/local/app:tag",
			sources:        []string{containerdSource, registrySource},
			want: []attempt{
				{"runtime.example.com/local/app:tag", []string{containerdSource}, false},
				{"runtime-mirror.svc:5000/local/app:tag", []string{registrySource}, true},
				{"runtime.example.com/local/app:tag", []string{registrySource}, false},
			},
		},
		{
			name:           "use containerd digest for all sources",
			resolver:       resolver,
			localReference: "runtime.example.com/local/app@" + digest,
			sources:        []string{containerdSource, registrySource},
			want: []attempt{
				{"runtime.example.com/local/app@" + digest, []string{containerdSource}, false},
				{"runtime-mirror.svc:5000/local/app@" + digest, []string{registrySource}, true},
				{"runtime.example.com/local/app@" + digest, []string{registrySource}, false},
			},
		},
		{
			name:           "pod reference matches but containerd reference does not",
			resolver:       resolver,
			localReference: "quay.io/org/app:tag",
			sources:        []string{containerdSource, registrySource},
			want:           []attempt{{"quay.io/org/app:tag", []string{containerdSource, registrySource}, false}},
		},
		{
			name:     "no mirrors",
			resolver: NewMirrorResolver(nil),
			sources:  []string{registrySource},
			want:     []attempt{{imageRef, []string{registrySource}, false}},
		},
		{
			name:     "no registry source",
			resolver: resolver,
			sources:  []string{containerdSource},
			want:     []attempt{{imageRef, []string{containerdSource}, false}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			img, err := image.ParseImageReference(imageRef)
			if err != nil {
				t.Fatal(err)
			}
			img.ImageNameReference = imageRef
			if tt.localReference != "" {
				img.ImageNameReference = tt.localReference
			}

			platform := &stereoscopeImage.Platform{OS: "linux", Architecture: "arm64"}
			registryOptions := &stereoscopeImage.RegistryOptions{CAFileOrDir: "/etc/ssl/certs"}
			cfg := syft.DefaultGetSourceConfig().WithRegistryOptions(registryOptions).WithPlatform(platform).WithSources(tt.sources...)

			configs := tt.resolver.sourceConfigs(ImageSBOMConfig{Image: img}, *cfg)
			got := make([]attempt, 0, len(configs))
			for _, a := range configs {
				reference := a.imageConfig.Image.ImageNameReference
				options := *a.sourceConfig.SourceProviderConfig.RegistryOptions
				got = append(got, attempt{reference, a.sourceConfig.Sources, options.InsecureUseHTTP})

				options.InsecureUseHTTP = false
				if !reflect.DeepEqual(options, *registryOptions) {
					t.Errorf("attempt for %q changed registry options", reference)
				}
				if a.sourceConfig.SourceProviderConfig.Platform != platform {
					t.Errorf("attempt for %q via %v did not start with the requested platform", reference, a.sourceConfig.Sources)
				}

				// Simulate a platform retry and check that the next attempt still starts with the original platform.
				a.sourceConfig.WithPlatform(nil)
			}

			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("sourceConfigs() = %v, want %v", got, tt.want)
			}
			if !reflect.DeepEqual(cfg.Sources, tt.sources) {
				t.Errorf("sourceConfigs() changed the original config")
			}
		})
	}
}

func mustRegistry(t *testing.T, host string) name.Registry {
	t.Helper()
	registry, err := name.NewRegistry(host, name.StrictValidation)
	if err != nil {
		t.Fatal(err)
	}
	return registry
}
