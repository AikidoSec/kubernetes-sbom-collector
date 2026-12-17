package sbom

import (
	"slices"

	"aikidoSec.kubernetes-sbom-collector/pkg/image"
	"aikidoSec.kubernetes-sbom-collector/pkg/models"
	stereoscopeImage "github.com/anchore/stereoscope/pkg/image"
	"github.com/anchore/syft/syft"
)

// MirrorResolver resolves image sources using the configured mirror rules.
type MirrorResolver struct {
	mirrors []models.RegistryMirror
}

func NewMirrorResolver(mirrors []models.RegistryMirror) *MirrorResolver {
	return &MirrorResolver{mirrors: slices.Clone(mirrors)}
}

type sourceAttempt struct {
	imageConfig  ImageSBOMConfig
	sourceConfig *syft.GetSourceConfig
}

// sourceConfigs returns the configs in order: local sources, the mirror, then the upstream registry.
func (r *MirrorResolver) sourceConfigs(imageCfg ImageSBOMConfig, cfg syft.GetSourceConfig) []sourceAttempt {
	if len(r.mirrors) == 0 || !slices.Contains(cfg.Sources, registrySource) {
		return []sourceAttempt{{imageCfg, &cfg}}
	}

	mirrorRef, mirror, ok := r.mirrorReference(imageCfg.Image.ImageNameReference)
	if !ok {
		return []sourceAttempt{{imageCfg, &cfg}}
	}

	cfgSources := slices.Clone(cfg.Sources)

	var configs []sourceAttempt
	// Make sure the local source is the first one attempted
	localSources := slices.DeleteFunc(cfgSources, func(s string) bool { return s == registrySource })
	if len(localSources) > 0 {
		localCfg := cfg
		localCfg.SourceProviderConfig = new(*cfg.SourceProviderConfig)
		configs = append(configs, sourceAttempt{imageCfg, localCfg.WithSources(localSources...)})
	}

	mirrorCfg := imageCfg
	mirrorCfg.Image.ImageNameReference = mirrorRef

	cfg.WithSources(registrySource)
	mirrorSourceCfg := cfg
	mirrorSourceCfg.SourceProviderConfig = new(*cfg.SourceProviderConfig)

	if mirror.Insecure {
		var registryOptions stereoscopeImage.RegistryOptions
		if cfg.SourceProviderConfig.RegistryOptions != nil {
			registryOptions = *cfg.SourceProviderConfig.RegistryOptions
		}

		registryOptions.InsecureUseHTTP = true
		mirrorSourceCfg.WithRegistryOptions(&registryOptions)
	}

	return append(configs,
		sourceAttempt{mirrorCfg, &mirrorSourceCfg},
		sourceAttempt{imageCfg, &cfg},
	)
}

// mirrorReference replaces the registry host using the first rule that matches the image repository.
func (r *MirrorResolver) mirrorReference(imageNameReference string) (string, models.RegistryMirror, bool) {
	img, err := image.ParseImageReference(imageNameReference)
	if err != nil {
		return "", models.RegistryMirror{}, false
	}

	source := img.Name()
	for _, mirror := range r.mirrors {
		if !mirror.Source.MatchString(source) {
			continue
		}

		img.Registry = mirror.EndpointHost.RegistryStr()
		if img.Digest != "" {
			return img.NameWithDigest(), mirror, true
		}

		return img.String(), mirror, true
	}

	return "", models.RegistryMirror{}, false
}
