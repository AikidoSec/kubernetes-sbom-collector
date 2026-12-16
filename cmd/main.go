package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"aikidoSec.kubernetes-sbom-collector/internal/clients/agent"
	"aikidoSec.kubernetes-sbom-collector/internal/clients/output"
	"aikidoSec.kubernetes-sbom-collector/internal/controllers"
	"aikidoSec.kubernetes-sbom-collector/internal/podcache"
	"aikidoSec.kubernetes-sbom-collector/internal/predicates"
	"aikidoSec.kubernetes-sbom-collector/internal/service"
	"aikidoSec.kubernetes-sbom-collector/pkg/config"
	"aikidoSec.kubernetes-sbom-collector/pkg/imagefilter"
	"aikidoSec.kubernetes-sbom-collector/pkg/imageresolver"
	"aikidoSec.kubernetes-sbom-collector/pkg/logger"
	"aikidoSec.kubernetes-sbom-collector/pkg/models"
	"aikidoSec.kubernetes-sbom-collector/pkg/sbom"
	containerdClientV2 "github.com/containerd/containerd/v2/client"
	containerdDefaults "github.com/containerd/containerd/v2/defaults"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	k8sRuntime "k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	"k8s.io/client-go/kubernetes"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"

	// Import all Kubernetes client auth plugins (e.g. Azure, GCP, OIDC, etc.)
	// to ensure that exec-entrypoint and run can make use of them.
	_ "k8s.io/client-go/plugin/pkg/client/auth"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	ctrlconfig "sigs.k8s.io/controller-runtime/pkg/client/config"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
)

const (
	defaultNamespace           = "aikido"
	defaultAgentURL            = "http://aikido-kubernetes-agent:81"
	containerdNamespaceEnv     = "CONTAINERD_NAMESPACE"
	defaultContainerdNamespace = "k8s.io"
)

var (
	scheme = k8sRuntime.NewScheme()
)

func init() {
	utilruntime.Must(clientgoscheme.AddToScheme(scheme))
}

// nolint:gocyclo
func main() {
	var probeAddr string
	flag.StringVar(&probeAddr, "health-probe-bind-address", ":8081", "The address the probe endpoint binds to.")
	flag.Parse()

	// Silence controller-runtime logs
	ctrl.SetLogger(logr.New(log.NullLogSink{}))

	ctx := context.Background()

	logLevel := new(slog.LevelVar) // Defaults to info.
	l := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: logLevel}))
	if value := strings.TrimSpace(os.Getenv("LOG_LEVEL")); value != "" {
		var level slog.Level
		if err := level.UnmarshalText([]byte(value)); err != nil {
			l.Error("error parsing LOG_LEVEL. Defaulting to info", "error", err)
		} else {
			logLevel.Set(level)
		}
	}

	ns, exists := os.LookupEnv("AGENT_NAMESPACE")
	if !exists {
		ns = defaultNamespace
	}

	agentAddress, exists := os.LookupEnv("AGENT_URL")
	if !exists {
		agentAddress = defaultAgentURL
	}

	env, _ := os.LookupEnv("ENVIRONMENT")

	podName, exists := os.LookupEnv("POD_NAME")
	if !exists {
		l.Error("POD_NAME environment variable not set")
		os.Exit(1)
	}

	hasSecretsPermissionStr, exists := os.LookupEnv("SECRETS_ACCESS_ENABLED")
	if !exists {
		hasSecretsPermissionStr = "false"
	}
	hasSecretsPermission, err := strconv.ParseBool(hasSecretsPermissionStr)
	if err != nil {
		l.Error("error parsing SECRETS_ACCESS_ENABLED", "error", err)
		os.Exit(1)
	}

	runAsDaemonSet := true
	runAsDaemonSetStr, exists := os.LookupEnv("RUN_COLLECTOR_AS_DAEMONSET")
	if exists {
		enabled, err := strconv.ParseBool(runAsDaemonSetStr)
		if err != nil {
			l.Error("error parsing RUN_COLLECTOR_AS_DAEMONSET. Defaulting to true", "error", err)
		} else {
			runAsDaemonSet = enabled
		}
	}

	errorLogsSuppressed := false
	errorLogsSuppressedStr, exists := os.LookupEnv("SUPPRESS_ERROR_LOGS")
	if exists {
		enabled, err := strconv.ParseBool(errorLogsSuppressedStr)
		if err != nil {
			l.Error("error parsing SUPPRESS_ERROR_LOGS. Defaulting to false", "error", err)
		} else {
			errorLogsSuppressed = enabled
		}
	}

	envConfig, err := config.ParseEnvironmentConfig()
	if err != nil {
		l.Error("error parsing environment config", "error", err)
		os.Exit(1)
	}

	ctrlConfig, err := ctrlconfig.GetConfig()
	if err != nil {
		l.Error("error getting kubeconfig", "error", err)
		os.Exit(1)
	}

	clientSet, err := kubernetes.NewForConfig(ctrlConfig)
	if err != nil {
		l.Error("error getting clientSet", "error", err)
		os.Exit(1)
	}

	nodeName, err := GetNodeNameForPod(ctx, clientSet, podName, ns)
	if err != nil {
		l.Error("error getting node name for pod", "error", err)
	}

	l.Info("Starting sbom-collector operator", "node", nodeName, "namespace", ns, "pod", podName, "agent_address", agentAddress)

	agentClient, err := agent.NewClient(l, agentAddress, time.Second*30)
	if err != nil {
		l.Error("error creating agent client", "error", err)
		os.Exit(1)
	}

	// Wait 30s for the agent to be ready
	if env != "local" {
		time.Sleep(30 * time.Second)
	}

	// Get operator configuration from the agent
	operatorConfig, err := agentClient.GetCollectorConfig(ctx)
	if err != nil {
		l.Error("error getting operator config", "error", err)
		os.Exit(1)
	}
	outputClient, err := output.NewClient(l, operatorConfig.APIHost, operatorConfig.ClusterIdentifier, operatorConfig.SharedToken)
	if err != nil {
		l.Error("error creating output client", "error", err)
		os.Exit(1)
	}

	operatorLogger := logger.NewLogger(l, operatorConfig.APIHost, operatorConfig.ClusterIdentifier, operatorConfig.SharedToken, errorLogsSuppressed, nodeName, agentClient)
	svc := service.NewService(operatorLogger, outputClient, agentClient, time.Second*30)
	if len(operatorConfig.ExcludedNamespaces) > 0 && len(operatorConfig.IncludedNamespaces) > 0 {
		l.Warn("both excluded and included namespaces are set, included namespaces take precedence and excluded namespaces will be ignored")
	}
	nsFilter := predicates.NewNamespaceFilter(l, operatorConfig.ExcludedNamespaces, operatorConfig.IncludedNamespaces)

	// Capture the start time to filter out old completed pods
	collectorStartTime := time.Now()

	// As a DaemonSet only this node's pods are needed, so let the API server filter them. The selector applies to
	// both the typed and the unstructured Pod informers.
	podCacheConfig := cache.ByObject{}
	if runAsDaemonSet && nodeName != "" {
		podCacheConfig.Field = fields.OneTermEqualSelector("spec.nodeName", nodeName)
	}

	// Set up the controller manager
	mgr, err := ctrl.NewManager(ctrl.GetConfigOrDie(), ctrl.Options{
		Scheme: scheme,
		// Disable metrics server
		Metrics:                metricsserver.Options{BindAddress: "0"},
		HealthProbeBindAddress: probeAddr,
		Cache: cache.Options{
			// Restrict cache to only Pod objects to minimize memory usage in large clusters
			ByObject: map[client.Object]cache.ByObject{
				&corev1.Pod{}: podCacheConfig,
			},
			DefaultTransform: func(obj any) (any, error) {
				metaObj, err := meta.Accessor(obj)
				if err != nil {
					return obj, nil
				}

				// Remove unnecessary annotations to reduce memory footprint
				annotations := metaObj.GetAnnotations()
				if annotations != nil {
					// Remove kubectl annotations that are not needed for SBOM generation
					delete(annotations, "kubectl.kubernetes.io/last-applied-configuration")
					delete(annotations, "deployment.kubernetes.io/revision")
					delete(annotations, "kubernetes.io/change-cause")
					metaObj.SetAnnotations(annotations)
				}

				// Remove managed fields to reduce memory usage
				if metaObj.GetManagedFields() != nil {
					metaObj.SetManagedFields(nil)
				}

				// Pod-specific filtering and optimizations
				pod, ok := obj.(*corev1.Pod)
				if !ok {
					return obj, nil
				}

				// Keep only identity metadata for excluded pods to reduce cache size
				if nsFilter.IsExcluded(pod.Namespace) {
					return podcache.Strip(pod), nil
				}

				if runAsDaemonSet {
					// Skip pods that are not on the current node to dramatically reduce memory usage
					if nodeName != "" && pod.Spec.NodeName != nodeName {
						return podcache.Strip(pod), nil
					}
				}

				// Strip pods that are in Succeeded or Failed phase if they were created before the collector started.
				// This avoids processing old completed pods while still handling pods that complete during this run.
				if (pod.Status.Phase == corev1.PodSucceeded || pod.Status.Phase == corev1.PodFailed) &&
					pod.CreationTimestamp.Time.Before(collectorStartTime) {

					lastContainerFinishedAt := time.Time{}
					for _, status := range pod.Status.ContainerStatuses {
						if status.State.Terminated == nil {
							lastContainerFinishedAt = time.Time{}
							break
						}

						if status.State.Terminated.FinishedAt.After(lastContainerFinishedAt) {
							lastContainerFinishedAt = status.State.Terminated.FinishedAt.Time
						}
					}

					// Only strip Pods that completed before the collector started based on the latest container that was terminated
					if !lastContainerFinishedAt.IsZero() && lastContainerFinishedAt.Before(collectorStartTime) {
						return podcache.Strip(pod), nil
					}
				}

				// Strip pods in pending phase without resolved images to reduce cache size
				// We'll pick them up later when they transition to a more stable state
				if pod.Status.Phase == corev1.PodPending {
					// Check if images are resolved
					imagesResolved := true
					for _, containerStatus := range pod.Status.ContainerStatuses {
						if containerStatus.ImageID == "" {
							imagesResolved = false
							break
						}
					}
					for _, initContainerStatus := range pod.Status.InitContainerStatuses {
						if initContainerStatus.ImageID == "" {
							imagesResolved = false
							break
						}
					}
					for _, ephemeralContainerStatus := range pod.Status.EphemeralContainerStatuses {
						if ephemeralContainerStatus.ImageID == "" {
							imagesResolved = false
							break
						}
					}
					if !imagesResolved {
						return podcache.Strip(pod), nil
					}
				}

				// Remove unnecessary pod-specific fields to reduce memory
				pod.Status.QOSClass = ""
				for i := range pod.Spec.Containers {
					pod.Spec.Containers[i].Resources = corev1.ResourceRequirements{}
					pod.Spec.Containers[i].LivenessProbe = nil
					pod.Spec.Containers[i].ReadinessProbe = nil
					pod.Spec.Containers[i].StartupProbe = nil
					pod.Spec.Containers[i].Lifecycle = nil
					pod.Spec.Containers[i].SecurityContext = nil
				}

				for i := range pod.Spec.InitContainers {
					pod.Spec.InitContainers[i].Resources = corev1.ResourceRequirements{}
					pod.Spec.InitContainers[i].LivenessProbe = nil
					pod.Spec.InitContainers[i].ReadinessProbe = nil
					pod.Spec.InitContainers[i].StartupProbe = nil
					pod.Spec.InitContainers[i].Lifecycle = nil
					pod.Spec.InitContainers[i].SecurityContext = nil
				}

				return pod, nil
			},
		},
	})
	if err != nil {
		operatorLogger.ReportError(ctx, err, "error creating manager", "agentSetupError")
		os.Exit(1)
	}

	watcherOptions := controller.Options{
		CacheSyncTimeout: operatorConfig.ControllerCacheSyncTimeout,
	}
	watcherSelector := models.WatcherSelector{
		GroupVersionKind: schema.GroupVersionKind{
			Version: "v1",
			Kind:    "Pod",
		},
		ExcludedNamespaces: operatorConfig.ExcludedNamespaces,
		IncludedNamespaces: operatorConfig.IncludedNamespaces,
	}
	excludedImageNames, err := imagefilter.CompileNamePatterns(envConfig.ExcludedImageNames)
	if err != nil {
		operatorLogger.ReportError(ctx, err, "error compiling excluded image names", "agentSetupError")
		os.Exit(1)
	}

	// The collector image is built per architecture, so the running binary always matches the node it was scheduled on.
	nodeInfo := models.NodeInfo{
		OperatingSystem: runtime.GOOS,
		Architecture:    runtime.GOARCH,
	}

	var containerdClient *containerdClientV2.Client
	if runAsDaemonSet && ContainerdSocketExists() {
		containerdClient, err = containerdClientV2.New(ContainerdAddress(), containerdClientV2.WithDefaultNamespace(ContainerdNamespace()))
		if err != nil {
			operatorLogger.LogWarning(err, "error creating containerd client", "agentSetupError")
		}

		defer func() {
			if containerdClient == nil {
				return
			}

			if err := containerdClient.Close(); err != nil {
				operatorLogger.LogWarning(err, "error closing containerd client")
			}
		}()

		if containerdClient != nil {
			timeoutCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			if isServing, err := containerdClient.IsServing(timeoutCtx); !isServing || err != nil {
				operatorLogger.LogWarning(err, "unable to connect to containerd socket", "agentSetupError")
				if err := containerdClient.Close(); err != nil {
					operatorLogger.LogWarning(err, "error closing containerd client")
				}
				containerdClient = nil
			}
		}
	}

	// Syft uses this env to determine the containerd namespace when fetching images so we need to set it.
	if err := os.Setenv(containerdNamespaceEnv, ContainerdNamespace()); err != nil {
		operatorLogger.LogWarning(err, "error setting env var for containerd namespace", "agentSetupError")
	}

	imageResolver := imageresolver.NewImageResolver(operatorLogger, containerdClient, nodeInfo)
	mirrorResolver := sbom.NewMirrorResolver(envConfig.RegistryMirrors)

	// Create and register the watcher that listens for Pod events
	if err = (&controllers.Watcher{
		KubernetesClientSet:                clientSet,
		Logger:                             operatorLogger,
		Client:                             mgr.GetClient(),
		Scheme:                             mgr.GetScheme(),
		Watched:                            watcherSelector,
		OperatorService:                    svc,
		HasSecretsPermission:               hasSecretsPermission,
		CollectorNamespace:                 operatorConfig.Namespace,
		CollectorServiceAccountName:        operatorConfig.ServiceAccountName,
		CollectorServiceAccountPullSecrets: operatorConfig.ServiceAccountPullSecrets,
		RunningAsDaemonSet:                 runAsDaemonSet,
		ExcludedImageNames:                 excludedImageNames,
		ImageResolver:                      imageResolver,
		NodeInfo:                           nodeInfo,
		MirrorResolver:                     mirrorResolver,
	}).SetupWithManager(mgr, watcherOptions, predicates.NewPodPredicate(nsFilter, nodeName, runAsDaemonSet)); err != nil {
		operatorLogger.ReportError(ctx, err, "error creating watcher", "agentSetupError")
		os.Exit(1)
	}

	if err := mgr.AddHealthzCheck("healthz", healthz.Ping); err != nil {
		operatorLogger.ReportError(ctx, err, "error adding healthz check", "agentSetupError")
		os.Exit(1)
	}
	if err := mgr.AddReadyzCheck("readyz", healthz.Ping); err != nil {
		operatorLogger.ReportError(ctx, err, "error adding readyz check", "agentSetupError")
		os.Exit(1)
	}
	l.Info("SBOM collector operator started successfully", "excluded_namespaces", operatorConfig.ExcludedNamespaces, "included_namespaces", operatorConfig.IncludedNamespaces, "excluded_image_names", envConfig.ExcludedImageNames, "registry_mirrors", envConfig.RegistryMirrors)

	if err := mgr.Start(ctrl.SetupSignalHandler()); err != nil {
		operatorLogger.ReportError(ctx, err, "error starting manager", "agentSetupError")
		os.Exit(1)
	}
}

func GetNodeNameForPod(ctx context.Context, clientSet *kubernetes.Clientset, podName, podNamespace string) (string, error) {
	pod, err := clientSet.CoreV1().Pods(podNamespace).Get(ctx, podName, metav1.GetOptions{})
	if err != nil {
		return "", fmt.Errorf("error getting pod: %w", err)
	}

	return pod.Spec.NodeName, nil
}

func ContainerdAddress() string {
	if address := strings.TrimSpace(os.Getenv("CONTAINERD_ADDRESS")); address != "" {
		return address
	}

	return containerdDefaults.DefaultAddress
}

// ContainerdSocketExists reports whether the containerd socket is present.
// Pods that do not mount it skip the client entirely,
// instead of waiting for the serving check to time out.
func ContainerdSocketExists() bool {
	address := strings.TrimPrefix(ContainerdAddress(), "unix://")
	if !strings.HasPrefix(address, "/") {
		// Not a local socket path, so let the serving check decide.
		return true
	}

	_, err := os.Stat(address)

	return err == nil
}

func ContainerdNamespace() string {
	if namespace := strings.TrimSpace(os.Getenv(containerdNamespaceEnv)); namespace != "" {
		return namespace
	}

	return defaultContainerdNamespace
}
