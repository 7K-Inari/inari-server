package metrics

import (
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/sdk/resource"
)

const (
	serviceNameKey       = "service.name"
	serviceVersionKey    = "service.version"
	serviceInstanceIDKey = "service.instance.id"
	deploymentEnvKey     = "deployment.environment.name"
)

func resourceForConfig(cfg Config) (*resource.Resource, error) {
	attrs := make([]attribute.KeyValue, 0, 4)
	for _, attr := range []struct {
		key   string
		value string
	}{
		{key: serviceNameKey, value: cfg.ServiceName},
		{key: serviceVersionKey, value: cfg.ServiceVersion},
		{key: serviceInstanceIDKey, value: cfg.ServiceInstanceID},
		{key: deploymentEnvKey, value: cfg.DeploymentEnvironment},
	} {
		if attr.value != "" {
			attrs = append(attrs, attribute.String(attr.key, attr.value))
		}
	}
	if len(attrs) == 0 {
		return resource.Empty(), nil
	}
	return resource.NewSchemaless(attrs...), nil
}

func resourceConstantLabelFilter() attribute.Filter {
	return attribute.NewAllowKeysFilter(
		serviceNameKey,
		serviceVersionKey,
		serviceInstanceIDKey,
		deploymentEnvKey,
	)
}
