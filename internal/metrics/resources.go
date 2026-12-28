package metrics

import (
	promclient "github.com/prometheus/client_golang/prometheus"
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

func prometheusResourceLabels(res *resource.Resource) promclient.Labels {
	keys := map[attribute.Key]string{
		serviceNameKey:       "service_name",
		serviceVersionKey:    "service_version",
		serviceInstanceIDKey: "service_instance_id",
		deploymentEnvKey:     "deployment_environment_name",
	}
	labels := promclient.Labels{}
	iter := res.Set().Iter()
	for iter.Next() {
		attr := iter.Attribute()
		if name, ok := keys[attr.Key]; ok {
			labels[name] = attr.Value.AsString()
		}
	}
	return labels
}
