package agentfleet

import (
	"reflect"
	"testing"
)

func TestNamespacedFileCreateArgs(t *testing.T) {
	for _, test := range []struct {
		name string
		kind string
		want []string
	}{
		{
			name: "generic secret",
			kind: "secret",
			want: []string{"--namespace", "run-canary", "create", "secret", "generic", "agentfleet-control", "--from-file=token=/protected/control-token", "--dry-run=client", "-o", "yaml"},
		},
		{
			name: "configmap",
			kind: "configmap",
			want: []string{"--namespace", "run-canary", "create", "configmap", "agentfleet-control", "--from-file=token=/protected/control-token", "--dry-run=client", "-o", "yaml"},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := namespacedFileCreateArgs("run-canary", test.kind, "agentfleet-control", "token", "/protected/control-token")
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, test.want) {
				t.Fatalf("args = %#v, want %#v", got, test.want)
			}
		})
	}
}

func TestNamespacedFileCreateArgsRejectsUnsupportedKind(t *testing.T) {
	if _, err := namespacedFileCreateArgs("run-canary", "serviceaccount", "agentfleet-control", "token", "/protected/control-token"); err == nil {
		t.Fatal("unsupported kind was accepted")
	}
}
