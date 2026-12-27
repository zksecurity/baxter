package hetznerroute

import (
	"strings"
	"testing"
)

// Each route has one name, and no other route has it.
func TestNames(t *testing.T) {
	seen := map[string]string{}
	for _, op := range Operations {
		if other := seen[op.Name]; other != "" {
			t.Errorf("%s is %s and %s", op.Name, other, op.Route.Template)
		}
		seen[op.Name] = op.Route.Template
		if len(op.Args) != len(op.Route.IDParams) {
			t.Errorf("%s: %q for %q", op.Name, op.Args, op.Route.IDParams)
		}
		path := "/v1" + strings.NewReplacer("{id}", "7", "{action_id}", "8", "{snapshot_id}", "8", "{subaccount_id}", "8",
			"{id_or_name}", "acme.dev", "{rr_name}", "www", "{rr_type}", "A").Replace(op.Route.Template)
		got, ids, ok := NameOf(op.Route.API, op.Route.Method, path)
		if !ok || got.Name != op.Name || len(ids) != len(op.Args) {
			t.Errorf("%s %s: %s %q", op.Route.Method, path, got.Name, ids)
		}
	}
	if len(seen) != len(CloudRoutes)+len(HetznerRoutes) {
		t.Errorf("%d names", len(seen))
	}
	for name, template := range map[string]string{
		"hcloud.server.delete":          "/servers/{id}",
		"hcloud.server.get_metrics":     "/servers/{id}/metrics",
		"hcloud.server.list_actions":    "/servers/{id}/actions",
		"hcloud.zone.get_zonefile":      "/zones/{id_or_name}/zonefile",
		"hcloud.server_action.list":     "/servers/actions",
		"hcloud.zone_rrset.set_records": "/zones/{id_or_name}/rrsets/{rr_name}/{rr_type}/actions/set_records",
		"storage.box.create":            "/storage_boxes",
		"storage.box_snapshot.list":     "/storage_boxes/{id}/snapshots",
	} {
		if seen[name] != template {
			t.Errorf("%s is %q", name, seen[name])
		}
	}
}
