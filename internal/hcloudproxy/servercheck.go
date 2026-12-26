package hcloudproxy

import (
	"context"
	"fmt"
	"github.com/zksecurity/baxter/internal/auditlog"
	"net/http"
	"strconv"
)

// checkServerDeleteDeps enforces that deleting a server never detaches or
// auto-deletes a resource outside the grant (Astra recheck 1). The provider
// detaches volumes, Primary IPs, Floating IPs, networks, firewalls and the
// placement group, deletes Primary IPs marked auto_delete, and drops the
// server from load balancer targets. Every one of these must be in scope; a
// response that does not list them fails the request.
//
// Firewalls and load balancers outside the scope are accepted only when they
// reach this server through a label selector that matches it, because
// deleting the server leaves their definition unchanged.
func checkServerDeleteDeps(
	ctx context.Context,
	fetched map[string]any,
	granted []LabelRequirement,
	resolver *scopeResolver,
) *policyError {
	const what = "server"
	serverID, hasID, err := extractOptionalPositiveInt(fetched, "id")
	if err != nil || !hasID {
		return invalidUpstreamResource(what, "id")
	}
	pub, pErr := requiredUpstreamObject(fetched, "public_net", what)
	if pErr != nil {
		return pErr
	}
	primaryIPs, pErr := serverPrimaryIPIDs(pub)
	if pErr != nil {
		return pErr
	}
	floatingIPs, pErr := requiredUpstreamIDList(pub, "floating_ips", "server public_net")
	if pErr != nil {
		return pErr
	}
	firewallEntries, pErr := requiredUpstreamArray(pub, "firewalls", "server public_net")
	if pErr != nil {
		return pErr
	}
	var firewalls []int64
	for _, item := range firewallEntries {
		m, ok := item.(map[string]any)
		if !ok {
			return invalidUpstreamResource(what, "public_net.firewalls")
		}
		id, ok, err := extractOptionalPositiveInt(m, "id")
		if err != nil || !ok {
			return invalidUpstreamResource(what, "public_net.firewalls.id")
		}
		firewalls = append(firewalls, id)
	}
	networks, pErr := serverNetworkIDs(fetched)
	if pErr != nil {
		return pErr
	}
	volumes, pErr := requiredUpstreamIDList(fetched, "volumes", what)
	if pErr != nil {
		return pErr
	}
	loadBalancers, pErr := requiredUpstreamIDList(fetched, "load_balancers", what)
	if pErr != nil {
		return pErr
	}
	var placementGroups []int64
	if id, has, pErr := optionalUpstreamRefID(fetched, "placement_group", what); pErr != nil {
		return pErr
	} else if has {
		placementGroups = append(placementGroups, id)
	}

	for _, dep := range []struct {
		resType string
		ids     []int64
	}{
		{"volume", volumes},
		{"primary_ip", primaryIPs},
		{"floating_ip", floatingIPs},
		{"network", networks},
		{"placement_group", placementGroups},
	} {
		if _, pErr := resolver.verifyIDsInScope(ctx, dep.resType, dep.ids, granted); pErr != nil {
			return serverAttachmentDenied(pErr, dep.resType, "deleting it would detach or delete that resource")
		}
	}
	serverLabels, err := extractLabelsMap(fetched["labels"])
	if err != nil {
		return invalidUpstreamResource(what, "labels")
	}
	for _, id := range firewalls {
		if pErr := checkForeignServerHolder(ctx, "firewall", "applied_to", id, serverID, serverLabels, granted, resolver); pErr != nil {
			return pErr
		}
	}
	for _, id := range loadBalancers {
		if pErr := checkForeignServerHolder(ctx, "load_balancer", "targets", id, serverID, serverLabels, granted, resolver); pErr != nil {
			return pErr
		}
	}
	return nil
}

func serverPrimaryIPIDs(publicNet map[string]any) ([]int64, *policyError) {
	var primaryIPs []int64
	for _, family := range []string{"ipv4", "ipv6"} {
		id, has, pErr := optionalUpstreamRefID(publicNet, family, "server public_net")
		if pErr != nil {
			return nil, pErr
		}
		if has {
			primaryIPs = append(primaryIPs, id)
		}
	}
	return primaryIPs, nil
}

func serverNetworkIDs(fetched map[string]any) ([]int64, *policyError) {
	privateNet, pErr := requiredUpstreamArray(fetched, "private_net", "server")
	if pErr != nil {
		return nil, pErr
	}
	var networks []int64
	for _, item := range privateNet {
		m, ok := item.(map[string]any)
		if !ok {
			return nil, invalidUpstreamResource("server", "private_net")
		}
		id, ok, err := extractOptionalPositiveInt(m, "network")
		if err != nil || !ok {
			return nil, invalidUpstreamResource("server", "private_net.network")
		}
		networks = append(networks, id)
	}
	return networks, nil
}

func serverAttachmentDenied(pErr *policyError, resType, effect string) *policyError {
	if pErr.status != http.StatusForbidden {
		return pErr
	}
	return &policyError{
		status:  http.StatusForbidden,
		reason:  auditlog.DenialCrossResourceDenied,
		refused: pErr.refused,
		message: fmt.Sprintf("server has an attached %s outside grant scope; %s", resType, effect),
	}
}

// attachmentCheck verifies what is attached to fetched, the target of a request
// with the given body.
type attachmentCheck func(ctx context.Context, fetched, body map[string]any, granted []LabelRequirement, resolver *scopeResolver) *policyError

// attachmentRule says how an operation treats what is attached to its target:
// either check verifies it, or noCheck gives the reason why it need not.
type attachmentRule struct {
	check   attachmentCheck
	noCheck string
}

const (
	noCheckOwnFields  = "only changes fields of the resource itself"
	noCheckProtection = "only sets flags of the resource; deleting or rebuilding it checks what is attached"
	noCheckPower      = "only changes the state of the server itself"
	noCheckReference  = "affects only the resource named in the body, which is checked with the other references"
	noCheckStorageBox = "a storage box is attached to nothing; its snapshots and subaccounts belong to it"
)

// attachmentRules has one entry per action, dangerous operation and update of
// an existing resource. One without an entry is refused under a label-scoped
// grant. Deletes always check what is attached.
var attachmentRules = map[string]attachmentRule{
	"certificate:retry":  {noCheck: "only repeats a failed issuance or renewal; load balancers keep using the same certificate"},
	"certificate:update": {noCheck: noCheckOwnFields},

	"firewall:apply_to_resources":    {noCheck: noCheckReference},
	"firewall:remove_from_resources": {noCheck: noCheckReference},
	"firewall:set_rules":             {check: checkAttached("firewall")},
	"firewall:update":                {noCheck: noCheckOwnFields},

	"floating_ip:assign":            {check: checkAttached("floating_ip")},
	"floating_ip:change_dns_ptr":    {check: checkAttached("floating_ip")},
	"floating_ip:change_protection": {noCheck: noCheckProtection},
	"floating_ip:unassign":          {check: checkAttached("floating_ip")},
	"floating_ip:update":            {noCheck: noCheckOwnFields},

	"image:change_protection": {noCheck: noCheckProtection},
	"image:update":            {noCheck: noCheckOwnFields},

	// Changing a load balancer changes the traffic of all its targets.
	"load_balancer:add_service":              {check: checkAttached("load_balancer")},
	"load_balancer:add_target":               {check: checkAttached("load_balancer")},
	"load_balancer:attach_to_network":        {check: checkAttached("load_balancer")},
	"load_balancer:change_algorithm":         {check: checkAttached("load_balancer")},
	"load_balancer:change_dns_ptr":           {check: checkAttached("load_balancer")},
	"load_balancer:change_protection":        {noCheck: noCheckProtection},
	"load_balancer:change_type":              {check: checkAttached("load_balancer")},
	"load_balancer:delete_service":           {check: checkAttached("load_balancer")},
	"load_balancer:detach_from_network":      {check: checkAttached("load_balancer")},
	"load_balancer:disable_public_interface": {check: checkAttached("load_balancer")},
	"load_balancer:enable_public_interface":  {check: checkAttached("load_balancer")},
	"load_balancer:remove_target":            {check: checkAttached("load_balancer")},
	"load_balancer:update":                   {noCheck: noCheckOwnFields},
	"load_balancer:update_service":           {check: checkAttached("load_balancer")},

	"network:add_route":         {check: checkAttached("network")},
	"network:add_subnet":        {check: checkAttached("network")},
	"network:change_ip_range":   {check: checkAttached("network")},
	"network:change_protection": {noCheck: noCheckProtection},
	"network:delete_route":      {check: checkAttached("network")},
	"network:delete_subnet":     {check: checkAttached("network")},
	"network:update":            {noCheck: "changes the name and labels; expose_routes_to_vswitch needs unscoped hcloud:dangerous"},

	"placement_group:update": {noCheck: noCheckOwnFields},

	"primary_ip:assign":            {check: checkAttached("primary_ip")},
	"primary_ip:change_dns_ptr":    {check: checkAttached("primary_ip")},
	"primary_ip:change_protection": {noCheck: noCheckProtection},
	"primary_ip:unassign":          {check: checkAttached("primary_ip")},
	"primary_ip:update":            {check: checkPrimaryIPUpdate},

	"server:add_to_placement_group":      {noCheck: noCheckReference},
	"server:attach_iso":                  {check: checkServerAccessDeps},
	"server:attach_to_network":           {noCheck: noCheckReference},
	"server:change_alias_ips":            {noCheck: noCheckReference},
	"server:change_dns_ptr":              {noCheck: "names the address the server itself uses; Hetzner creates Primary IPs without labels"},
	"server:change_protection":           {noCheck: noCheckProtection},
	"server:change_type":                 {noCheck: noCheckPower},
	"server:create_image":                {noCheck: "copies the server's own disk, not its volumes"},
	"server:detach_from_network":         {noCheck: "leaving a network affects only the server itself"},
	"server:detach_iso":                  {noCheck: noCheckPower},
	"server:disable_backup":              {noCheck: "deletes backups, which belong to the server"},
	"server:disable_rescue":              {noCheck: noCheckPower},
	"server:enable_backup":               {noCheck: "copies the server's own disk, not its volumes"},
	"server:enable_rescue":               {check: checkServerAccessDeps},
	"server:poweroff":                    {noCheck: noCheckPower},
	"server:poweron":                     {noCheck: noCheckPower},
	"server:reboot":                      {noCheck: noCheckPower},
	"server:rebuild":                     {check: checkServerAccessDeps},
	"server:remove_from_placement_group": {check: checkServerPlacementGroup},
	"server:request_console":             {check: checkServerAccessDeps},
	"server:reset":                       {noCheck: noCheckPower},
	"server:reset_password":              {check: checkServerAccessDeps},
	"server:shutdown":                    {noCheck: noCheckPower},
	"server:update":                      {noCheck: noCheckOwnFields},

	"ssh_key:update": {noCheck: noCheckOwnFields},

	"volume:attach":            {check: checkAttached("volume")},
	"volume:change_protection": {noCheck: noCheckProtection},
	"volume:detach":            {check: checkAttached("volume")},
	"volume:resize":            {check: checkAttached("volume")},
	"volume:update":            {noCheck: noCheckOwnFields},

	"storage_box:change_protection":                    {noCheck: noCheckStorageBox},
	"storage_box:change_type":                          {noCheck: noCheckStorageBox},
	"storage_box:disable_snapshot_plan":                {noCheck: noCheckStorageBox},
	"storage_box:enable_snapshot_plan":                 {noCheck: noCheckStorageBox},
	"storage_box:reset_password":                       {noCheck: noCheckStorageBox},
	"storage_box:rollback_snapshot":                    {noCheck: noCheckStorageBox},
	"storage_box:update":                               {noCheck: noCheckStorageBox},
	"storage_box:update_access_settings":               {noCheck: noCheckStorageBox},
	"storage_box_snapshot:update":                      {noCheck: noCheckStorageBox},
	"storage_box_subaccount:change_home_directory":     {noCheck: noCheckStorageBox},
	"storage_box_subaccount:create":                    {noCheck: noCheckStorageBox},
	"storage_box_subaccount:reset_subaccount_password": {noCheck: noCheckStorageBox},
	"storage_box_subaccount:update":                    {noCheck: noCheckStorageBox},
	"storage_box_subaccount:update_access_settings":    {noCheck: noCheckStorageBox},
}

func attachmentRuleKey(rt Route) string {
	op := rt.Action
	if op == "" {
		op = "create"
		if rt.Class == ClassModify {
			op = "update"
		}
	}
	return rt.ResourceType + ":" + op
}

// checkAttachmentRule applies the attachment rule of an operation.
func checkAttachmentRule(
	ctx context.Context,
	rt Route,
	fetched, body map[string]any,
	granted []LabelRequirement,
	resolver *scopeResolver,
) *policyError {
	rule := attachmentRules[attachmentRuleKey(rt)]
	if rule.check != nil {
		return rule.check(ctx, fetched, body, granted, resolver)
	}
	if rule.noCheck == "" {
		return &policyError{
			status:  http.StatusForbidden,
			reason:  auditlog.DenialUnclassifiedAction,
			refused: true,
			message: "action is not in the reviewed policy allowlist",
		}
	}
	return nil
}

// checkAttached requires everything attached to the target to be in scope.
func checkAttached(resourceType string) attachmentCheck {
	return func(ctx context.Context, fetched, _ map[string]any, granted []LabelRequirement, resolver *scopeResolver) *policyError {
		return checkExistingAttachments(ctx, resourceType, fetched, granted, resolver, false)
	}
}

// checkPrimaryIPUpdate checks the server of a Primary IP only for auto_delete,
// which decides whether the server loses its address for good.
func checkPrimaryIPUpdate(ctx context.Context, fetched, body map[string]any, granted []LabelRequirement, resolver *scopeResolver) *policyError {
	if _, ok := body["auto_delete"]; !ok {
		return nil
	}
	return checkExistingAttachments(ctx, "primary_ip", fetched, granted, resolver, false)
}

// checkServerPlacementGroup: leaving a placement group changes that group, so
// it must be in scope too (R2).
func checkServerPlacementGroup(ctx context.Context, fetched, _ map[string]any, granted []LabelRequirement, resolver *scopeResolver) *policyError {
	id, has, pErr := optionalUpstreamRefID(fetched, "placement_group", "server")
	if pErr != nil || !has {
		return pErr
	}
	_, pErr = resolver.verifyIDsInScope(ctx, "placement_group", []int64{id}, granted)
	return pErr
}

// checkServerAccessDeps is for operations that give control of the running
// system: root can read and change every attached volume and reach every
// member of its private networks, so these must be in scope. The other
// attachments (IPs, firewalls, load balancers, placement group) hold no data
// of their own and cannot be changed from inside the server.
func checkServerAccessDeps(ctx context.Context, fetched, _ map[string]any, granted []LabelRequirement, resolver *scopeResolver) *policyError {
	volumes, pErr := requiredUpstreamIDList(fetched, "volumes", "server")
	if pErr != nil {
		return pErr
	}
	networkIDs, pErr := serverNetworkIDs(fetched)
	if pErr != nil {
		return pErr
	}
	if _, pErr := resolver.verifyIDsInScope(ctx, "volume", volumes, granted); pErr != nil {
		return serverAttachmentDenied(pErr, "volume", "this action would give access to it")
	}
	networks, pErr := resolver.verifyIDsInScope(ctx, "network", networkIDs, granted)
	if pErr != nil {
		return serverAttachmentDenied(pErr, "network", "this action would give access to it")
	}
	for _, network := range networks {
		if pErr := checkExistingAttachments(ctx, "network", network, granted, resolver, false); pErr != nil {
			if pErr.status == http.StatusForbidden {
				// The caller may have no read access, so name no resource.
				return &policyError{
					status:  http.StatusForbidden,
					reason:  auditlog.DenialCrossResourceDenied,
					message: "server is in a network with a Robot vSwitch or with members outside grant scope; this action would give access to them",
				}
			}
			return pErr
		}
	}
	return nil
}

// checkForeignServerHolder allows a firewall or load balancer that lists the
// server when it is in scope, or when it is outside the scope and reaches the
// server only through a label selector that matches the server's labels. Any
// other evidence (a direct entry, no matching selector, an entry without a
// known type) refuses the delete.
func checkForeignServerHolder(
	ctx context.Context,
	resType, listKey string,
	holderID, serverID int64,
	serverLabels map[string]string,
	granted []LabelRequirement,
	resolver *scopeResolver,
) *policyError {
	meta := cloudResourceMeta[resType]
	obj, err := resolver.getSingle(ctx, meta.collectionPath, strconv.FormatInt(holderID, 10), meta.wrapperKey)
	if err != nil {
		return mapUpstreamFetchError(err, auditlog.DenialCrossResourceDenied, fmt.Sprintf("attached %s %d not found", resType, holderID))
	}
	labels, err := extractLabelsMap(obj["labels"])
	if err != nil {
		return &policyError{
			status:  http.StatusBadGateway,
			reason:  auditlog.DenialPreflightInvalidLabels,
			message: "upstream resource returned invalid labels",
		}
	}
	if labelsMatchGranted(labels, granted) {
		return nil
	}
	entries, pErr := requiredUpstreamArray(obj, listKey, resType)
	if pErr != nil {
		return pErr
	}
	selected := false
	for _, item := range entries {
		m, ok := item.(map[string]any)
		if !ok {
			return invalidUpstreamResource(resType, listKey)
		}
		typ, hasType, err := extractOptionalString(m, "type")
		if err != nil || !hasType {
			return invalidUpstreamResource(resType, listKey+".type")
		}
		switch typ {
		case "server":
			srv, ok := m["server"].(map[string]any)
			if !ok {
				return invalidUpstreamResource(resType, listKey+".server")
			}
			id, ok, err := extractOptionalPositiveInt(srv, "id")
			if err != nil || !ok {
				return invalidUpstreamResource(resType, listKey+".server.id")
			}
			if id == serverID {
				return &policyError{
					status:  http.StatusForbidden,
					reason:  auditlog.DenialCrossResourceDenied,
					message: fmt.Sprintf("server is a direct member of %s %d outside grant scope; deleting it would change that resource", resType, holderID),
				}
			}
		case "label_selector":
			sel, ok := m["label_selector"].(map[string]any)
			if !ok {
				return invalidUpstreamResource(resType, listKey+".label_selector")
			}
			selector, hasSel, err := extractOptionalString(sel, "selector")
			if err != nil || !hasSel {
				return invalidUpstreamResource(resType, listKey+".label_selector.selector")
			}
			match, err := selectorMatches(selector, serverLabels)
			if err != nil {
				return invalidUpstreamResource(resType, listKey+".label_selector.selector")
			}
			selected = selected || match
		case "ip":
			if resType != "load_balancer" {
				return invalidUpstreamResource(resType, listKey+".type")
			}
		default:
			return invalidUpstreamResource(resType, listKey+".type")
		}
	}
	if !selected {
		return &policyError{
			status:  http.StatusForbidden,
			reason:  auditlog.DenialCrossResourceDenied,
			message: fmt.Sprintf("server lists %s %d outside grant scope, but none of its label selectors matches the server", resType, holderID),
		}
	}
	return nil
}

// checkBackupDestruction requires hcloud:dangerous for requests that destroy
// backups: deleting a server deletes the backups bound to it, and deleting a
// backup image removes a recovery copy, the same effect as disable_backup.
// Converting a backup image to a snapshot ends this protection, so it counts
// as well: nothing marks the snapshot as a former backup when it is deleted.
// With a label-scoped dangerous grant the server (or the backup's source
// server) must be in that scope.
func checkBackupDestruction(
	ctx context.Context,
	caps grantCapabilities,
	resolver *scopeResolver,
	matched *MatchedRoute,
) *policyError {
	rt := matched.Route
	denied := func(what string) *policyError {
		return &policyError{
			status:  http.StatusForbidden,
			reason:  auditlog.DenialDangerousNotGranted,
			grant:   grantDangerous,
			message: what + " and requires hcloud:dangerous",
		}
	}
	switch rt.ResourceType {
	case "server":
		srv, err := resolver.getSingle(ctx, "/servers", matched.PrimaryID, "server")
		if err != nil {
			return mapUpstreamFetchError(err, auditlog.DenialResourceNotInScope, "target resource not found or outside grant scope")
		}
		if pErr := requireUpstreamKey(srv, "backup_window", "server"); pErr != nil {
			return pErr
		}
		window, enabled, err := extractOptionalString(srv, "backup_window")
		if err != nil {
			return invalidUpstreamResource("server", "backup_window")
		}
		enabled = enabled && window != ""
		hasBackups, pErr := resolver.serverHasBoundBackups(ctx, matched.PrimaryID)
		if pErr != nil {
			return pErr
		}
		if !enabled && !hasBackups {
			return nil
		}
		all, labels, ok := effectiveDangerousScope(caps)
		if !ok {
			return denied("deleting a server with backups destroys backups")
		}
		if all {
			return nil
		}
		srvLabels, err := extractLabelsMap(srv["labels"])
		if err != nil {
			return &policyError{
				status:  http.StatusBadGateway,
				reason:  auditlog.DenialPreflightInvalidLabels,
				message: "upstream resource returned invalid labels",
			}
		}
		if !labelsMatchGranted(srvLabels, labels) {
			return denied("deleting a server with backups outside the hcloud:dangerous scope destroys backups")
		}
		return nil

	case "image":
		img, err := resolver.getSingle(ctx, "/images", matched.PrimaryID, "image")
		if err != nil {
			return mapUpstreamFetchError(err, auditlog.DenialResourceNotInScope, "target resource not found or outside grant scope")
		}
		if pErr := requireUpstreamKey(img, "type", "image"); pErr != nil {
			return pErr
		}
		imgType, typed, err := extractOptionalString(img, "type")
		if err != nil || !typed {
			return invalidUpstreamResource("image", "type")
		}
		if imgType != "backup" {
			return nil
		}
		all, labels, ok := effectiveDangerousScope(caps)
		if !ok {
			if rt.Class == ClassModify {
				return denied("converting a backup image to a snapshot lets it be deleted")
			}
			return denied("deleting a backup image destroys backups")
		}
		if all {
			return nil
		}
		return resolver.checkPrivateImageInScope(ctx, img, labels)
	}
	return nil
}

// checkImageDiskAccess enforces N1: a server booted from a snapshot or backup
// receives the disk contents captured in that image, so creating one needs
// hcloud:dangerous, intersected with the write scope like every other
// dangerous operation. Public system and app images stay plain write.
func checkImageDiskAccess(
	ctx context.Context,
	caps grantCapabilities,
	resolver *scopeResolver,
	col *collectedRefs,
) *policyError {
	for _, ref := range col.images {
		objs, pErr := resolver.resolveImageRef(ctx, ref)
		if pErr != nil {
			return pErr
		}
		private, pErr := imagesArePrivate(ref, objs)
		if pErr != nil {
			return pErr
		}
		if !private {
			continue
		}
		dangerAll, dangerLabels, ok := effectiveDangerousScope(caps)
		if !ok {
			return &policyError{
				status:  http.StatusForbidden,
				reason:  auditlog.DenialDangerousNotGranted,
				grant:   grantDangerous,
				message: "creating a server from a snapshot or backup image requires hcloud:dangerous",
			}
		}
		if dangerAll {
			continue
		}
		if pErr := resolver.checkPrivateImageInScope(ctx, objs[0], dangerLabels); pErr != nil {
			return pErr
		}
	}
	return nil
}

// pinAndMarshal rewrites image and SSH key references to the immutable IDs
// they were authorized as (Astra 8) and returns the canonical body.
func pinAndMarshal(ctx context.Context, resolver *scopeResolver, body map[string]any, col *collectedRefs) ([]byte, *policyError) {
	if col != nil {
		for _, ref := range col.images {
			objs, pErr := resolver.resolveImageRef(ctx, ref)
			if pErr != nil {
				return nil, pErr
			}
			if _, pErr := imagesArePrivate(ref, objs); pErr != nil {
				return nil, pErr
			}
			if pErr := pinImageRef(ref, objs); pErr != nil {
				return nil, pErr
			}
		}
		if pErr := resolver.pinSSHKeyRefs(ctx, col); pErr != nil {
			return nil, pErr
		}
	}
	return marshalCanonicalBody(body)
}
