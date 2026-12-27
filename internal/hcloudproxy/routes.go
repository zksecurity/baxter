package hcloudproxy

import "github.com/zksecurity/baxter/internal/hcloudproxy/hetznerroute"

// The route table is a package of its own, as policies use it too.
type (
	APIGroup     = hetznerroute.APIGroup
	RouteClass   = hetznerroute.RouteClass
	Route        = hetznerroute.Route
	MatchedRoute = hetznerroute.MatchedRoute
)

const (
	APICloud   = hetznerroute.APICloud
	APIHetzner = hetznerroute.APIHetzner

	ClassRead      = hetznerroute.ClassRead
	ClassCreate    = hetznerroute.ClassCreate
	ClassModify    = hetznerroute.ClassModify
	ClassDelete    = hetznerroute.ClassDelete
	ClassAction    = hetznerroute.ClassAction
	ClassDangerous = hetznerroute.ClassDangerous
	ClassRefused   = hetznerroute.ClassRefused
)

var (
	CloudRoutes   = hetznerroute.CloudRoutes
	HetznerRoutes = hetznerroute.HetznerRoutes
)
