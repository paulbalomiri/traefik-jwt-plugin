package traefik_jwt_plugin

import (
	"fmt"
	"sort"
	"strings"

	"github.com/compusib/compugo-oss/libs/traefik/labels"
)

// The settings a service may write: its rules, its scope groups, or one rule's fields at the top; and the scopes of
// a group that writes none, where the service has its own.
var serviceSettings = []string{
	"Rules", "Groups", groupDefaultScopes,
	"Paths", "Methods", "Public", "Group", "Scopes", "RequestOtherGroupScopes", "Missing", "Priority",
	"ClaimChecks", "AdditionalChecks",
}

const groupDefaultScopes = "GroupDefaultScopes"

func sortedKeys(m map[string]interface{}) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

// settingsOfLabels reads the settings of a service from the service's docker labels, as a compose file writes them:
//
//	traefik.http.middlewares.docs-policy.plugin.policy.Scopes: stack.docs.view
//	traefik.http.middlewares.docs-policy.plugin.policy.Missing: login
//
// The lines are read by the settings library (its package labels), with Traefik's own code for a container's
// labels, and give the settings Traefik would have handed this plugin had the lines been labels of a container. So
// one block of lines serves both: compose reads it as labels, and a cluster's Middleware takes it whole as Labels.
//
// The lines are those of one middleware's plugin, whatever the two are named. A label of anything else (a router, a
// service) is passed over. A line that sets something other than a service's settings is an error: what a
// deployment's middlewares share is not a service's to write.
func settingsOfLabels(lines interface{}) (map[string]interface{}, error) {
	raw, err := labels.Settings(lines)
	if err != nil {
		return nil, err
	}
	settings := make(map[string]interface{}, len(raw))
	for key, value := range raw {
		name := ""
		for _, setting := range serviceSettings {
			if strings.EqualFold(key, setting) {
				name = setting
			}
		}
		if name == "" {
			return nil, fmt.Errorf("Labels sets %s, which is no setting of a service (%s)", key, strings.Join(serviceSettings, ", "))
		}
		settings[name] = value
	}
	return settings, nil
}
