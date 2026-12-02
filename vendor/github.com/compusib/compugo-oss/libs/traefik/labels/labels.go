// Package labels reads the settings of a Traefik plugin from label lines: the lines a compose file writes for a
// service's middleware of the plugin.
//
//	traefik.http.middlewares.docs-policy.plugin.policy.Scopes: stack.docs.view
//	traefik.http.middlewares.docs-policy.plugin.policy.Missing: login
//
// Compose reads such lines as labels of the service's container, and Traefik hands the plugin their settings. A
// cluster's Middleware has no labels: it takes the same lines whole, as one setting of the plugin (Labels), and the
// plugin reads them with Settings. So a service writes its lines once, and both get the same settings.
//
// The lines are read with Traefik's own code for a container's labels (internal/paerser), and the result is what
// Traefik hands a plugin for them: a text for a value, a list for bracketed entries, a map for named and for dotted
// ones. It is plain Go on the standard library: a Traefik plugin runs interpreted, under Yaegi.
package labels

import (
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"

	parser "github.com/compusib/compugo-oss/libs/traefik/internal/paerser"
)

// Settings is the settings of a plugin as its label lines give them: what Traefik would have handed the plugin had
// the lines been labels of a container. lines is the setting as Traefik hands it over, a map of label to value.
//
// The lines are those of one middleware's plugin, whatever the two are named. A line of anything else (a router, a
// service, another label) is passed over. Lines of two middlewares, of two plugins, or of a middleware that is not
// a plugin's are an error, which names the setting as Labels.
func Settings(lines any) (map[string]any, error) {
	given, ok := lines.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("Labels is a map of a service's label lines, not %T", lines)
	}
	texts := make(map[string]string, len(given))
	for key, value := range given {
		texts[key] = text(value)
	}
	plugin, err := pluginNode(texts)
	if err != nil {
		return nil, err
	}
	return rawMap(plugin)
}

// text is a label's value as compose writes it for a container: a text as it is, a switch as true or false, a
// number in digits.
func text(value any) string {
	switch v := value.(type) {
	case string:
		return v
	case bool:
		return strconv.FormatBool(v)
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	case nil:
		return ""
	default:
		return fmt.Sprint(v)
	}
}

// pluginNode is the node of the one middleware's one plugin among the labels:
// traefik.http.middlewares.<name>.plugin.<name>.
func pluginNode(labels map[string]string) (*parser.Node, error) {
	const none = "Labels holds no setting of a middleware's plugin (traefik.http.middlewares.<name>.plugin.<name>.<setting>)"
	root, err := parser.DecodeToNode(labels, parser.DefaultRootName, "traefik.http.middlewares.")
	if err != nil {
		return nil, fmt.Errorf("Labels: %w", err)
	}
	if root == nil {
		return nil, errors.New(none)
	}
	middlewares := root
	for _, name := range []string{"http", "middlewares"} {
		middlewares = child(middlewares, name)
		if middlewares == nil {
			return nil, errors.New(none)
		}
	}
	if len(middlewares.Children) != 1 {
		return nil, fmt.Errorf("Labels holds the lines of %s: it is one middleware's", names(middlewares.Children))
	}
	middleware := middlewares.Children[0]
	plugins := child(middleware, "plugin")
	if plugins == nil || len(middleware.Children) != 1 {
		return nil, fmt.Errorf("%s: the middleware %s sets %s", none, middleware.Name, names(middleware.Children))
	}
	if len(plugins.Children) != 1 {
		return nil, fmt.Errorf("Labels holds the lines of the plugins %s of the middleware %s: it is one plugin's", names(plugins.Children), middleware.Name)
	}
	return plugins.Children[0], nil
}

func child(node *parser.Node, name string) *parser.Node {
	for _, c := range node.Children {
		if strings.EqualFold(c.Name, name) {
			return c
		}
	}
	return nil
}

func names(nodes []*parser.Node) string {
	list := make([]string, 0, len(nodes))
	for _, node := range nodes {
		list = append(list, node.Name)
	}
	sort.Strings(list)
	return strings.Join(list, ", ")
}

// rawMap is the settings below a node as Traefik hands them to a plugin. Traefik's code panics where a name is a
// value in one line and a map in another; here that is an error.
func rawMap(node *parser.Node) (settings map[string]any, err error) {
	defer func() {
		if r := recover(); r != nil {
			settings, err = nil, fmt.Errorf("Labels: %v", r)
		}
	}()
	return parser.RawMap(node), nil
}
