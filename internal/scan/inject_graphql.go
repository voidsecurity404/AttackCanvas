package scan

import (
	"bytes"
	"context"
	"net/http"
	"net/url"
	"strings"

	"attackcanvas/internal/graph"
)

// graphQLPaths are the conventional locations a GraphQL endpoint is served at.
var graphQLPaths = []string{"/graphql", "/api/graphql", "/v1/graphql", "/query", "/graphiql", "/graphql/console"}

// introspectionQuery is the smallest query that proves introspection is on.
const introspectionQuery = `{"query":"{__schema{queryType{name}}}"}`

// checkGraphQL looks for a GraphQL endpoint with introspection enabled. An open
// introspection endpoint hands an attacker the entire API schema — every type,
// field, query and mutation — so it should be off in production. The check
// probes discovered GraphQL-looking URLs and the conventional paths under each
// live web root, and reports any endpoint whose introspection reply is honoured.
func (in *injector) checkGraphQL(ctx context.Context) {
	seen := map[string]bool{}
	var endpoints []string
	add := func(raw string) {
		pu, err := url.Parse(raw)
		if err != nil || (pu.Scheme != "http" && pu.Scheme != "https") {
			return
		}
		e := pu.Scheme + "://" + pu.Host + pu.Path
		if seen[e] || !inScopeURL(in.c, e) {
			return
		}
		seen[e] = true
		endpoints = append(endpoints, e)
	}
	// 1. URLs already discovered that look like a GraphQL endpoint.
	for _, u := range in.c.ListByType(graph.NodeURL) {
		lu := strings.ToLower(u)
		if strings.Contains(lu, "graphql") || strings.Contains(lu, "graphiql") {
			add(u)
		}
	}
	// 2. Conventional paths under each live web root.
	for _, base := range liveBaseURLs(in.c) {
		for _, p := range graphQLPaths {
			add(base + p)
		}
	}

	for _, e := range endpoints {
		if ctx.Err() != nil || in.overBudget() {
			break
		}
		if in.graphQLIntrospects(ctx, e) {
			cand := injCandidate{method: "POST", action: e, test: "introspection", enc: encJSON}
			in.report(cand, "graphql", "medium",
				"GraphQL: включена интроспекция",
				"Эндпоинт GraphQL отвечает на запрос интроспекции и раскрывает всю схему API — типы, поля, запросы и мутации. В продакшене интроспекцию следует отключить.",
				"POST "+e+"\nbody: "+introspectionQuery+"\nresponse contains \"__schema\": introspection is enabled.")
		}
	}
	in.c.Flush()
}

// graphQLIntrospects reports whether the endpoint honours an introspection
// query — a JSON reply that carries the schema under data.__schema.
func (in *injector) graphQLIntrospects(ctx context.Context, endpoint string) bool {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader([]byte(introspectionQuery)))
	if err != nil {
		return false
	}
	req.Header.Set("Content-Type", "application/json")
	res := in.do(ctx, req)
	if !res.ok || res.status != 200 {
		return false
	}
	if ct := strings.ToLower(res.header.Get("Content-Type")); ct != "" && !strings.Contains(ct, "json") {
		return false
	}
	return strings.Contains(res.body, "__schema") && strings.Contains(res.body, "queryType")
}
