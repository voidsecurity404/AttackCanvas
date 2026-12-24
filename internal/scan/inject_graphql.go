package scan

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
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
			// With the schema in hand, test string arguments for injection.
			in.graphQLInjectArgs(ctx, e)
		}
	}
	in.c.Flush()
}

// GraphQL introspection shapes, enough to read query fields and their argument
// types.
type gqlType struct {
	Kind   string   `json:"kind"`
	Name   string   `json:"name"`
	OfType *gqlType `json:"ofType"`
}

type gqlField struct {
	Name string `json:"name"`
	Args []struct {
		Name string  `json:"name"`
		Type gqlType `json:"type"`
	} `json:"args"`
}

// fieldsQuery reads the query type's fields and their argument types.
const fieldsQuery = `{"query":"{__schema{queryType{fields{name args{name type{kind name ofType{kind name ofType{kind name}}}}}}}}"}`

// scalarName unwraps NON_NULL/LIST wrappers and returns the base scalar's name.
func scalarName(t gqlType) string {
	for i := 0; i < 5; i++ {
		if t.Kind == "SCALAR" {
			return t.Name
		}
		if t.OfType == nil {
			return ""
		}
		t = *t.OfType
	}
	return ""
}

// graphQLInjectArgs confirms injection into a GraphQL query argument the only
// safe way: error-based. For each query field that takes a String/ID argument,
// it sends a benign value and a broken-quote value and reports only when the
// broken quote makes the server emit a database error the benign value did not.
// It never fabricates a finding from a GraphQL validation error.
func (in *injector) graphQLInjectArgs(ctx context.Context, endpoint string) {
	res := in.gqlPost(ctx, endpoint, fieldsQuery)
	if !res.ok || res.status != 200 {
		return
	}
	var parsed struct {
		Data struct {
			Schema struct {
				QueryType struct {
					Fields []gqlField `json:"fields"`
				} `json:"queryType"`
			} `json:"__schema"`
		} `json:"data"`
	}
	if json.Unmarshal([]byte(res.body), &parsed) != nil {
		return
	}

	const maxFields = 6
	checked := 0
	for _, f := range parsed.Data.Schema.QueryType.Fields {
		if ctx.Err() != nil || in.overBudget() || checked >= maxFields {
			return
		}
		// First String/ID argument of this field.
		argName := ""
		for _, a := range f.Args {
			if s := scalarName(a.Type); s == "String" || s == "ID" {
				argName = a.Name
				break
			}
		}
		if argName == "" {
			continue
		}
		checked++

		base := in.gqlPost(ctx, endpoint, gqlArgQuery(f.Name, argName, "acx"+randAlnum(6)))
		if !base.ok || dbErrorKind(base.body) != "" || nosqlErrorKind(base.body) != "" {
			continue // can't tell an injected error from a pre-existing one
		}
		for _, suffix := range []string{"'", "`", "')"} {
			if ctx.Err() != nil || in.overBudget() {
				return
			}
			bad := in.gqlPost(ctx, endpoint, gqlArgQuery(f.Name, argName, "acx"+randAlnum(6)+suffix))
			if !bad.ok {
				continue
			}
			engine := dbErrorKind(bad.body)
			if engine == "" {
				engine = nosqlErrorKind(bad.body)
			}
			if engine != "" {
				cand := injCandidate{method: "POST", action: endpoint, test: f.Name + "." + argName, enc: encJSON}
				in.report(cand, "graphql-inject", "critical",
					"GraphQL: инъекция в аргумент (ошибка базы: "+engine+")",
					"Аргумент «"+argName+"» поля «"+f.Name+"» GraphQL попадает в запрос к базе данных без экранирования: полезная нагрузка вызвала ошибку, которой нет при обычном запросе.",
					"POST "+endpoint+"\n"+gqlArgQuery(f.Name, argName, "…"+suffix)+"\n\nengine: "+engine+"\n"+firstLine(bad.body))
				break
			}
		}
	}
}

// gqlArgQuery builds a JSON GraphQL request body that calls field(arg: "value")
// and selects __typename. value is placed inside a GraphQL string literal.
func gqlArgQuery(field, arg, value string) string {
	q := fmt.Sprintf("{ %s(%s: %q) { __typename } }", field, arg, value)
	body, err := json.Marshal(map[string]string{"query": q})
	if err != nil {
		return `{"query":""}`
	}
	return string(body)
}

// gqlPost sends a JSON GraphQL request body to the endpoint.
func (in *injector) gqlPost(ctx context.Context, endpoint, body string) injResult {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader([]byte(body)))
	if err != nil {
		return injResult{}
	}
	req.Header.Set("Content-Type", "application/json")
	return in.do(ctx, req)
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
