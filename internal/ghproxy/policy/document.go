package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"

	"github.com/vektah/gqlparser/v2/ast"
	"github.com/vektah/gqlparser/v2/formatter"
	"github.com/vektah/gqlparser/v2/parser"

	"github.com/zksecurity/baxter/internal/decider/requestinfo"
)

var ErrDocumentTooLarge = errors.New("the GraphQL request exceeds the selection or argument limit")

// CanPlanDocument distinguishes an unknown query shape from a rejected
// argument or missing target on a recognized write. The latter is final.
func CanPlanDocument(err error) bool {
	return errors.Is(err, ErrUnmapped) || errors.Is(err, ErrGraphSchema) ||
		errors.Is(err, errRootAlias) || errors.Is(err, errDirective) || errors.Is(err, errFragment)
}

// SelectOperation strips unselected definitions before matching any of the
// native command shapes. In particular a multi-operation wrapper cannot
// turn a known mutation with a missing target into an unrecognized write.
func SelectOperation(req Request) (Request, error) {
	if req.OperationName == "" {
		return req, nil
	}
	if len(req.Query) > 64<<10 {
		return Request{}, ErrDocumentTooLarge
	}
	doc, err := parser.ParseQueryWithTokenLimit(&ast.Source{Input: req.Query}, 12000)
	if err != nil {
		return Request{}, ErrInvalid
	}
	if len(doc.Operations) == 1 && doc.Operations[0].Name == req.OperationName {
		return req, nil
	}
	var chosen *ast.OperationDefinition
	names := map[string]bool{}
	for _, op := range doc.Operations {
		if op.Name == "" || names[op.Name] {
			return Request{}, ErrInvalid
		}
		names[op.Name] = true
		if op.Name == req.OperationName {
			chosen = op
		}
	}
	if chosen == nil || !withinGraphLimits(doc, chosen.SelectionSet) {
		return Request{}, ErrInvalid
	}
	doc.Operations = ast.OperationList{chosen}
	fragments := map[string]*ast.FragmentDefinition{}
	for _, f := range doc.Fragments {
		if fragments[f.Name] != nil {
			return Request{}, ErrInvalid
		}
		fragments[f.Name] = f
	}
	doc.Fragments = nil
	var required func(ast.SelectionSet)
	required = func(set ast.SelectionSet) {
		for _, s := range set {
			switch f := s.(type) {
			case *ast.Field:
				required(f.SelectionSet)
			case *ast.InlineFragment:
				required(f.SelectionSet)
			case *ast.FragmentSpread:
				if def := fragments[f.Name]; def != nil {
					delete(fragments, f.Name)
					doc.Fragments = append(doc.Fragments, def)
					required(def.SelectionSet)
				}
			}
		}
	}
	required(chosen.SelectionSet)
	var b bytes.Buffer
	formatter.NewFormatter(&b).FormatQueryDocument(doc)
	req.Query = b.String()
	vars := map[string]any{}
	for _, v := range chosen.VariableDefinitions {
		if value, ok := req.Variables[v.Variable]; ok {
			vars[v.Variable] = value
		}
	}
	req.Variables = vars
	return req, nil
}

// Document is the canonical request and all the checks it needs. Never
// forward the original JSON after authorizing a Document.
type Document struct {
	Request Request
	Checks  requestinfo.GraphQL
}

// PlanDocument handles operations outside the repository-specific plans.
// The policy must approve every returned field and each mutation itself.
// A client cannot choose a permission by naming a query or aliasing a field.
func PlanDocument(request Request) (*Document, error) {
	schema, err := loadSchema()
	if err != nil {
		return nil, err
	}
	if len(request.Query) > 64<<10 {
		return nil, ErrDocumentTooLarge
	}
	if len(request.Query) == 0 {
		return nil, ErrInvalid
	}
	doc, err := parser.ParseQueryWithTokenLimit(&ast.Source{Input: request.Query}, 12000)
	if err != nil || len(doc.Operations) == 0 {
		return nil, ErrInvalid
	}
	if len(doc.Operations) > 1 {
		if request.OperationName == "" {
			return nil, ErrInvalid
		}
		request, err = SelectOperation(request)
		if err != nil {
			return nil, err
		}
		return PlanDocument(request)
	}
	op := doc.Operations[0]
	if request.OperationName != "" && request.OperationName != op.Name {
		return nil, ErrInvalid
	}
	if op == nil || op.Operation != ast.Query && op.Operation != ast.Mutation || !withinGraphLimits(doc, op.SelectionSet) {
		return nil, ErrInvalid
	}
	if len(op.Directives) > 0 {
		return nil, errDirective
	}
	// Resolve the client's bindings, including operation defaults. GitHub
	// validates types and fields. The bundled schema is only used for list
	// coercion, so adding a new field at GitHub does not require a release.
	vars := map[string]any{}
	declared := map[string]bool{}
	for _, v := range op.VariableDefinitions {
		if len(v.Directives) > 0 || declared[v.Variable] {
			return nil, ErrInvalid
		}
		declared[v.Variable] = true
		if val, set := request.Variables[v.Variable]; set {
			vars[v.Variable] = val
		} else if v.DefaultValue != nil {
			val, err := v.DefaultValue.Value(nil)
			if err != nil {
				return nil, ErrInvalid
			}
			vars[v.Variable] = val
		} else if v.Type.NonNull {
			return nil, ErrInvalid
		}
	}
	fragments := map[string]*ast.FragmentDefinition{}
	for _, frag := range doc.Fragments {
		if len(frag.Directives) > 0 || len(frag.VariableDefinition) > 0 || fragments[frag.Name] != nil {
			return nil, ErrInvalid
		}
		fragments[frag.Name] = frag
	}
	plan := &Document{Checks: requestinfo.GraphQL{Kind: string(op.Operation)}}
	planner := documentPlanner{checks: &plan.Checks, vars: vars, declared: declared, fragments: fragments, schema: schema, remaining: requestinfo.MaxGraphQLBytes}
	root := schema.Query
	if op.Operation == ast.Mutation {
		root = schema.Mutation
	}
	if err := planner.walk(op.SelectionSet, "", nil, root, true); err != nil {
		return nil, err
	}
	if len(plan.Checks.Selections) == 0 {
		return nil, ErrInvalid
	}
	if facts, err := json.Marshal(plan.Checks); err != nil || len(facts) > requestinfo.MaxGraphQLBytes {
		return nil, ErrDocumentTooLarge
	}
	var query bytes.Buffer
	formatter.NewFormatter(&query).FormatQueryDocument(doc)
	plan.Request = Request{Query: query.String(), OperationName: op.Name, Variables: vars}
	return plan, nil
}

type documentPlanner struct {
	checks    *requestinfo.GraphQL
	vars      map[string]any
	schema    *ast.Schema
	declared  map[string]bool
	fragments map[string]*ast.FragmentDefinition
	remaining int
}

// skip and include only remove fields. Check both branches regardless of
// the condition. An unknown directive might change the operation itself.
func selectionDirectives(directives ast.DirectiveList) bool {
	for _, d := range directives {
		if d.Name != "skip" && d.Name != "include" {
			return false
		}
	}
	return true
}

func (p *documentPlanner) validValue(v *ast.Value, depth int) bool {
	if depth > 24 || v.Kind == ast.Variable && !p.declared[v.Raw] {
		return false
	}
	names := map[string]bool{}
	for _, child := range v.Children {
		if child.Name != "" && names[child.Name] || !p.validValue(child.Value, depth+1) {
			return false
		}
		names[child.Name] = true
	}
	return true
}

func graphPath(parent, field string) string {
	if parent == "" {
		return field
	}
	return parent + "." + field
}

func (p *documentPlanner) walk(set ast.SelectionSet, parent string, arguments []int, object *ast.Definition, root bool) error {
	for _, selection := range set {
		switch f := selection.(type) {
		case *ast.FragmentSpread:
			frag := p.fragments[f.Name]
			if frag == nil || !selectionDirectives(f.Directives) {
				return ErrInvalid
			}
			if err := p.walk(frag.SelectionSet, graphPath(parent, "<"+frag.TypeCondition+">"), arguments, p.schema.Types[frag.TypeCondition], root); err != nil {
				return err
			}
		case *ast.InlineFragment:
			if !selectionDirectives(f.Directives) {
				return errDirective
			}
			on, path := object, parent
			if f.TypeCondition != "" {
				path = graphPath(parent, "<"+f.TypeCondition+">")
				on = p.schema.Types[f.TypeCondition]
			}
			if err := p.walk(f.SelectionSet, path, arguments, on, root); err != nil {
				return err
			}
		case *ast.Field:
			if !selectionDirectives(f.Directives) {
				return errDirective
			}
			var def *ast.FieldDefinition
			var next *ast.Definition
			if object != nil {
				def = object.Fields.ForName(f.Name)
				if def != nil {
					next = p.schema.Types[def.Type.Name()]
				}
			}
			path := graphPath(parent, f.Name)
			here := slices.Clone(arguments)
			args := make(map[string]any, len(f.Arguments))
			seen := map[string]bool{}
			for _, a := range f.Arguments {
				if seen[a.Name] || !p.validValue(a.Value, 0) {
					return ErrInvalid
				}
				seen[a.Name] = true
				if a.Value.Kind == ast.Variable {
					if _, set := p.vars[a.Value.Raw]; !set {
						continue
					}
				}
				value, err := a.Value.Value(p.vars)
				if err != nil {
					return ErrInvalid
				}
				args[a.Name] = value
			}
			// A slug match must never follow a rename into another owner.
			// Pin the default in the document that actually goes to GitHub.
			if root && f.Name == "repository" && p.checks.Kind == "query" {
				if renames := f.Arguments.ForName("followRenames"); renames != nil {
					if args["followRenames"] != false {
						return errRenames
					}
				} else {
					f.Arguments = append(f.Arguments, &ast.Argument{Name: "followRenames", Value: &ast.Value{Kind: ast.BooleanValue, Raw: "false"}})
					args["followRenames"] = false
				}
			}
			for _, name := range slices.Sorted(maps.Keys(args)) {
				value := args[name]
				if def != nil && value != nil {
					if arg := def.Arguments.ForName(name); arg != nil && arg.Type.Elem != nil {
						if _, list := value.([]any); !list {
							value = []any{value}
						}
					}
				}
				var b bytes.Buffer
				enc := json.NewEncoder(&b)
				enc.SetEscapeHTML(false)
				if err := enc.Encode(value); err != nil {
					return ErrInvalid
				}
				p.remaining -= b.Len() + len(name) + len(path)
				if p.remaining < 0 {
					return ErrDocumentTooLarge
				}
				index := len(p.checks.Arguments)
				p.checks.Arguments = append(p.checks.Arguments, requestinfo.Argument{Path: path, Name: name, Value: strings.TrimSuffix(b.String(), "\n")})
				here = append(here, index)
			}
			if len(f.SelectionSet) == 0 || root && p.checks.Kind == string(ast.Mutation) {
				p.remaining -= len(path)
				if len(p.checks.Selections) >= requestinfo.MaxSelections || p.remaining < 0 {
					return ErrDocumentTooLarge
				}
				p.checks.Selections = append(p.checks.Selections, requestinfo.Selection{Path: path, Arguments: here})
			}
			if err := p.walk(f.SelectionSet, path, here, next, false); err != nil {
				return err
			}
		default:
			return ErrInvalid
		}
	}
	return nil
}
