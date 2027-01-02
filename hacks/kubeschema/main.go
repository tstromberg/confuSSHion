// Command kubeschema writes the compact description of the Kubernetes API
// types that pkg/kubeapi embeds: each type's fields in the order the API
// server encodes them, which ones an empty object still shows, and how lists
// merge. It reads the Go types and the OpenAPI v2 document of a real server.
//
// It is a module of its own so the sensor does not depend on Kubernetes.
//
//	go run . openapi-v2.json > schema.txt
//
// pack.py puts the result into pkg/kubeapi/k3s.zip with the captured documents.
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"reflect"
	"slices"
	"strings"

	apiext "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/kubernetes/scheme"
	apireg "k8s.io/kube-aggregator/pkg/apis/apiregistration/v1"
)

type property struct {
	ListType string   `json:"x-kubernetes-list-type"`
	MapType  string   `json:"x-kubernetes-map-type"`
	Keys     []string `json:"x-kubernetes-list-map-keys"`
}

type definition struct {
	Properties map[string]property `json:"properties"`
	MapType    string              `json:"x-kubernetes-map-type"`
}

type generator struct {
	out  *bufio.Writer
	defs map[string]definition
	seen map[reflect.Type]bool
	work []reflect.Type
}

func main() {
	log.SetFlags(0)
	if len(os.Args) != 2 {
		log.Fatal("usage: kubeschema openapi-v2.json")
	}
	raw, err := os.ReadFile(os.Args[1]) //nolint:gosec // the file the caller names
	if err != nil {
		log.Fatal(err)
	}
	var doc struct {
		Definitions map[string]definition `json:"definitions"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		log.Fatal(err)
	}
	s := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{scheme.AddToScheme, apiext.AddToScheme, apireg.AddToScheme} {
		if err := add(s); err != nil {
			log.Fatal(err)
		}
	}
	// A group and version the server does not offer has no definitions.
	served := map[string]bool{}
	var gvks struct {
		Definitions map[string]struct {
			GVK []struct{ Group, Version, Kind string } `json:"x-kubernetes-group-version-kind"`
		} `json:"definitions"`
	}
	if err := json.Unmarshal(raw, &gvks); err != nil {
		log.Fatal(err)
	}
	for _, d := range gvks.Definitions {
		for _, g := range d.GVK {
			served[g.Group+"/"+g.Version+"/"+g.Kind] = true
		}
	}

	g := &generator{out: bufio.NewWriter(os.Stdout), defs: doc.Definitions, seen: map[reflect.Type]bool{}}
	var kinds []string
	for gvk, t := range s.AllKnownTypes() {
		if !served[gvk.Group+"/"+gvk.Version+"/"+gvk.Kind] || strings.HasSuffix(gvk.Kind, "List") ||
			strings.HasPrefix(t.PkgPath(), "k8s.io/apimachinery") {
			continue
		}
		kinds = append(kinds, fmt.Sprintf("K %s/%s/%s %s", gvk.Group, gvk.Version, gvk.Kind, name(t)))
		g.add(t)
	}
	slices.Sort(kinds)
	for _, k := range kinds {
		g.print(k)
	}
	slices.SortFunc(g.work, func(a, b reflect.Type) int { return strings.Compare(name(a), name(b)) })
	for len(g.work) > 0 {
		t := g.work[0]
		g.work = g.work[1:]
		if err := g.emit(t); err != nil {
			log.Fatal(err)
		}
	}
	if err := g.out.Flush(); err != nil {
		log.Fatal(err)
	}
}

// name returns t's package-qualified name, such as core/v1.Pod.
func name(t reflect.Type) string {
	parts := strings.Split(t.PkgPath(), "/")
	return strings.Join(parts[len(parts)-2:], "/") + "." + t.Name()
}

func (g *generator) add(t reflect.Type) {
	if !g.seen[t] {
		g.seen[t] = true
		g.work = append(g.work, t)
	}
}

var leaves = map[reflect.Type]string{
	reflect.TypeFor[metav1.Time]():          "time",
	reflect.TypeFor[metav1.MicroTime]():     "microtime",
	reflect.TypeFor[metav1.Duration]():      "string",
	reflect.TypeFor[resource.Quantity]():    "quantity",
	reflect.TypeFor[intstr.IntOrString]():   "intstr",
	reflect.TypeFor[runtime.RawExtension](): "any",
	reflect.TypeFor[metav1.FieldsV1]():      "any",
	reflect.TypeFor[apiext.JSON]():          "any",
}

func (g *generator) kind(t reflect.Type) string {
	if l, ok := leaves[t]; ok {
		return l
	}
	switch t.Kind() {
	case reflect.Pointer:
		return g.kind(t.Elem())
	case reflect.Slice:
		if t.Elem().Kind() == reflect.Uint8 {
			return "bytes"
		}
		return "[]" + g.kind(t.Elem())
	case reflect.Map:
		return "{}" + g.kind(t.Elem())
	case reflect.Struct:
		if reflect.PointerTo(t).Implements(reflect.TypeFor[json.Marshaler]()) {
			return "any"
		}
		g.add(t)
		return name(t)
	case reflect.Bool:
		return "bool"
	case reflect.String:
		return "string"
	case reflect.Interface:
		return "any"
	case reflect.Float32, reflect.Float64:
		return "number"
	default:
		return t.Kind().String()
	}
}

// definitionOf finds t in the OpenAPI document, where its name is reversed
// domain notation.
func (g *generator) definitionOf(t reflect.Type) definition {
	p := t.PkgPath()
	if host, rest, ok := strings.Cut(p, "/"); ok {
		labels := strings.Split(host, ".")
		slices.Reverse(labels)
		p = strings.Join(labels, ".") + "." + strings.ReplaceAll(rest, "/", ".")
	}
	return g.defs[p+"."+t.Name()]
}

// print writes a line of the schema. A failure shows when main flushes.
func (g *generator) print(line string) {
	_, _ = g.out.WriteString(line + "\n") //nolint:errcheck // bufio keeps the error for Flush
}

// emit prints t and its fields.
func (g *generator) emit(t reflect.Type) error {
	def := g.definitionOf(t)
	line := "T " + name(t)
	if def.MapType == "atomic" {
		line += " atomic"
	}
	g.print(line)
	raw, err := json.Marshal(reflect.New(t).Interface())
	if err != nil {
		return err
	}
	var zero map[string]any
	if err := json.Unmarshal(raw, &zero); err != nil {
		return err
	}
	g.fields(t, def, zero, "")
	return nil
}

// protoNumber returns f's number in the type's protobuf message, if it has one.
func protoNumber(f reflect.StructField) string {
	parts := strings.Split(f.Tag.Get("protobuf"), ",")
	if len(parts) < 2 {
		return ""
	}
	return parts[1]
}

// fields emits t's fields. Those of a struct that JSON inlines are in a
// message of their own in protobuf: number is the path to it.
func (g *generator) fields(t reflect.Type, def definition, zero map[string]any, number string) {
	for f := range t.Fields() {
		tag, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		if tag == "-" {
			continue
		}
		num := number + protoNumber(f)
		if tag == "" {
			ft := f.Type
			if ft.Kind() == reflect.Pointer {
				ft = ft.Elem()
			}
			if num == number {
				num = "-" // TypeMeta, which travels outside the message
			}
			g.fields(ft, def, zero, num+".")
			continue
		}
		line := tag + " " + g.kind(f.Type)
		if _, ok := zero[tag]; ok {
			line += " zero"
		}
		if f.Type.Kind() == reflect.Pointer {
			line += " ptr"
		}
		p := def.Properties[tag]
		if p.ListType == "atomic" || p.MapType == "atomic" {
			line += " atomic"
		}
		if p.ListType == "set" {
			line += " set"
		}
		if len(p.Keys) > 0 {
			line += " keys=" + strings.Join(p.Keys, ",")
		}
		if strings.Contains(f.Tag.Get("patchStrategy"), "merge") && f.Tag.Get("patchMergeKey") != "" {
			line += " merge=" + f.Tag.Get("patchMergeKey")
		} else if strings.Contains(f.Tag.Get("patchStrategy"), "merge") {
			line += " merge"
		}
		if num != "" && !strings.HasPrefix(num, "-") {
			line += " pb=" + num
		}
		g.print(line)
	}
}
