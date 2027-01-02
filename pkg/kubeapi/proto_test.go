package kubeapi

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

const protoType = "application/vnd.kubernetes.protobuf"

// protoObjects returns objects that Kubernetes' own library encoded, by kind;
// see hacks/kubeschema/proto.
func protoObjects(t *testing.T) map[string][2][]byte {
	t.Helper()
	raw, err := os.ReadFile("testdata/proto.tsv")
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][2][]byte{}
	for line := range strings.Lines(string(raw)) {
		text, enc, _ := strings.Cut(strings.TrimSpace(line), "\t")
		msg, err := base64.StdEncoding.DecodeString(enc)
		if err != nil {
			t.Fatal(err)
		}
		v, err := decodeJSON([]byte(text))
		if err != nil {
			t.Fatal(err)
		}
		out[str(v, "kind")+"/"+str(v, "metadata", "name")] = [2][]byte{[]byte(text), msg}
	}
	return out
}

// TestProto checks that an object means the same in protobuf as in JSON.
func TestProto(t *testing.T) {
	a := testApp(t, 1)
	s := a.rel.schema
	for name, enc := range protoObjects(t) {
		gv, kind, msg, err := protoEnvelope(enc[1])
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		typ := s.types["meta/v1.DeleteOptions"]
		if kind != "DeleteOptions" {
			group, ver := "", gv
			if g, v, ok := strings.Cut(gv, "/"); ok {
				group, ver = g, v
			}
			if typ = s.kinds[group+"/"+ver+"/"+kind]; typ == nil {
				t.Errorf("%s: no type", name)
				continue
			}
		}
		got := object{}
		if err := s.fromProto(got, msg, typ, "", 0); err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		got["apiVersion"], got["kind"] = gv, kind
		v, err := decodeJSON(enc[0])
		if err != nil {
			t.Fatal(err)
		}
		canon := func(v any) string {
			d := decoder{s: s}
			o, err := d.object(v.(object), typ, "", "") //nolint:forcetypeassert // an object above
			if err != nil || len(d.unknown) > 0 {
				t.Errorf("%s: %v %q", name, err, d.unknown)
			}
			out, err := json.Marshal(o)
			if err != nil {
				t.Fatal(err)
			}
			return string(out)
		}
		if g, w := canon(got), canon(v); g != w {
			t.Errorf("%s:\n got %s\nwant %s", name, g, w)
		}
	}
}

// TestProtoRequests checks what a server answers to protobuf, in the words of
// a real one.
func TestProtoRequests(t *testing.T) {
	a := testApp(t, 1)
	objs := protoObjects(t)
	send := func(method, path string, body []byte) (int, string) {
		r := httptest.NewRequest(method, path, bytes.NewReader(body))
		r.Header.Set("Content-Type", protoType)
		r.Header.Set("Accept", protoType+",application/json")
		resp := a.Respond(r, body, idle)
		v, err := decodeJSON(resp.Body)
		if err != nil {
			t.Fatalf("%s %s: %v %s", method, path, err, resp.Body)
		}
		return resp.Status, str(v, "message")
	}
	const maps = "/api/v1/namespaces/default/configmaps"
	for _, tc := range []struct{ body, want string }{
		{"junk", "the object provided is unrecognized (must be of type ConfigMap): provided data does not appear to be a protobuf message, expected prefix [107 56 115 0] (6a756e6b)"},
		{"", "the object provided is unrecognized (must be of type ConfigMap): empty data (<empty>)"},
		{"k8s\x00", "the object provided is unrecognized (must be of type ConfigMap): empty body (6b387300)"},
		{"k8s\x00\n\xff", "the object provided is unrecognized (must be of type ConfigMap): unexpected EOF (6b3873000aff)"},
		{
			"k8s\x00\n\x0c\n\x02v1\x12\x06Foobar\x12\x00",
			`Foobar in version "v1" cannot be handled as a ConfigMap: no kind "Foobar" is registered for version "v1" in scheme "k8s.io/apimachinery@v1.34.9-k3s1/pkg/runtime/scheme.go:110"`,
		},
		{"k8s\x00\n\x0f\n\x02v1\x12\x09ConfigMap\x12\x02\n\xff", `ConfigMap in version "v1" cannot be handled as a ConfigMap: unexpected EOF`},
		{"k8s\x00\n\x09\n\x02v1\x12\x03Pod\x12\x00", `Pod in version "v1" cannot be handled as a ConfigMap: converting (v1.Pod) to (core.ConfigMap): unknown conversion`},
	} {
		if code, msg := send(http.MethodPost, maps, []byte(tc.body)); code != http.StatusBadRequest || msg != tc.want {
			t.Errorf("%q: %d %s\nwant %s", tc.body, code, msg, tc.want)
		}
	}
	for _, tc := range []struct{ path, obj string }{
		{"/api/v1/namespaces/default/secrets", "Secret/s1"},
		{maps, "ConfigMap/x"},
		{"/apis/apps/v1/namespaces/default/daemonsets", "DaemonSet/ds"},
		{"/apis/authorization.k8s.io/v1/selfsubjectaccessreviews", "SelfSubjectAccessReview/"},
	} {
		if code, msg := send(http.MethodPost, tc.path, objs[tc.obj][1]); code != http.StatusCreated {
			t.Errorf("%s: %d %s", tc.obj, code, msg)
		}
	}
	if code, msg := send(http.MethodDelete, maps+"/x", objs["DeleteOptions/"][1]); code != http.StatusOK {
		t.Errorf("delete: %d %s", code, msg)
	}
}

func FuzzProto(f *testing.F) {
	rel, err := loadK3s()
	if err != nil {
		f.Fatal(err)
	}
	f.Add([]byte("k8s\x00\n\x09\n\x02v1\x12\x03Pod\x12\x04\n\x02\n\x00"))
	f.Fuzz(func(t *testing.T, raw []byte) {
		if _, _, msg, err := protoEnvelope(raw); err == nil {
			o := object{}
			if rel.schema.fromProto(o, msg, rel.schema.kinds["/v1/Pod"], "", 0) == nil {
				if _, err := json.Marshal(o); err != nil {
					t.Error(err)
				}
			}
		}
	})
}
