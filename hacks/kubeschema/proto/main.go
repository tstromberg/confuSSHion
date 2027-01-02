// Command proto encodes objects as a typed Kubernetes client would, for
// pkg/kubeapi's tests.
//
//	go run ./proto < objects.jsonl > objects.pb.jsonl
//
// Each input line is an object in JSON. Each output line is that object as
// the API server would write it in JSON, a tab, and its protobuf in base64.
package main

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"fmt"
	"log"
	"os"

	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/serializer/json"
	"k8s.io/apimachinery/pkg/runtime/serializer/protobuf"
	"k8s.io/client-go/kubernetes/scheme"
)

func main() {
	log.SetFlags(0)
	js := json.NewSerializerWithOptions(json.DefaultMetaFactory, scheme.Scheme, scheme.Scheme, json.SerializerOptions{})
	pb := protobuf.NewSerializer(scheme.Scheme, scheme.Scheme)
	in := bufio.NewScanner(os.Stdin)
	in.Buffer(nil, 16<<20)
	for in.Scan() {
		obj, gvk, err := js.Decode(in.Bytes(), nil, nil)
		if err != nil {
			if runtime.IsNotRegisteredError(err) {
				continue
			}
			log.Fatal(err)
		}
		obj.GetObjectKind().SetGroupVersionKind(*gvk)
		var text, msg bytes.Buffer
		if err := js.Encode(obj, &text); err != nil {
			log.Fatal(err)
		}
		if err := pb.Encode(obj, &msg); err != nil {
			log.Fatal(err)
		}
		fmt.Printf("%s\t%s\n", bytes.TrimSpace(text.Bytes()), base64.StdEncoding.EncodeToString(msg.Bytes()))
	}
	if err := in.Err(); err != nil {
		log.Fatal(err)
	}
}
