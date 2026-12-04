// Verifies the Ed25519 S + l test vectors with golang-jwt v5 (default and WithStrictDecoding).
// Usage (from ed25519_crosslang): go run ./sl <ed25519_sl_vectors.tsv>
package main

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"runtime"
	"strings"

	"github.com/golang-jwt/jwt/v5"
)

func main() {
	raw, err := os.ReadFile(os.Args[1])
	if err != nil {
		panic(err)
	}
	keys := map[string]any{}
	type row struct{ tid, cat, tok string }
	var rows []row
	for _, l := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		f := strings.Split(l, "\t")
		rows = append(rows, row{f[0], f[3], f[4]})
		if _, ok := keys[f[0]]; !ok {
			blk, _ := pem.Decode([]byte(strings.ReplaceAll(f[5], `\n`, "\n")))
			k, err := x509.ParsePKIXPublicKey(blk.Bytes)
			if err != nil {
				panic(err)
			}
			keys[f[0]] = k
		}
	}
	modes := []struct {
		name string
		opts []jwt.ParserOption
	}{{"golang-jwt (default)", nil}, {"golang-jwt (WithStrictDecoding)", []jwt.ParserOption{jwt.WithStrictDecoding()}}}
	var out []map[string]any
	for _, m := range modes {
		res := map[string]map[string]int{}
		for _, r := range rows {
			opts := append([]jwt.ParserOption{jwt.WithValidMethods([]string{"EdDSA"})}, m.opts...)
			_, err := jwt.Parse(r.tok, func(t *jwt.Token) (any, error) { return keys[r.tid], nil }, opts...)
			if res[r.cat] == nil {
				res[r.cat] = map[string]int{"accepted": 0, "total": 0}
			}
			res[r.cat]["total"]++
			if err == nil {
				res[r.cat]["accepted"]++
			}
		}
		out = append(out, map[string]any{"language": "Go", "runtime": runtime.Version(), "library": m.name, "version": "v5.2.1", "results": res})
	}
	b, _ := json.MarshalIndent(out, "", "  ")
	fmt.Println(string(b))
}
