// Verifies Ed25519 (EdDSA) test vectors with golang-jwt v5.2.1 (default vs WithStrictDecoding).
// Usage: go run . <ed25519_vectors.tsv>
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
	tsvPath := "../vectors/ed25519_vectors.tsv"
	if len(os.Args) > 1 {
		tsvPath = os.Args[1]
	}
	raw, err := os.ReadFile(tsvPath)
	if err != nil {
		panic(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")

	pubKeys := map[string]any{}
	type row struct{ tid, alg, cat, tok string }
	rows := make([]row, 0, len(lines))

	for _, l := range lines {
		f := strings.Split(l, "\t")
		tid, alg, cat, tok, pemEsc := f[0], f[1], f[3], f[4], f[5]
		rows = append(rows, row{tid, alg, cat, tok})
		if _, ok := pubKeys[tid]; !ok {
			pemStr := strings.ReplaceAll(pemEsc, `\n`, "\n")
			blk, _ := pem.Decode([]byte(pemStr))
			k, err := x509.ParsePKIXPublicKey(blk.Bytes)
			if err != nil {
				panic(err)
			}
			pubKeys[tid] = k
		}
	}

	modes := []struct {
		name string
		opts []jwt.ParserOption
	}{
		{"golang-jwt (default)", nil},
		{"golang-jwt (WithStrictDecoding)", []jwt.ParserOption{jwt.WithStrictDecoding()}},
	}

	out := make([]map[string]any, 0, len(modes))
	for _, mode := range modes {
		res := map[string]map[string]int{}
		for _, r := range rows {
			opts := append([]jwt.ParserOption{jwt.WithValidMethods([]string{r.alg})}, mode.opts...)
			_, err := jwt.Parse(r.tok, func(t *jwt.Token) (any, error) { return pubKeys[r.tid], nil }, opts...)
			k := "ed25519/" + r.cat
			if res[k] == nil {
				res[k] = map[string]int{"accepted": 0, "total": 0}
			}
			res[k]["total"]++
			if err == nil {
				res[k]["accepted"]++
			}
		}
		out = append(out, map[string]any{
			"language": "Go",
			"runtime":  runtime.Version(),
			"library":  mode.name,
			"version":  "v5.2.1",
			"results":  res,
		})
	}

	b, _ := json.MarshalIndent(out, "", "  ")
	fmt.Println(string(b))
}
