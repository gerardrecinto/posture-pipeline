// eventparse reads cloud audit logs (JSON lines) from files or stdin and
// writes normalized security events as JSON lines.
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/gerardrecinto/posture-pipeline/eventparse"
)

func run(in io.Reader, out *bufio.Writer, name string, bad *int) int {
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 0, 64*1024), 8*1024*1024) // audit records can be large
	n := 0
	enc := json.NewEncoder(out)
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		evs, err := eventparse.Parse(line)
		if err != nil {
			*bad++
			continue
		}
		for _, e := range evs {
			_ = enc.Encode(e)
			n++
		}
	}
	return n
}

func main() {
	out := bufio.NewWriter(os.Stdout)
	defer out.Flush()
	bad, total := 0, 0
	if len(os.Args) == 1 {
		total = run(os.Stdin, out, "stdin", &bad)
	}
	for _, p := range os.Args[1:] {
		f, err := os.Open(p)
		if err != nil {
			fmt.Fprintln(os.Stderr, "eventparse:", err)
			os.Exit(2)
		}
		total += run(f, out, p, &bad)
		f.Close()
	}
	fmt.Fprintf(os.Stderr, "%d events, %d unparseable lines skipped\n", total, bad)
}
