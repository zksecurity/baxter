// Command policypage writes the page of a Datalog policy to stdout.
package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/zksecurity/baxter/internal/convscope"
)

func main() {
	p := convscope.PolicyPage{}
	flag.StringVar(&p.Agent, "agent", "ivy", "name of the agent")
	flag.StringVar(&p.Goal, "goal", "", "what the parent wants")
	flag.StringVar(&p.Prefix, "prefix", "agent/ivy/", "the agent's own branches")
	flag.StringVar(&p.Style, "style", "static/style.css", "URL of Baxter's stylesheet")
	flag.Parse()
	source, err := os.ReadFile(flag.Arg(0))
	if err == nil {
		p.Policy = string(source)
		err = p.Render(os.Stdout)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
