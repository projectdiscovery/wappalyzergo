package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"

	wappalyzer "github.com/projectdiscovery/wappalyzergo"
)

func main() {
	if len(os.Args) < 2 || os.Args[1] == "--help" || os.Args[1] == "-h" {
		fmt.Println("Webalyzer - Technology detection for websites (Go port of Wappalyzer)")
		fmt.Println()
		fmt.Println("Usage: webalyzer <url>")
		fmt.Println()
		fmt.Println("Examples:")
		fmt.Println("  webalyzer https://example.com")
		fmt.Println("  webalyzer github.com/ashcoft/webalyzer")
		fmt.Println("  webalyzer --help")
		os.Exit(0)
	}

	url := os.Args[1]
	if !strings.HasPrefix(url, "http://") && !strings.HasPrefix(url, "https://") {
		url = "https://" + url
	}

	resp, err := http.DefaultClient.Get(url)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error fetching URL: %v\n", err)
		os.Exit(1)
	}
	defer resp.Body.Close()

	data, err := io.ReadAll(resp.Body)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error reading response body: %v\n", err)
		os.Exit(1)
	}

	client, err := wappalyzer.New()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error creating wappalyzer client: %v\n", err)
		os.Exit(1)
	}

	apps := client.FingerprintWithInfo(resp.Header, data)

	output, err := json.MarshalIndent(apps, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error marshaling output: %v\n", err)
		os.Exit(1)
	}

	fmt.Println(string(output))
}