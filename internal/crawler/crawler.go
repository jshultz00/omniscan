package crawler

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"golang.org/x/net/html"
)

type Endpoint struct {
	URL    string
	Method string
}

// Crawl performs BFS from start, following same-origin hrefs and form
// actions up to maxDepth levels. Returns deduplicated Endpoints.
func Crawl(client *http.Client, start string, maxDepth int) ([]Endpoint, error) {
	base, err := url.Parse(start)
	if err != nil {
		return nil, fmt.Errorf("invalid start URL: %w", err)
	}
	origin := base.Scheme + "://" + base.Host

	type item struct {
		u     string
		depth int
	}

	visited := map[string]bool{start: true}
	queue := []item{{start, 0}}
	var endpoints []Endpoint
	endpoints = append(endpoints, Endpoint{URL: start, Method: "GET"})

	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		if cur.depth >= maxDepth {
			continue
		}

		resp, err := client.Get(cur.u)
		if err != nil {
			continue
		}

		doc, err := html.Parse(resp.Body)
		resp.Body.Close()
		if err != nil {
			continue
		}

		var walk func(*html.Node)
		walk = func(n *html.Node) {
			if n.Type == html.ElementNode {
				switch n.Data {
				case "a":
					href := attr(n, "href")
					if href == "" || strings.HasPrefix(href, "#") || strings.HasPrefix(href, "javascript:") {
						break
					}
					resolved := resolve(origin, cur.u, href)
					if resolved != "" && !visited[resolved] {
						visited[resolved] = true
						endpoints = append(endpoints, Endpoint{URL: resolved, Method: "GET"})
						queue = append(queue, item{resolved, cur.depth + 1})
					}
				case "form":
					action := attr(n, "action")
					method := strings.ToUpper(attr(n, "method"))
					if method == "" {
						method = "GET"
					}
					resolved := resolve(origin, cur.u, action)
					if resolved == "" {
						resolved = cur.u
					}
					if !visited[resolved+":"+method] {
						visited[resolved+":"+method] = true
						endpoints = append(endpoints, Endpoint{URL: resolved, Method: method})
					}
				}
			}
			for c := n.FirstChild; c != nil; c = c.NextSibling {
				walk(c)
			}
		}
		walk(doc)
	}

	return endpoints, nil
}

func attr(n *html.Node, key string) string {
	for _, a := range n.Attr {
		if a.Key == key {
			return a.Val
		}
	}
	return ""
}

func resolve(origin, base, href string) string {
	if href == "" {
		return ""
	}
	u, err := url.Parse(href)
	if err != nil {
		return ""
	}
	if u.IsAbs() {
		if !strings.HasPrefix(u.String(), origin) {
			return ""
		}
		return u.String()
	}
	b, err := url.Parse(base)
	if err != nil {
		return ""
	}
	resolved := b.ResolveReference(u).String()
	if !strings.HasPrefix(resolved, origin) {
		return ""
	}
	return resolved
}
