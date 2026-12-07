package detect

import (
	"bytes"
	"net/url"
	"strings"

	"golang.org/x/net/html"
)

const maxLinksPerPage = 3000

// ExtractLinks は HTML から「この相手に見せた URL」を取り出す。
// 同じサイト内のパス（クエリなし）だけを返す。
func ExtractLinks(doc []byte, base *url.URL) []string {
	z := html.NewTokenizer(bytes.NewReader(doc))
	seen := map[string]bool{}
	var out []string
	b := base
	add := func(raw string) {
		raw = strings.TrimSpace(raw)
		if raw == "" || len(out) >= maxLinksPerPage {
			return
		}
		lr := strings.ToLower(raw)
		if strings.HasPrefix(lr, "javascript:") || strings.HasPrefix(lr, "mailto:") ||
			strings.HasPrefix(lr, "tel:") || strings.HasPrefix(lr, "data:") || strings.HasPrefix(raw, "#") {
			return
		}
		u, err := b.Parse(raw)
		if err != nil {
			return
		}
		if !sameHost(u.Host, base.Host) {
			return
		}
		p := u.Path
		if p == "" {
			p = "/"
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	for {
		tt := z.Next()
		if tt == html.ErrorToken {
			return out
		}
		if tt != html.StartTagToken && tt != html.SelfClosingTagToken {
			continue
		}
		name, hasAttr := z.TagName()
		if !hasAttr {
			continue
		}
		tag := string(name)
		var httpEquiv, content string
		for {
			k, v, more := z.TagAttr()
			key, val := string(k), string(v)
			switch key {
			case "href":
				if tag == "base" {
					if nb, err := base.Parse(val); err == nil {
						b = nb
					}
				} else {
					add(val)
				}
			case "src", "action", "poster", "data", "formaction":
				add(val)
			case "srcset", "imagesrcset":
				for _, part := range strings.Split(val, ",") {
					f := strings.Fields(part)
					if len(f) > 0 {
						add(f[0])
					}
				}
			case "http-equiv":
				httpEquiv = strings.ToLower(val)
			case "content":
				content = val
			}
			if !more {
				break
			}
		}
		if tag == "meta" && httpEquiv == "refresh" {
			if i := strings.Index(strings.ToLower(content), "url="); i >= 0 {
				add(strings.Trim(content[i+4:], `'" `))
			}
		}
	}
}

func sameHost(a, b string) bool {
	return strings.EqualFold(stripPort(a), stripPort(b))
}

func stripPort(h string) string {
	if strings.HasPrefix(h, "[") {
		if i := strings.Index(h, "]"); i > 0 {
			return h[1:i]
		}
	}
	if i := strings.LastIndexByte(h, ':'); i >= 0 && strings.Count(h, ":") == 1 {
		return h[:i]
	}
	return h
}

// StripPort は Host ヘッダーからポートを外す。
func StripPort(h string) string { return strings.ToLower(stripPort(h)) }
