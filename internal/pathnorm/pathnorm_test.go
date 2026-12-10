package pathnorm

import "testing"

func TestClean(t *testing.T) {
	cases := map[string]string{
		"":                          "/",
		"/":                         "/",
		"/a/b":                      "/a/b",
		"/a/b/":                     "/a/b/",
		"//admin/":                  "/admin/",
		"/./admin/":                 "/admin/",
		"/admin//users":             "/admin/users",
		"/static/../admin/x":        "/admin/x",
		"/static/../../../etc/x":    "/etc/x",
		"/a/..":                     "/",
		"/a/b/..":                   "/a/",
		"/a/.":                      "/a/",
		"/admin;x=1/users":          "/admin/users",
		"/admin/..;/secret":         "/secret", // Tomcat 系の ..;/
		"/x.php;.css":               "/x.php",
		"//.env":                    "/.env",
		"/.env":                     "/.env",
		"/.well-known/security.txt": "/.well-known/security.txt",
		"/Admin":                    "/Admin",
		"/2026/12/09/記事-の-題名/":      "/2026/12/09/記事-の-題名/",
		"*":                         "*",
		"/wp-login.php/":            "/wp-login.php/",
		"////":                      "/",
	}
	for in, want := range cases {
		if got := Clean(in); got != want {
			t.Errorf("Clean(%q) = %q（期待 %q）", in, got, want)
		}
	}
}

func TestCleanDoesNotAllocateForOrdinaryPaths(t *testing.T) {
	n := testing.AllocsPerRun(100, func() { Clean("/2026/12/09/some-article/") })
	if n != 0 {
		t.Fatalf("ふつうのパスで割り当て %v 回", n)
	}
}
