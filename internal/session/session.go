package session

import (
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
)

func NewClient() *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{
		Jar: jar,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
}

func sessionCookie(client *http.Client, target string) string {
	u, _ := url.Parse(target)
	for _, c := range client.Jar.Cookies(u) {
		name := strings.ToLower(c.Name)
		if strings.Contains(name, "session") || strings.Contains(name, "token") {
			return c.Value
		}
	}
	return ""
}

// CaptureSessionCookie does a GET to the login page so the server sets a
// pre-auth session cookie, then returns its value for CWE-384 comparison.
func CaptureSessionCookie(client *http.Client, target string) (string, error) {
	loginURL := strings.TrimRight(target, "/") + "/login"
	resp, err := client.Get(loginURL)
	if err != nil {
		return "", fmt.Errorf("GET /login: %w", err)
	}
	resp.Body.Close()
	return sessionCookie(client, target), nil
}

// Login POSTs credentials to /login and returns the post-auth session cookie.
// Returns ("", nil) when no credentials are supplied.
func Login(client *http.Client, target, username, password string) (string, error) {
	if username == "" || password == "" {
		return "", nil
	}
	loginURL := strings.TrimRight(target, "/") + "/login"
	resp, err := client.PostForm(loginURL, url.Values{
		"username": {username},
		"password": {password},
	})
	if err != nil {
		return "", fmt.Errorf("POST /login: %w", err)
	}
	resp.Body.Close()
	return sessionCookie(client, target), nil
}
