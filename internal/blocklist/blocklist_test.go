package blocklist

import "testing"

func TestParseBlocklistLine(t *testing.T) {
	cases := map[string]string{
		"0.0.0.0 ads.example.com":            "ads.example.com",
		"127.0.0.1\ttracker.example.net # x": "tracker.example.net",
		"||doubleclick.example^":             "doubleclick.example",
		"||cdn.example.org^$third-party":     "cdn.example.org",
		"https://bad.example.com/path":       "bad.example.com",
		"Plain.Example.COM.":                 "plain.example.com",
		"# comment":                          "",
		"! adblock comment":                  "",
		"@@||allowed.example^":               "",
		"0.0.0.0 0.0.0.0":                    "",
		"192.0.2.1":                          "",
		"localhost":                          "",
		"":                                   "",
	}
	for in, want := range cases {
		if got := parseBlocklistLine(in); got != want {
			t.Errorf("parseBlocklistLine(%q) = %q, want %q", in, got, want)
		}
	}
}
