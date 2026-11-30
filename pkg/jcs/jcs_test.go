package jcs

import "testing"

func TestCanonicalizeVectors(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{name: "sorts keys", in: `{"b":1,"a":2}`, want: `{"a":2,"b":1}`},
		{name: "removes whitespace", in: " { \"a\" : [ 1 , true , null ] } ", want: `{"a":[1,true,null]}`},
		{name: "nested empty", in: `{"x":{},"y":[]}`, want: `{"x":{},"y":[]}`},
		{name: "negative zero", in: `[-0, 0, -7]`, want: `[0,0,-7]`},
		{name: "safe integer edge", in: `[9007199254740991,-9007199254740991]`, want: `[9007199254740991,-9007199254740991]`},
		{name: "solidus is not escaped", in: `"a\/b"`, want: `"a/b"`},
		{name: "angle brackets are not escaped", in: `"<&>"`, want: `"<&>"`},
		{name: "control characters lowercase hex", in: `"\u0001\u001f\n\t"`, want: `"\u0001\u001f\n\t"`},
		{
			// RFC 8785 section 3.2.3: UTF-16 code unit ordering of keys.
			name: "utf16 key order",
			in:   `{"\u20ac":"Euro Sign","\r":"Carriage Return","\ufb33":"Hebrew Letter Dalet With Dagesh","1":"One","\ud83d\ude00":"Emoji: Grinning Face","\u0080":"Control","\u00f6":"Latin Small Letter O With Diaeresis"}`,
			want: "{\"\\r\":\"Carriage Return\",\"1\":\"One\",\"\u0080\":\"Control\",\"\u00f6\":\"Latin Small Letter O With Diaeresis\",\"\u20ac\":\"Euro Sign\",\"\U0001F600\":\"Emoji: Grinning Face\",\"\ufb33\":\"Hebrew Letter Dalet With Dagesh\"}",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Canonicalize([]byte(tt.in))
			if err != nil {
				t.Fatalf("Canonicalize(%s): %v", tt.in, err)
			}
			if string(got) != tt.want {
				t.Fatalf("Canonicalize(%s)\n got %s\nwant %s", tt.in, got, tt.want)
			}
			again, err := Canonicalize(got)
			if err != nil || string(again) != string(got) {
				t.Fatalf("not idempotent: %s -> %s (%v)", got, again, err)
			}
		})
	}
}

func TestCanonicalizeRejects(t *testing.T) {
	tests := []struct {
		name string
		in   string
	}{
		{name: "fraction", in: `{"a":1.5}`},
		{name: "exponent", in: `{"a":1e3}`},
		{name: "trailing zero fraction", in: `[1.0]`},
		{name: "above safe integer", in: `[9007199254740992]`},
		{name: "below safe integer", in: `[-9007199254740992]`},
		{name: "duplicate key", in: `{"a":1,"a":2}`},
		{name: "nested duplicate key", in: `{"x":{"k":1,"k":1}}`},
		{name: "trailing data", in: `{"a":1} {"b":2}`},
		{name: "empty input", in: ``},
		{name: "truncated", in: `{"a":`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := Canonicalize([]byte(tt.in)); err == nil {
				t.Fatalf("Canonicalize(%s) succeeded, want error", tt.in)
			}
		})
	}
}

func TestMarshalIsCanonical(t *testing.T) {
	got, err := Marshal(map[string]any{"z": []int{3, 1}, "a": "<x>", "m": map[string]bool{"t": true}})
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"a":"<x>","m":{"t":true},"z":[3,1]}`
	if string(got) != want {
		t.Fatalf("Marshal = %s, want %s", got, want)
	}
}
