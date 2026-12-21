package ksm

import (
	"reflect"
	"testing"

	sm "github.com/keeper-security/secrets-manager-go/core"
)

// Regression tests for masking bypasses where sensitive values arrive as
// map/array/[]byte shapes instead of plain strings.

func TestMaskSensitiveValue_AllShapes(t *testing.T) {
	tests := []struct {
		name  string
		input interface{}
		want  interface{}
	}{
		{"string", "TEST-PASSWORD-123", "TES***123"},
		{"short string", "123", "******"},
		{"byte slice", []byte("H4-ATTACHMENT-MARKER-789"), "H4-***789"},
		{
			name:  "string array (custom field shape)",
			input: []interface{}{"TEST-API-KEY-123"},
			want:  []interface{}{"TES***123"},
		},
		{
			name: "map (paymentCard shape)",
			input: map[string]interface{}{
				"cardNumber":         "4111111111111111",
				"cardSecurityCode":   "123",
				"cardExpirationDate": "12/2030",
			},
			want: map[string]interface{}{
				"cardNumber":         "411***111",
				"cardSecurityCode":   "******",
				"cardExpirationDate": "12/***030",
			},
		},
		{
			name: "nested keyPair map with array",
			input: map[string]interface{}{
				"privateKey": "H4-TEST-PRIVATE-KEY-MARKER-KP-321",
				"passphrase": []interface{}{"H4-KEYPASS-789"},
			},
			want: map[string]interface{}{
				"privateKey": "H4-***321",
				"passphrase": []interface{}{"H4-***789"},
			},
		},
		{"non-string scalar is fully redacted", 4111, "******"},
		{"nil passes through", nil, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := maskSensitiveValue(tt.input)
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("maskSensitiveValue(%v) = %#v, want %#v", tt.input, got, tt.want)
			}
		})
	}
}

func TestExtractCustomFields_MasksArrayShapedSensitiveValues(t *testing.T) {
	record := &sm.Record{
		RecordDict: map[string]interface{}{
			"custom": []interface{}{
				map[string]interface{}{
					"type":  "text",
					"label": "API Key",
					"value": []interface{}{"TEST-API-KEY-123"},
				},
				map[string]interface{}{
					"type":  "text",
					"label": "Region",
					"value": []interface{}{"us-east-1"},
				},
			},
		},
	}
	c := &Client{}

	masked := c.extractCustomFields(record, false)
	if got, want := masked["API Key"], []interface{}{"TES***123"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("masked API Key = %#v, want %#v", got, want)
	}
	if got, want := masked["Region"], []interface{}{"us-east-1"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("non-sensitive Region = %#v, want %#v", got, want)
	}

	unmasked := c.extractCustomFields(record, true)
	if got, want := unmasked["API Key"], []interface{}{"TEST-API-KEY-123"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("unmasked API Key = %#v, want %#v", got, want)
	}
}
