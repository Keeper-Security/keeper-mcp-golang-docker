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
		{"string", "TEST-PASSWORD-123", "******"},
		{"short string", "123", "******"},
		{"byte slice", []byte("H4-ATTACHMENT-MARKER-789"), "******"},
		{
			name:  "string array (custom field shape)",
			input: []interface{}{"TEST-API-KEY-123"},
			want:  []interface{}{"******"},
		},
		{
			name: "map (paymentCard shape)",
			input: map[string]interface{}{
				"cardNumber":         "4111111111111111",
				"cardSecurityCode":   "123",
				"cardExpirationDate": "12/2030",
			},
			want: map[string]interface{}{
				"cardNumber":         "******",
				"cardSecurityCode":   "******",
				"cardExpirationDate": "******",
			},
		},
		{
			name: "nested keyPair map with array",
			input: map[string]interface{}{
				"privateKey": "H4-TEST-PRIVATE-KEY-MARKER-KP-321",
				"passphrase": []interface{}{"H4-KEYPASS-789"},
			},
			want: map[string]interface{}{
				"privateKey": "******",
				"passphrase": []interface{}{"******"},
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
	if got, want := masked["API Key"], []interface{}{"******"}; !reflect.DeepEqual(got, want) {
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

// Custom fields carry a user-chosen label, so the field type decides sensitivity too.
func TestExtractCustomFields_MasksBySensitiveType(t *testing.T) {
	record := &sm.Record{
		RecordDict: map[string]interface{}{
			"custom": []interface{}{
				map[string]interface{}{"type": "secret", "label": "Prod DB", "value": []interface{}{"prod-db-value"}},
				map[string]interface{}{"type": "password", "label": "Admin", "value": []interface{}{"admin-value"}},
				map[string]interface{}{"type": "pinCode", "label": "Door", "value": []interface{}{"9157"}},
				map[string]interface{}{"type": "text", "label": "Region", "value": []interface{}{"us-east-1"}},
			},
		},
	}
	masked := (&Client{}).extractCustomFields(record, false)
	for _, label := range []string{"Prod DB", "Admin", "Door"} {
		if got, want := masked[label], []interface{}{"******"}; !reflect.DeepEqual(got, want) {
			t.Errorf("masked %q = %#v, want %#v", label, got, want)
		}
	}
	if got, want := masked["Region"], []interface{}{"us-east-1"}; !reflect.DeepEqual(got, want) {
		t.Errorf("non-sensitive Region = %#v, want %#v", got, want)
	}
}

// get_secret with an explicit fields list must redact notes like the full view does.
func TestExtractField_RedactsNotesWhenMasked(t *testing.T) {
	record := &sm.Record{RecordDict: map[string]interface{}{"notes": "note-secret-value"}}
	c := &Client{}
	if got, _ := c.extractField(record, "notes", false); got != "******" {
		t.Errorf("masked notes = %#v, want ******", got)
	}
	if got, _ := c.extractField(record, "notes", true); got != "note-secret-value" {
		t.Errorf("unmasked notes = %#v, want the value", got)
	}
}

func TestSensitiveFieldTypes(t *testing.T) {
	for _, ft := range []string{"password", "secret", "pinCode", "oneTimeCode", "securityQuestion", "keyPair", "paymentCard", "bankAccount", "note"} {
		if !isSensitiveFieldType(ft) {
			t.Errorf("isSensitiveFieldType(%q) = false, want true", ft)
		}
	}
	for _, ft := range []string{"text", "login", "url", "multiline", ""} {
		if isSensitiveFieldType(ft) {
			t.Errorf("isSensitiveFieldType(%q) = true, want false", ft)
		}
	}
	if !isSensitiveField("securityQuestion") {
		t.Error("isSensitiveField(securityQuestion) = false, want true")
	}
}

func TestCustomFieldTypeByLabel(t *testing.T) {
	record := &sm.Record{RecordDict: map[string]interface{}{
		"custom": []interface{}{map[string]interface{}{"type": "secret", "label": "Prod DB", "value": []interface{}{"x"}}},
	}}
	if got := customFieldTypeByLabel(record, "Prod DB"); got != "secret" {
		t.Errorf("by label = %q, want secret", got)
	}
	if got := customFieldTypeByLabel(record, "secret"); got != "secret" {
		t.Errorf("by type = %q, want secret", got)
	}
	if got := customFieldTypeByLabel(record, "missing"); got != "" {
		t.Errorf("missing = %q, want empty", got)
	}
}
